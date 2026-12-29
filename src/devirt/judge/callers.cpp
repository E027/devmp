#include "callers.hpp"

#include <algorithm>
#include <compare>
#include <optional>
#include <set>
#include <span>
#include <utility>
#include <vector>

#include "arch/x64/branches.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::judge {

    namespace {

        using arch::x64::e_mnemonic;
        using arch::x64::e_vector_op;

        using arch::x64::k_branch_size;

        enum class e_use : std::uint8_t {
            none,
            read,
            written, // and not read
            unclear,
        };

        [[nodiscard]] bool is_constant( const arch::x64::instruction_t& i ) {
            const auto& [ a, b ]{ std::pair{ i.m_operands[ 0 ], i.m_operands[ 1 ] } };

            if ( i.m_operand_count < 2 || a.m_kind != arch::x64::e_operand_kind::reg )
                return false;

            const auto same{ b.m_kind == arch::x64::e_operand_kind::reg && a.m_register == b.m_register };
            const auto by{ [ & ]( const std::int64_t value ) {
                return b.m_kind == arch::x64::e_operand_kind::immediate && b.m_immediate == value;
            } };

            switch ( i.m_mnemonic ) {
                case e_mnemonic::bit_xor:
                case e_mnemonic::sub:
                case e_mnemonic::sbb:     return same;
                case e_mnemonic::bit_and: return by( 0 );
                case e_mnemonic::bit_or:  return by( -1 );
                default:                  break;
            }

            return same
                && ( i.m_vector == e_vector_op::pxor
                     || i.m_vector == e_vector_op::xorps
                     || i.m_vector == e_vector_op::xorpd );
        }

        [[nodiscard]] e_use use_of( const arch::x64::instruction_t& i, const arch::c_register_set reg ) {
            const auto written{ i.m_writes.m_registers.meets( reg ) };
            const auto pushed{ i.m_mnemonic == e_mnemonic::push
                               && i.m_operands[ 0 ].m_kind == arch::x64::e_operand_kind::reg };

            if ( i.m_mnemonic == e_mnemonic::nop )
                return e_use::none;

            if ( is_constant( i ) )
                return written ? e_use::written : e_use::none;

            if ( i.m_reads.meets( reg ) )
                // to the stack goes anything, as a way to move rsp too
                return pushed ? e_use::unclear : e_use::read;

            // a system call, for one, takes registers no table lists
            if ( i.m_mnemonic == e_mnemonic::other && i.m_vector == e_vector_op::none )
                return e_use::unclear;

            return written ? e_use::written : e_use::none;
        }

        class c_callers {
        public:
            explicit c_callers( const emulation::c_program& image ) : m_image{ image } {}

            [[nodiscard]] std::vector< binary::c_rva > branches_to( const bool calls, const binary::c_rva rva ) const {
                std::vector< binary::c_rva > out{ };

                for ( const auto& s : m_image.sections( ) )
                    if ( s.executable( ) && vmprotect::has_usual_name( s ) )
                        for ( const auto branch : arch::x64::direct_branches( m_image.bytes_of( s ), s.m_rva ) )
                            if ( branch.m_call == calls && branch.m_target == rva )
                                out.push_back( branch.m_at );

                return out;
            }

            [[nodiscard]] e_result taken_at( const binary::c_rva rva ) const {
                constexpr std::size_t k_most{ 256 };

                std::vector< place_t > to_do{ { rva, true } };
                std::set< place_t >    seen{ };
                auto                   out{ e_result::unknown };

                while ( !to_do.empty( ) && seen.size( ) < k_most ) {
                    auto at{ to_do.back( ) };

                    to_do.pop_back( );

                    if ( !seen.insert( at ).second )
                        continue;

                    const auto i{ instruction( at.m_rva ) };

                    if ( !i )
                        continue;

                    const auto floating{ use_of( *i, arch::c_register_set::xmm( 0 ) ) };
                    const auto integer{ use_of( *i, arch::c_register_set::of( arch::e_gpr::a ) ) };

                    if ( floating == e_use::read && at.m_xmm0 )
                        return e_result::floating_point;

                    if ( integer == e_use::read )
                        out = e_result::integer;

                    if ( integer != e_use::none )
                        continue;

                    at.m_xmm0 = at.m_xmm0 && floating == e_use::none;

                    follow( *i, at, to_do );
                }

                return out;
            }

        private:
            struct place_t {
                binary::c_rva m_rva{ };
                bool          m_xmm0{ }; // and so does xmm0

                [[nodiscard]] auto operator<=>( const place_t& ) const = default;
            };

            [[nodiscard]] std::optional< arch::x64::instruction_t > instruction( const binary::c_rva rva ) const {
                const auto* const s{ m_image.section_at( rva ) };

                if ( s == nullptr
                     || !s->executable( )
                     || !vmprotect::has_usual_name( *s )
                     || rva.value( ) >= m_image.size( ) )
                    return std::nullopt;

                return arch::x64::decode( m_image.mapped( ).subspan( rva.value( ) ) );
            }

            static void follow( const arch::x64::instruction_t& i, const place_t& at, std::vector< place_t >& to_do ) {
                using arch::x64::e_control_flow;

                const auto next{ at.m_rva + i.m_length };
                const auto direct{ i.m_operand_count != 0
                                   && i.m_operands[ 0 ].m_kind == arch::x64::e_operand_kind::immediate };

                if ( i.m_flow == e_control_flow::none || i.m_flow == e_control_flow::conditional_branch )
                    to_do.push_back( { next, at.m_xmm0 } );

                if ( direct
                     && ( i.m_flow == e_control_flow::unconditional_branch
                          || i.m_flow == e_control_flow::conditional_branch ) )
                    if ( const auto to{ binary::c_rva::from( next.value( ) + i.m_operands[ 0 ].m_immediate ) } )
                        to_do.push_back( { *to, at.m_xmm0 } );
            }

            const emulation::c_program& m_image;
        };

    } // namespace

    e_result result_taken( const emulation::c_program& image, const binary::c_rva rva ) {
        const c_callers callers{ image };
        auto            sites{ callers.branches_to( true, rva ) };

        // a call of a jump to it is a call of it
        for ( const auto jump : callers.branches_to( false, rva ) )
            sites.append_range( callers.branches_to( true, jump ) );

        auto out{ e_result::unknown };

        for ( const auto at : sites ) {
            const auto taken{ callers.taken_at( at + k_branch_size ) };

            if ( taken == e_result::floating_point )
                return taken;

            if ( taken == e_result::integer )
                out = taken;
        }

        return out;
    }

} // namespace devmp::devirt::judge
