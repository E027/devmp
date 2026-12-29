#include "register_arguments.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "devirt/vmprotect/native_code.hpp"

namespace devmp::devirt::vmprotect {

    using arch::c_register_set;
    using arch::x64::e_control_flow;
    using arch::x64::e_mnemonic;
    using arch::x64::instruction_t;

    namespace {

        /// @brief the registers whose old value may matter to @p i
        [[nodiscard]] c_register_set read_by( const instruction_t& i ) {
            if ( i.m_mnemonic == e_mnemonic::nop || is_fixed( i ) )
                return { };

            // the decoder does not know what a system call reads, for example
            const auto is_known{ i.m_mnemonic != e_mnemonic::other
                                 || i.m_vector != arch::x64::e_vector_op::none
                                 || i.m_x87 != arch::x64::e_x87::none
                                 || i.m_computes };

            return is_known && i.m_flow != e_control_flow::interrupt ? i.m_reads : c_register_set::every( );
        }

        /// @brief the registers @p i leaves nothing of. an 8 or 16-bit write keeps the rest
        [[nodiscard]] c_register_set replaced_by( const instruction_t& i ) {
            constexpr std::uint8_t k_whole{ 32 }; ///< that clears the upper half

            if ( i.m_operand_bits < k_whole )
                return { };

            auto out{ i.m_writes.m_registers };

            for ( const auto& op : i.operands( ) )
                if ( const auto r{ op.m_register.gpr( ) };
                     r && op.m_kind == arch::x64::e_operand_kind::reg && op.m_size < k_whole )
                    out = out - c_register_set::gpr( r->m_index );

            return out;
        }

        class c_walk {
        public:
            c_walk(
                const emulation::c_program& image, const c_register_set results, const left_by_call_t& left_by_call )
                : m_image{ image },
                  m_results{ results },
                  m_left_by_call{ left_by_call } {
                for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
                    m_unread |= c_register_set::gpr( arch::k_win64.register_of( k ) );
            }

            [[nodiscard]] c_register_set run( const binary::c_rva begin ) {
                add( begin, m_unread );

                while ( !m_to_do.empty( ) && !m_unread.empty( ) ) {
                    const auto [ at, left ]{ m_to_do.back( ) };

                    m_to_do.pop_back( );

                    // what is known to be read by now does not have to be followed
                    auto&      before{ m_seen[ at ] };
                    const auto given{ left & m_unread };

                    if ( ( given - before ).empty( ) )
                        continue;

                    before |= given;

                    step( at, given );
                }

                return m_unread;
            }

        private:
            /// @brief the instruction at @p at, reached with arguments still in the registers @p given
            void step( const binary::c_rva at, const c_register_set given ) {
                constexpr std::size_t k_max_instructions{ 4096 };

                const auto i{ m_seen.size( ) <= k_max_instructions ? program_instruction_at( m_image, at )
                                                                   : std::nullopt };

                if ( !i ) {
                    read( given );
                    return;
                }

                const auto next{ at + i->m_length };
                const auto to{ target_of( *i, next ) };
                const auto is_call{ i->m_flow == e_control_flow::call };

                // through a pointer
                if ( !to && ( is_call || i->m_flow == e_control_flow::unconditional_branch ) ) {
                    read( given );
                    return;
                }

                read( given & read_by( *i ) );

                if ( i->m_flow == e_control_flow::ret )
                    read( given & m_results );

                const auto after{ given - replaced_by( *i ) };

                if ( to )
                    add( *to, after );

                const auto left{ is_call ? m_left_by_call( *i, next ) : std::optional{ after } };

                if ( left && goes_on( *i ) )
                    add( next, after & *left );
            }

            void add( const binary::c_rva at, const c_register_set given ) { m_to_do.emplace_back( at, given ); }

            void read( const c_register_set registers ) { m_unread = m_unread - registers; }

            const emulation::c_program& m_image;
            c_register_set              m_results{ };
            const left_by_call_t&       m_left_by_call;

            c_register_set                                            m_unread{ };
            std::map< binary::c_rva, c_register_set >                 m_seen{ }; ///< given there on some way
            std::vector< std::pair< binary::c_rva, c_register_set > > m_to_do{ };
        };

    } // namespace

    c_register_set arguments_unread(
        const emulation::c_program& image,
        const binary::c_rva         at,
        const c_register_set        results,
        const left_by_call_t&       left_by_call ) {
        return c_walk{ image, results, left_by_call }.run( at );
    }

} // namespace devmp::devirt::vmprotect
