#include "native_code.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <set>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/pe/frame.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    using arch::k_word;
    using arch::x64::e_control_flow;
    using arch::x64::e_mnemonic;
    using arch::x64::e_operand_kind;
    using arch::x64::instruction_t;

    namespace {

        /// @brief whether @p at is between two functions. nops do not count, loops are aligned with them too
        [[nodiscard]] bool is_padding( const emulation::c_program& image, const binary::c_rva at ) {
            return image.read< std::uint8_t >( at ) == arch::x64::k_int3
                || image.read< std::uint16_t >( at ) == std::uint16_t{ };
        }

        /// @brief whether @p i is what the unwind data says of one instruction of a prologue
        [[nodiscard]] bool matches( const instruction_t& i, const binary::pe::taking_t& expected ) {
            const auto bytes{ pushed_by( i ) };
            const auto pushed{ i.m_operands[ 0 ].m_register.gpr( ) };

            // a large frame is taken with its size in a register, which is not known here
            return i.m_flow == e_control_flow::none
                && ( !bytes || *bytes == expected.m_bytes )
                && ( !expected.m_pushed
                     || ( i.m_mnemonic == e_mnemonic::push && pushed && pushed->m_index == *expected.m_pushed ) );
        }

        /// @brief what is left of the prologue a function is listed with
        enum class e_prologue : std::uint8_t {
            unknown, ///< not listed, or with so little that other code may have it by chance
            missing,
            complete,
        };

        [[nodiscard]] e_prologue prologue_at( const emulation::c_program& image, const binary::c_rva at ) {
            const auto* const f{ image.is_called_at( at ) ? image.pe( ).function_at( at ) : nullptr };

            if ( f == nullptr )
                return e_prologue::unknown;

            const auto prologue{ prologue_of( image.pe( ), *f ) };
            auto       rva{ at };

            for ( const auto& expected : prologue ) {
                std::optional< instruction_t > last{ };

                while ( rva - at < expected.m_end ) {
                    last = instruction_at( image, rva );

                    if ( !last )
                        return e_prologue::missing;

                    rva += last->m_length;
                }

                if ( !last || rva - at != expected.m_end || !matches( *last, expected ) )
                    return e_prologue::missing;
            }

            // the protector's code often begins with a push too
            const auto may_be_chance{ prologue.empty( ) || ( prologue.size( ) == 1 && prologue.front( ).m_pushed ) };

            return may_be_chance ? e_prologue::unknown : e_prologue::complete;
        }

    } // namespace

    std::optional< instruction_t > instruction_at( const emulation::c_program& image, const binary::c_rva at ) {
        const auto bytes{ image.mapped( ) };

        return at.value( ) < bytes.size( ) ? arch::x64::decode( bytes.subspan( at.value( ) ) ) : std::nullopt;
    }

    std::optional< instruction_t > program_instruction_at( const emulation::c_program& image, const binary::c_rva at ) {
        return is_program_code( image, at ) ? instruction_at( image, at ) : std::nullopt;
    }

    bool goes_on( const instruction_t& i ) noexcept {
        return !i.m_undefined
            && ( i.m_flow == e_control_flow::none
                 || i.m_flow == e_control_flow::conditional_branch
                 || i.m_flow == e_control_flow::call );
    }

    bool is_fixed( const instruction_t& i ) {
        using enum arch::x64::e_vector_op;
        constexpr std::array k_constant_with_itself{ pxor,  xorps, xorpd, pandn,   andnps,  psubb,
                                                     psubw, psubd, psubq, pcmpeqb, pcmpeqw, pcmpeqd };

        if ( i.m_operand_count < 2 || i.m_operands[ 0 ].m_kind != e_operand_kind::reg )
            return false;

        // the last two: a VEX instruction has its destination as a third one in front
        const auto& a{ i.m_operands[ i.m_operand_count - 2U ] };
        const auto& b{ i.m_operands[ i.m_operand_count - 1U ] };

        const auto with_itself{
            a.m_kind == e_operand_kind::reg && b.m_kind == e_operand_kind::reg && a.m_register == b.m_register };

        const auto with{ [ &b ]( const std::int64_t value ) {
            return b.m_kind == e_operand_kind::immediate && b.m_immediate == value;
        } };

        switch ( i.m_mnemonic ) {
            case e_mnemonic::bit_xor:
            case e_mnemonic::sub:
            case e_mnemonic::sbb:     return with_itself;
            case e_mnemonic::bit_and: return with( 0 );
            case e_mnemonic::bit_or:  return with( -1 );
            default:                  return with_itself && std::ranges::contains( k_constant_with_itself, i.m_vector );
        }
    }

    std::optional< std::int64_t > pushed_by( const instruction_t& i ) {
        const auto& to{ i.m_operands[ 0 ] };
        const auto& by{ i.m_operands[ 1 ] };
        const auto  is_rsp{ []( const auto& r ) { return r.gpr( ) && r.gpr( )->m_index == arch::k_rsp; } };

        // the return address is gone again when the call comes back
        if ( i.m_flow == e_control_flow::call )
            return 0;

        switch ( i.m_mnemonic ) {
            case e_mnemonic::push:
            case e_mnemonic::pushfq: return k_word;
            case e_mnemonic::pop:
            case e_mnemonic::popfq:  return -k_word;

            case e_mnemonic::add:
            case e_mnemonic::sub:
                if ( to.m_kind == e_operand_kind::reg
                     && is_rsp( to.m_register )
                     && by.m_kind == e_operand_kind::immediate )
                    return i.m_mnemonic == e_mnemonic::sub ? by.m_immediate : -by.m_immediate;

                break;

            case e_mnemonic::lea:
                if ( is_rsp( to.m_register ) && is_rsp( by.m_base ) && !by.m_index.gpr( ) )
                    return -by.m_displacement;

                break;

            default: break;
        }

        return i.m_writes.m_registers.has_gpr( arch::k_rsp ) ? std::nullopt : std::optional{ std::int64_t{ } };
    }

    std::optional< binary::c_rva > place_named_by( const instruction_t& i, const binary::c_rva next ) {
        const std::int64_t from{ next.value( ) };

        for ( const auto& op : i.operands( ) ) {
            if ( op.m_kind == e_operand_kind::immediate && op.m_is_relative )
                return binary::c_rva::from( from + op.m_immediate );
            if ( op.m_kind == e_operand_kind::memory && op.rip_relative( ) )
                return binary::c_rva::from( from + op.m_displacement );
        }

        return std::nullopt;
    }

    std::optional< binary::c_rva > target_of( const instruction_t& i, const binary::c_rva next ) {
        const auto is_direct{ i.m_flow != e_control_flow::none
                              && i.m_operand_count != 0
                              && i.m_operands[ 0 ].m_kind == e_operand_kind::immediate };

        return is_direct ? place_named_by( i, next ) : std::nullopt;
    }

    std::optional< binary::c_rva > target_through_pointer(
        const emulation::c_program& image, const instruction_t& i, const binary::c_rva next ) {
        const auto is_such{ i.m_flow != e_control_flow::none && i.m_operands[ 0 ].m_kind == e_operand_kind::memory };
        const auto pointer{ is_such ? place_named_by( i, next ) : std::nullopt };

        const auto* const s{ pointer ? image.section_at( *pointer ) : nullptr };

        if ( s == nullptr || !s->constant( ) )
            return std::nullopt;

        const auto to{ image.rva_of( binary::c_address{ image.read< std::uint64_t >( *pointer ).value_or( 0 ) } ) };

        return to && is_program_code( image, *to ) ? to : std::nullopt;
    }

    binary::c_rva end_of_unlisted( const emulation::c_program& image, const binary::c_rva begin ) {
        const auto* const s{ image.section_at( begin ) };

        auto at{ begin };
        auto furthest{ begin }; ///< that is branched to
        auto is_reached{ true };

        while ( s != nullptr && s->contains( at ) ) {
            const auto i{ instruction_at( image, at ) };

            if ( !i || ( !is_reached && at > furthest && ( is_padding( image, at ) || image.is_called_at( at ) ) ) )
                break;

            const auto next{ at + i->m_length };

            // a jmp may be the end of the function and go to another one
            if ( i->m_flow == e_control_flow::conditional_branch )
                furthest = std::max( furthest, target_of( *i, next ).value_or( begin ) );

            is_reached = goes_on( *i );
            at         = next;
        }

        return at;
    }

    bool loses_return_address( const emulation::c_program& image, const binary::c_rva at ) {
        constexpr std::size_t k_max_instructions{ 64 };

        std::int64_t pushed{ };
        auto         rva{ at };

        for ( std::size_t n{ }; n < k_max_instructions && image.section_at( rva ) != nullptr; ++n ) {
            const auto i{ instruction_at( image, rva ) };

            if ( !i )
                return false;

            // the protector uses calls as jumps too, every one leaves a word on the stack
            if ( const auto to{ target_of( *i, rva + i->m_length ) };
                 to && i->m_flow != e_control_flow::conditional_branch ) {
                pushed += i->m_flow == e_control_flow::call ? k_word : 0;

                rva = *to;
                continue;
            }

            const auto by{ i->m_flow == e_control_flow::none ? pushed_by( *i ) : std::nullopt };

            if ( !by )
                return false;

            const auto& to{ i->m_operands[ 0 ] };
            const auto  base{ to.m_base.gpr( ) };
            const auto  overwrites{ i->m_mnemonic == e_mnemonic::mov
                                    && to.m_kind == e_operand_kind::memory
                                    && base
                                    && base->m_index == arch::k_rsp
                                    && !to.m_index.gpr( )
                                    && to.m_displacement == pushed };

            pushed += *by;

            if ( overwrites || pushed < 0 )
                return true;

            rva += i->m_length;
        }

        return false;
    }

    bool has_lost_its_code( const emulation::c_program& image, const binary::c_rva at ) {
        return prologue_at( image, at ) == e_prologue::missing;
    }

    bool is_between_pieces( const emulation::c_program& image, const binary::c_rva from, const binary::c_rva to ) {
        const auto i{ instruction_at( image, from ) };
        const auto function{ image.function_begin( from ) };

        const auto is_left{ std::ranges::any_of( image.left_code( ), [ from ]( const emulation::left_code_t& part ) {
            return from >= part.m_begin && from < part.m_end;
        } ) };

        return i
            && target_of( *i, from + i->m_length ) == to
            && function
            && !is_left
            && has_lost_its_code( image, *function )
            && prologue_at( image, to ) != e_prologue::complete;
    }

    std::optional< lost_branch_t > branch_into_lost_code( const emulation::c_program& image, const binary::c_rva at ) {
        for ( const auto& part : image.pe( ).functions( ) ) {
            if ( part.m_begin == at || image.whole_function_begin( part.m_begin ) != at )
                continue;

            for ( auto rva{ part.m_begin }; rva < part.m_end; ) {
                const auto i{ instruction_at( image, rva ) };

                if ( !i )
                    break;

                const auto to{ target_of( *i, rva + i->m_length ) };

                if ( to && to != at && image.function_begin( *to ) == at )
                    return lost_branch_t{ .m_from = rva, .m_to = *to };

                rva += i->m_length;
            }
        }

        return std::nullopt;
    }

    std::optional< binary::c_rva > called_before( const emulation::c_program& image, const binary::c_rva returns_to ) {
        if ( returns_to.value( ) < arch::x64::k_branch_size )
            return std::nullopt;

        const auto i{ instruction_at( image, binary::c_rva{ returns_to.value( ) - arch::x64::k_branch_size } ) };

        if ( !i || i->m_length != arch::x64::k_branch_size || i->m_flow != e_control_flow::call )
            return std::nullopt;

        const auto to{ target_of( *i, returns_to ) };

        return to && image.is_code( *to ) ? to : std::nullopt;
    }

    bool may_be_function( const emulation::c_program& image, const binary::c_rva to ) {
        return image.function_begin( to ).value_or( to ) == to;
    }

    bool leads_to_vm( const emulation::c_program& image, const binary::c_rva at ) {
        constexpr std::size_t k_max_instructions{ 64 };

        std::set< binary::c_rva >    seen{ };
        std::vector< binary::c_rva > to_do{ at };
        auto                         is_reached{ false };

        // the protector also branches between its pieces on conditions. all ways have to go there then
        while ( !to_do.empty( ) ) {
            const auto rva{ to_do.back( ) };

            to_do.pop_back( );

            if ( is_protector_code( image, rva ) ) {
                is_reached = true;
                continue;
            }

            if ( !seen.insert( rva ).second )
                continue;

            // a function, and that comes back
            if ( seen.size( ) > k_max_instructions
                 || !image.is_code( rva )
                 || ( rva != at && image.is_called_at( rva ) ) )
                return false;

            const auto i{ instruction_at( image, rva ) };

            if ( !i || i->m_flow == e_control_flow::ret )
                return false;

            const auto next{ rva + i->m_length };
            const auto to{ target_of( *i, next ) };

            // through a pointer, which may lead anywhere
            if ( i->m_flow != e_control_flow::none && !to )
                return false;

            if ( i->m_flow == e_control_flow::conditional_branch ) {
                // nobody else does so
                if ( is_protector_code( image, *to ) )
                    return true;

                to_do.push_back( next );
            }

            to_do.push_back( to.value_or( next ) );
        }

        return is_reached;
    }

    binary::c_rva filter_behind( const emulation::c_program& image, const binary::c_rva at ) {
        constexpr std::size_t k_max_instructions{ 8 };

        auto rva{ at };

        for ( std::size_t n{ }; n < k_max_instructions && image.section_at( rva ) != nullptr; ++n ) {
            const auto i{ instruction_at( image, rva ) };

            if ( !i )
                break;

            rva += i->m_length;

            if ( i->m_flow == e_control_flow::unconditional_branch )
                return target_of( *i, rva ).value_or( at );

            const auto uses_memory{
                i->m_mnemonic != e_mnemonic::lea
                && std::ranges::contains( i->m_operands, e_operand_kind::memory, &arch::x64::operand_t::m_kind ) };

            if ( i->m_flow != e_control_flow::none || uses_memory )
                break;
        }

        return at;
    }

} // namespace devmp::devirt::vmprotect
