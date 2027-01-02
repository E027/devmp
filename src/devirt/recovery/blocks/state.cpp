#include "state.hpp"

#include <algorithm>
#include <format>

#include "arch/calling_convention.hpp"
#include "devirt/model/effects.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using arch::k_word;

        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        constexpr std::string_view k_garbage{ "garbage" };
        constexpr std::string_view k_entry{ "entry_" };

        [[nodiscard]] bool is_symbol( const symbolic::c_arena& arena, const id_t e, const std::string_view name ) {
            return e != k_none && arena.at( e ).m_kind == e_kind::symbol && arena.at( e ).m_symbol == name;
        }

    } // namespace

    std::string garbage_name( const std::size_t number ) {
        return std::format( "{}{}", k_garbage, number );
    }

    bool is_garbage( const std::string_view name ) noexcept {
        return name.starts_with( k_garbage );
    }

    bool is_stack_address( const symbolic::c_arena& arena, const id_t e ) {
        const auto& n{ arena.at( e ) };

        if ( n.m_kind != e_kind::constant || n.m_width < k_word / 2 )
            return false;

        const auto end{ emulation::c_emulator::k_entry_rsp.value( ) };
        const auto above{ n.m_width == k_word ? 0 : end & ~symbolic::width_mask( n.m_width ) };

        return emulation::c_emulator::in_stack( binary::c_address{ above | n.m_value } );
    }

    id_t rest_of_address( symbolic::c_arena& arena, const id_t address ) {
        return arena.symbol( garbage_name( arena.at( address ).m_value ), k_word );
    }

    id_t read_stack(
        symbolic::c_arena&         arena,
        const arch::x64::c_memory& stack,
        const binary::c_address    at,
        const std::uint8_t         size ) {
        constexpr std::uint8_t k_max_overwritten{ 2 };

        const auto value{ stack.load( arena, at, size ) };

        const auto* const last{ stack.find( at + ( size - 1 ) ) };

        if ( value == k_none || last == nullptr || last->m_byte != size - 1 )
            return value;

        const auto address{ last->m_source };

        if ( !is_stack_address( arena, address ) )
            return value;

        arch::x64::c_memory changed{ };
        std::uint8_t        overwritten{ };

        for ( std::uint8_t i{ }; i < size; ++i ) {
            const auto cell{ *stack.find( at + i ) };
            const auto is_left{ cell.m_source == address && cell.m_byte == i };

            overwritten += is_left ? 0 : 1;
            changed.store_byte(
                at + i, is_left ? arch::x64::byte_cell_t{ rest_of_address( arena, address ), i } : cell );
        }

        // the VM may move an address in halves of four or two bytes, and then it is a whole one again
        const auto is_moved{ overwritten == k_max_overwritten && value == arena.extract( address, size ) };

        return overwritten == 0 || overwritten > k_max_overwritten || is_moved ? value
                                                                               : changed.load( arena, at, size );
    }

    bool is_of_entry( const std::string_view name ) noexcept {
        return name.starts_with( k_entry )
            || name.starts_with( "arg_" )
            || name.starts_with( "xmm" )
            || arch::k_win64.argument_in( name ).has_value( );
    }

    std::string entry_name( const std::size_t r ) {
        return std::format( "{}{}", k_entry, arch::k_gpr_names[ r ] );
    }

    bool is_own_return_address( const symbolic::c_arena& arena, const id_t e ) {
        return is_symbol( arena, e, model::k_returns_to );
    }

    bool is_handler_return( const symbolic::c_arena& arena, const id_t e ) {
        return is_symbol( arena, e, k_out_of_handler );
    }

    bool is_callers( const symbolic::c_arena& arena, const id_t e ) {
        const auto& n{ arena.at( e ) };

        if ( n.m_kind != e_kind::symbol )
            return false;

        // of a volatile xmm register only the lower half is an argument
        for ( std::size_t r{ }; r < arch::k_xmm_count; ++r )
            for ( auto half{ arch::k_win64.volatiles( ).has_xmm( r ) ? 1UZ : 0UZ }; half < 2; ++half )
                if ( n.m_symbol == model::xmm_name( r, half ) )
                    return true;

        return n.m_symbol.starts_with( k_entry );
    }

    bool shared_t::has( const binary::c_address at ) const noexcept {
        return at >= emulation::c_emulator::k_stack_arguments ? m_arguments
                                                              : m_from != binary::c_address{ } && at >= m_from;
    }

    shared_t shared_t::with( const shared_t& other ) const noexcept {
        const auto is_first{ other.m_from == binary::c_address{ }
                             || ( m_from != binary::c_address{ } && m_from < other.m_from ) };

        return { is_first ? m_from : other.m_from, m_arguments || other.m_arguments };
    }

} // namespace devmp::devirt::recovery::blocks
