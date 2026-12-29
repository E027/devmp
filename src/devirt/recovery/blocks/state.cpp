#include "state.hpp"

#include <algorithm>
#include <format>

#include "arch/calling_convention.hpp"
#include "devirt/model/effects.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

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
