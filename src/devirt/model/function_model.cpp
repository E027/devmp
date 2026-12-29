#include "function_model.hpp"

namespace devmp::devirt::model {

    std::optional< std::size_t > loop_model_t::index_of( const std::string_view name ) const noexcept {
        const auto at{ std::ranges::find( m_vars, name, &state_var_t::m_name ) };

        if ( at == m_vars.end( ) )
            return std::nullopt;

        return static_cast< std::size_t >( at - m_vars.begin( ) );
    }

    bool function_model_t::changes( const symbolic::c_arena& arena, const std::size_t output ) const {
        const auto differs{ [ & ]( const std::vector< symbolic::id_t >& left ) {
            if ( output >= left.size( ) || left[ output ] == symbolic::k_none )
                return false; // the exits of the loop have it

            const auto& n{ arena.at( left[ output ] ) };

            return n.m_kind != symbolic::e_kind::symbol || n.m_symbol != m_outputs[ output ].m_name;
        } };

        const auto exits_differ{ [ & ]( const std::vector< exit_t >& exits ) {
            return std::ranges::any_of( exits, differs, &exit_t::m_memory );
        } };

        return std::ranges::any_of( m_alts, differs, &path_alt_t::m_memory )
            || std::ranges::any_of( m_loops, exits_differ, &loop_model_t::m_exits )
            || std::ranges::any_of( m_machines, exits_differ, &machine_model_t::m_exits );
    }

} // namespace devmp::devirt::model
