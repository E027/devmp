#include "cells.hpp"

#include <algorithm>
#include <cstddef>

namespace devmp::devirt::recovery {

    namespace {

        /// @brief the last store, if it went through the pointer that the value at @p changed depends on
        /// @param contents become what the cells held before it
        [[nodiscard]] std::optional< store_t > undo_store(
            const symbolic::c_arena& arena, contents_t& contents, const binary::c_address changed ) {
            const auto store{ pointer_choice( arena, contents.at( changed ) ) };

            if ( !store || store->m_address != changed )
                return std::nullopt;

            auto before{ contents };

            for ( auto& [ address, value ] : before ) {
                const auto choice{ pointer_choice( arena, value ) };

                if ( choice
                     && choice->m_pointer == store->m_pointer
                     && choice->m_address == address
                     && choice->m_yes == store->m_yes )
                    value = choice->m_no;
                else if ( value != store->m_yes ) // a cell that has held the value already shows no store
                    return std::nullopt;
            }

            contents = std::move( before );

            return store_t{ .m_pointer = store->m_pointer, .m_value = store->m_yes };
        }

    } // namespace

    void cells_t::add( symbolic::c_arena& arena, const std::string& name, const binary::cell_t& cell ) {
        m_by_name.emplace( name, cell );
        m_symbols.emplace( cell.m_address, arena.symbol( name, cell.m_size ) );
    }

    const binary::cell_t* cells_t::cell_of( const symbolic::node_t& n ) const {
        if ( n.m_kind != symbolic::e_kind::symbol )
            return nullptr;

        const auto found{ m_by_name.find( n.m_symbol ) };

        return found != m_by_name.end( ) && found->second.m_size == n.m_width ? &found->second : nullptr;
    }

    std::optional< pointer_choice_t > pointer_choice( const symbolic::c_arena& arena, const symbolic::id_t e ) {
        const auto& n{ arena.at( e ) };

        if ( n.m_kind != symbolic::e_kind::select )
            return std::nullopt;

        return symbolic::fact_of( arena, n.m_a ).transform( [ & ]( const symbolic::fact_t& pointer ) {
            return pointer_choice_t{ pointer.m_id, binary::c_address{ pointer.m_value }, n.m_b, n.m_c };
        } );
    }

    std::optional< std::vector< store_t > > stores_to(
        const symbolic::c_arena& arena, const cells_t& cells, contents_t contents, const bool fixed ) {
        const auto             max_stores{ 4 * contents.size( ) + 16 };
        std::vector< store_t > last_first{ };

        while ( last_first.size( ) < max_stores ) {
            const auto changed{ std::ranges::find_if( contents, [ & ]( const auto& held ) {
                return cells.m_symbols.at( held.first ) != held.second;
            } ) };

            if ( changed == contents.end( ) ) {
                std::ranges::reverse( last_first );

                return last_first;
            }

            if ( const auto store{ undo_store( arena, contents, changed->first ) } ) {
                last_first.push_back( *store );
                continue;
            }

            if ( !fixed )
                return std::nullopt;

            last_first.push_back( { .m_address = changed->first, .m_value = changed->second } );

            changed->second = cells.m_symbols.at( changed->first );
        }

        return std::nullopt;
    }

} // namespace devmp::devirt::recovery
