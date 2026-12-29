#include "table_values.hpp"

#include <algorithm>
#include <functional>
#include <ranges>
#include <utility>

#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic::solver {

    c_table_values::table_t& c_table_values::table(
        const id_t load, const std::span< const std::uint64_t > addresses ) {
        if ( m_used > m_max_values ) {
            std::erase_if( m_tables, []( const auto& t ) { return t.second.m_rows.empty( ); } );

            for ( auto& t : m_tables | std::views::values )
                t.m_older = std::exchange( t.m_rows, { } );

            m_used = 0;
        }

        auto& out{ m_tables[ load ] };

        if ( !std::ranges::equal( out.m_addresses, addresses ) ) {
            out = { .m_load = load, .m_addresses{ std::from_range, addresses } };

            for ( const auto address : addresses )
                out.m_read.push_back( m_arena.read_constant( address, m_arena.at( load ).m_width ) );

            m_used += addresses.size( );
        }

        return out;
    }

    const values_t* c_table_values::find( table_t& t, const id_t id ) {
        if ( id == t.m_load )
            return &t.m_read;
        if ( const auto row{ t.m_rows.find( id ) }; row != t.m_rows.end( ) )
            return &row->second;

        auto older{ t.m_older.extract( id ) };

        if ( older.empty( ) )
            return nullptr;

        m_used += older.mapped( ).size( );

        return &t.m_rows.insert( std::move( older ) ).position->second;
    }

    const values_t& c_table_values::add( table_t& t, const id_t id ) {
        const auto                     entries{ t.m_addresses.size( ) };
        std::vector< id_t >            known{ };
        std::vector< const values_t* > known_rows{ };
        std::vector< id_t >            missing{ };
        c_walk                         walk{ id };

        while ( const auto x{ walk.next( ) } )
            if ( const auto* const row{ find( t, *x ) } ) {
                known.push_back( *x );
                known_rows.push_back( row );
            }
            else {
                missing.push_back( *x );
                walk.add_range( operands( m_arena.at( *x ) ) );
            }

        // an operand has a lower id than what is computed from it. so without room for all of them it is the last steps
        // that are kept, and the next question goes on from those
        std::ranges::sort( missing, std::greater{ } );

        missing.resize( std::clamp< std::size_t >( m_max_values / k_part_of_question / entries, 1, missing.size( ) ) );

        const c_compiled        code{ m_arena, missing, known };
        std::vector< values_t > made( missing.size( ), values_t( entries ) );
        values_t                inputs( known.size( ) );
        values_t                values{ };

        for ( std::size_t entry{ }; entry < entries; ++entry ) {
            std::ranges::transform( known_rows, inputs.begin( ), [ entry ]( const values_t* const row ) {
                return ( *row )[ entry ];
            } );

            code.run( inputs, { }, values );

            for ( std::size_t i{ }; i < made.size( ); ++i )
                made[ i ][ entry ] = code.root( i, values );
        }

        for ( auto&& [ x, row ] : std::views::zip( missing, made ) )
            t.m_rows.emplace( x, std::move( row ) );

        m_used += missing.size( ) * entries;

        return t.m_rows.at( id );
    }

    const values_t& c_table_values::of(
        const id_t id, const id_t load, const std::span< const std::uint64_t > addresses ) {
        auto& t{ table( load, addresses ) };

        const auto* const known{ find( t, id ) };

        return known != nullptr ? *known : add( t, id );
    }

} // namespace devmp::symbolic::solver
