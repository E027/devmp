#include "separation.hpp"

#include <algorithm>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "devirt/model/effects.hpp"

namespace devmp::devirt::recovery::blocks {

    using symbolic::id_t;
    using symbolic::k_none;

    bool c_separation::separate_paths( const id_t e, const block_index_t b ) {
        bool out{ };

        for ( const auto& part : parts_in( e, b ) ) {
            const auto from{ made_of( part ) };

            for ( const auto& [ q, k ] : from ) {
                const auto& block{ m_blocks[ q ] };

                const auto& l{ block.m_parts[ k ].m_location };

                m_separators[ { block.m_place.m_rip, { } } ].insert( l );

                for ( const auto& [ before, v ] : arrivals( q, l ) )
                    if ( v != k_none )
                        for ( const auto& earlier : parts_in( v, before ) )
                            keep_apart( earlier, before );
            }

            if ( !from.empty( ) ) {
                keep_apart( part, b );

                out = true;
            }
            else {
                halve( part );
            }
        }

        return out;
    }

    void c_separation::halve( const part_at_t from ) {
        std::set< part_at_t >    seen{ };
        std::vector< part_at_t > look{ from };

        while ( !look.empty( ) ) {
            const auto  at{ look.back( ) };
            const auto& l{ m_blocks[ at.first ].m_parts[ at.second ].m_location };

            look.pop_back( );

            if ( !seen.insert( at ).second || l.m_where != location_t::e_where::stack || l.m_size == 1 )
                continue;

            for ( const auto& half : halves_of( l ) )
                for ( const auto& [ before, v ] : arrivals( at.first, half ) ) {
                    if ( v == k_none )
                        continue;

                    const auto of{ parts_in( v, before ) };

                    if ( is_made_of_numbers( v, of ) )
                        m_halved.insert( l );

                    look.append_range( of );
                }
        }
    }

    bool c_separation::is_made_of_numbers( const id_t v, const std::span< const part_at_t > of ) const {
        if ( const auto n{ m_parts.number( v ) } )
            return *n != 0;

        return !of.empty( )
            && std::ranges::none_of( of, [ this ]( const part_at_t p ) { return made_of( p ).empty( ); } );
    }

    void c_separation::keep_apart( const part_at_t part, const block_index_t b ) {
        const auto& l{ m_blocks[ part.first ].m_parts[ part.second ].m_location };

        for ( auto at{ b };; at = *m_blocks[ at ].m_before ) {
            const auto& block{ m_blocks[ at ] };

            for ( const auto& p : block.m_passed )
                m_separators[ { p.m_rip, p.m_bytecode } ].insert( l );

            if ( !block.m_before )
                break;

            m_separators[ { block.m_place.m_rip, block.m_place.m_bytecode } ].insert( l );
        }
    }

    std::vector< c_separation::part_at_t > c_separation::parts_in( const id_t e, const block_index_t b ) const {
        std::set< std::string > names{ };
        std::vector< id_t >     look{ e };

        while ( !look.empty( ) ) {
            std::set< std::string > more{ };

            m_arena.collect_symbols( look.back( ), more );
            look.pop_back( );

            for ( const auto& name : more )
                if ( const auto from{ m_machine.address_of( name ) }; names.insert( name ).second && from != k_none )
                    look.push_back( from );
        }

        const auto               met{ m_blocks.met_before( b ) };
        const auto&              parts{ m_blocks[ met ].m_parts };
        std::vector< part_at_t > out{ };

        for ( std::size_t k{ }; k < parts.size( ); ++k )
            if ( names.contains( model::state_symbol( k, parts[ k ].m_location.m_size ) ) )
                out.emplace_back( met, k );

        return out;
    }

    std::vector< c_separation::part_at_t > c_separation::made_of( const part_at_t from ) const {
        std::set< part_at_t >    seen{ from };
        std::vector< part_at_t > look{ from };

        while ( !look.empty( ) ) {
            const auto [ q, part ]{ look.back( ) };

            look.pop_back( );

            auto is_number{ false };
            auto is_other{ false };

            for ( const auto& [ before, v ] : arrivals( q, m_blocks[ q ].m_parts[ part ].m_location ) ) {
                // a path with garbage there does not need it
                if ( v == k_none )
                    continue;

                if ( m_parts.number( v ) ) {
                    is_number = true;
                    continue;
                }

                const auto of{ parts_in( v, before ) };

                is_other = is_other || of.empty( );

                for ( const auto& next : of )
                    if ( seen.insert( next ).second )
                        look.push_back( next );
            }

            // paths can be told apart by a number, but not by values that depend on the input
            if ( is_other && !is_number )
                return { };
        }

        return { seen.begin( ), seen.end( ) };
    }

    std::vector< std::pair< block_index_t, id_t > > c_separation::arrivals(
        const block_index_t q, const location_t& l ) const {
        std::vector< std::pair< block_index_t, id_t > > out{ };

        for ( std::size_t b{ }; b < m_blocks.size( ); ++b )
            for ( const auto& n : m_blocks[ b ].m_nodes ) {
                if ( n.m_end == node_t::e_end::arrival && m_blocks.at( n.m_place ) == q )
                    out.emplace_back( b, m_parts.value_at( n.m_state, l ) );

                for ( const auto& c : n.m_caught )
                    if ( m_blocks.at( c.m_place ) == q )
                        out.emplace_back( b, m_parts.value_at( c.m_state, l ) );
            }

        return out;
    }

} // namespace devmp::devirt::recovery::blocks
