#include "values.hpp"

#include <algorithm>
#include <map>
#include <ranges>
#include <string>
#include <utility>

#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::symbolic::solver {

    namespace {

        using widths_t = std::map< std::string, std::uint8_t >; ///< of symbols, by name

        [[nodiscard]] widths_t symbols_in( const c_arena& arena, const id_t e ) {
            widths_t out{ };
            c_walk   walk{ e };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::symbol )
                    out.emplace( n.m_symbol, n.m_width );

                walk.add_range( operands( n ) );
            }

            return out;
        }

        /// @brief those of @p facts that say something about @p symbols, or about others that such a fact names too. @p
        ///        symbols grows by them
        [[nodiscard]] std::vector< fact_t > facts_about(
            const c_arena& arena, const std::span< const fact_t > facts, widths_t& symbols ) {
            std::vector< std::pair< fact_t, widths_t > > left{ };
            std::vector< fact_t >                        out{ };

            for ( const auto& f : facts )
                left.emplace_back( f, symbols_in( arena, f.m_id ) );

            // the diagram must not depend on the order they are given in
            std::ranges::sort( left, { }, &std::pair< fact_t, widths_t >::first );

            for ( auto has_grown{ true }; std::exchange( has_grown, false ); )
                std::erase_if( left, [ & ]( const auto& f ) {
                    const auto& [ fact, named ]{ f };

                    if ( std::ranges::none_of( named | std::views::keys, [ & ]( const auto& name ) {
                             return symbols.contains( name );
                         } ) )
                        return false;

                    out.push_back( fact );
                    symbols.insert( named.begin( ), named.end( ) );

                    has_grown = true;

                    return true;
                } );

            return out;
        }

        struct found_t {
            std::optional< std::vector< std::uint64_t > > m_values{ };
            bool                                          m_overflow{ };
        };

        [[nodiscard]] found_t find(
            const c_arena&                  arena,
            const id_t                      e,
            const std::span< const fact_t > facts,
            const widths_t&                 widths,
            const std::size_t               most,
            const std::size_t               max_nodes ) {
            symbols_t symbols{ };

            for ( const auto& [ name, width ] : widths )
                symbols.emplace_back( name, width );

            c_bit_blaster blaster{ arena, std::move( symbols ), max_nodes };
            auto&         bdd{ blaster.bdd( ) };
            const auto    bits{ blaster.blast( e ) };

            if ( !bits )
                return { .m_overflow = bdd.overflow( ) };

            const auto has_value{ [ &bdd ]( const bits_t& x, const std::uint64_t value ) {
                auto all{ c_bdd::k_true };

                for ( std::size_t i{ }; i < x.size( ); ++i )
                    all = bdd.land( all, ( value >> i & 1 ) != 0 ? x[ i ] : bdd.lnot( x[ i ] ) );

                return all;
            } };

            auto open{ c_bdd::k_true }; // the inputs whose value is not in the list yet

            for ( const auto& [ x, value ] : facts )
                if ( const auto of_it{ blaster.blast( x ) } )
                    open = bdd.land( open, has_value( *of_it, value ) );

            std::vector< std::uint64_t > out{ };

            while ( !bdd.overflow( ) && open != c_bdd::k_false ) {
                if ( out.size( ) == most )
                    return { };

                // the greatest one left, bit by bit from the top
                auto          with{ open };
                std::uint64_t value{ };

                for ( const auto bit : *bits | std::views::reverse ) {
                    const auto is_set{ bdd.land( with, bit ) };

                    value = value << 1 | ( is_set != c_bdd::k_false ? 1 : 0 );

                    if ( is_set != c_bdd::k_false )
                        with = is_set;
                }

                out.push_back( value );

                open = bdd.land( open, bdd.lnot( has_value( *bits, value ) ) );
            }

            if ( bdd.overflow( ) )
                return { .m_overflow = true };

            std::ranges::reverse( out );

            return { .m_values = std::move( out ) };
        }

    } // namespace

    std::optional< std::vector< std::uint64_t > > values_of(
        const c_arena&                  arena,
        const id_t                      e,
        const std::span< const fact_t > facts,
        const std::size_t               most,
        const std::size_t               max_nodes ) {
        const auto own{ symbols_in( arena, e ) };
        auto       symbols{ own };
        const auto related{ facts_about( arena, facts, symbols ) };

        auto out{ find( arena, e, related, symbols, most, max_nodes ) };

        if ( !out.m_overflow || symbols.size( ) == own.size( ) )
            return std::move( out.m_values );

        // the blaster passes over whatever names a symbol it was not given
        return find( arena, e, related, own, most, max_nodes ).m_values;
    }

} // namespace devmp::symbolic::solver
