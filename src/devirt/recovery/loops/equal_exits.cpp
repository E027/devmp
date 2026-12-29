#include "equal_exits.hpp"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <ranges>
#include <utility>

#include "symbolic/solver/conditions.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using symbolic::k_none;

        [[nodiscard]] bool is_always( const symbolic::c_arena& arena, const symbolic::id_t condition ) {
            return arena.constant_of( condition ).value_or( 0 ) != 0;
        }

        [[nodiscard]] std::vector< symbolic::id_t > terms_of(
            const symbolic::c_arena& arena, const symbolic::id_t condition ) {
            auto out{ symbolic::conjuncts( arena, condition ) };

            std::erase_if( out, [ & ]( const symbolic::id_t e ) { return is_always( arena, e ); } );

            return out;
        }

        /// @brief whether one is a comparison and the other one its negation
        [[nodiscard]] bool are_opposite(
            const symbolic::c_arena& arena, const symbolic::id_t a, const symbolic::id_t b ) {
            const auto bare{ [ & ]( const symbolic::id_t id ) -> const symbolic::node_t& {
                const auto& n{ arena.at( id ) };

                return n.m_kind == symbolic::e_kind::extract ? arena.at( n.m_a ) : n;
            } };

            const auto& x{ bare( a ) };
            const auto& y{ bare( b ) };

            return symbolic::is_comparison( x.m_kind )
                && y.m_kind == symbolic::negated( x.m_kind )
                && x.m_a == y.m_a
                && x.m_b == y.m_b;
        }

        /// @brief whether @p one is not larger than the larger one of the two that it stands for
        [[nodiscard]] bool no_larger(
            const symbolic::c_arena& arena, const symbolic::id_t one, const symbolic::id_t a, const symbolic::id_t b ) {
            return size_of( arena, one ) <= std::max( size_of( arena, a ), size_of( arena, b ) );
        }

        /// @brief @p a where @p condition holds, @p b elsewhere
        [[nodiscard]] std::optional< std::vector< symbolic::id_t > > chosen(
            symbolic::c_arena&                   arena,
            const symbolic::id_t                 condition,
            const std::vector< symbolic::id_t >& a,
            const std::vector< symbolic::id_t >& b ) {
            std::vector< symbolic::id_t > out{ };

            for ( const auto [ x, y ] : std::views::zip( a, b ) ) {
                if ( x == y ) {
                    out.push_back( x );
                    continue;
                }

                if ( x == k_none || y == k_none )
                    return std::nullopt;

                out.push_back( arena.select( condition, x, y ) );

                if ( !no_larger( arena, out.back( ), x, y ) )
                    return std::nullopt;
            }

            return out;
        }

        /// @brief joins the pairs among @p all that can be joined, until there are no more
        /// @param may_pair whether two of them are worth a try
        /// @param outcome_of what one of them does
        /// @param take makes the first one do what both did. the second one is removed then
        template < typename Way, typename MayPair, typename OutcomeOf, typename Take >
        void join_pairs(
            symbolic::c_arena&  arena,
            std::vector< Way >& all,
            const MayPair&      may_pair,
            const OutcomeOf&    outcome_of,
            const Take&         take ) {
            for ( std::size_t i{ }; i < all.size( ); ++i )
                for ( auto j{ i + 1 }; j < all.size( ); ) {
                    auto one{ may_pair( all[ i ], all[ j ] )
                                  ? joined( arena, outcome_of( all[ i ] ), outcome_of( all[ j ] ) )
                                  : std::nullopt };

                    if ( !one ) {
                        ++j;
                        continue;
                    }

                    take( all[ i ], all[ j ], std::move( *one ) );

                    all.erase( all.begin( ) + static_cast< std::ptrdiff_t >( j ) );
                    j = i + 1; // it is another one now, and may go with one that was passed over
                }
        }

        void join_exits( symbolic::c_arena& arena, std::vector< model::exit_t >& exits ) {
            join_pairs(
                arena, exits, []( const model::exit_t& a, const model::exit_t& b ) { return a.m_from == b.m_from; },
                []( const model::exit_t& x ) {
                    outcome_t out{ x.m_condition, { x.m_result } };

                    out.m_values.append_range( x.m_memory );

                    return out;
                },
                []( model::exit_t& x, const model::exit_t&, const outcome_t& one ) {
                    x.m_condition = one.m_condition;
                    x.m_result    = one.m_values.front( );
                    x.m_memory.assign( std::next( one.m_values.begin( ) ), one.m_values.end( ) );
                } );
        }

        /// @brief @p next without the parts that nothing depends on. they would only keep two paths apart
        [[nodiscard]] std::vector< symbolic::id_t > live_of(
            std::vector< symbolic::id_t > next, const std::vector< model::state_var_t >& state ) {
            for ( const auto [ value, s ] : std::views::zip( next, state ) )
                if ( !s.m_live )
                    value = k_none;

            return next;
        }

    } // namespace

    std::optional< outcome_t > joined( symbolic::c_arena& arena, const outcome_t& a, const outcome_t& b ) {
        if ( a.m_values.size( ) != b.m_values.size( ) )
            return std::nullopt;

        auto of_a{ terms_of( arena, a.m_condition ) };
        auto of_b{ terms_of( arena, b.m_condition ) };

        std::vector< symbolic::id_t > common{ };

        std::erase_if( of_a, [ & ]( const symbolic::id_t term ) {
            const auto it{ std::ranges::find( of_b, term ) };

            if ( it == of_b.end( ) )
                return false;

            of_b.erase( it );
            common.push_back( term );

            return true;
        } );

        for ( const auto [ decision, other ] : std::views::cartesian_product( of_a, of_b ) ) {
            if ( !are_opposite( arena, decision, other ) )
                continue;

            const auto rest_of{ [ & ]( std::vector< symbolic::id_t > terms, const symbolic::id_t without ) {
                std::erase( terms, without );

                return symbolic::conjunction( arena, terms );
            } };

            const auto rest_a{ rest_of( of_a, decision ) };
            const auto rest_b{ rest_of( of_b, other ) };
            const auto rest{ symbolic::solver::either_condition( arena, decision, rest_a, rest_b ) };

            if ( !no_larger( arena, rest, rest_a, rest_b ) )
                return std::nullopt;

            auto values{ chosen( arena, decision, a.m_values, b.m_values ) };

            if ( !values )
                return std::nullopt;

            if ( !is_always( arena, rest ) )
                common.push_back( rest );

            return outcome_t{ symbolic::conjunction( arena, common ), std::move( *values ) };
        }

        return std::nullopt;
    }

    void join_equal_exits( symbolic::c_arena& arena, model::loop_model_t& loop ) {
        join_pairs(
            arena, loop.m_paths, []( const auto&, const auto& ) { return true; },
            [ & ]( const model::loop_path_t& p ) {
                return outcome_t{ p.m_continue, live_of( p.m_next, loop.m_vars ) };
            },
            []( model::loop_path_t& p, const model::loop_path_t& other, outcome_t one ) {
                p.m_continue = one.m_condition;
                p.m_next     = std::move( one.m_values );
                p.m_observed = std::max( p.m_observed, other.m_observed );
                p.m_address_pins += other.m_address_pins;
                p.m_target_pins += other.m_target_pins;
            } );

        join_exits( arena, loop.m_exits );
    }

    void join_equal_exits( symbolic::c_arena& arena, model::machine_model_t& machine ) {
        join_pairs(
            arena, machine.m_transitions,
            []( const model::transition_t& a, const model::transition_t& b ) {
                return a.m_from == b.m_from && a.m_to == b.m_to;
            },
            [ & ]( const model::transition_t& t ) {
                return outcome_t{ t.m_condition, live_of( t.m_next, machine.m_cuts[ t.m_to ].m_vars ) };
            },
            []( model::transition_t& t, const model::transition_t& other, outcome_t one ) {
                t.m_condition = one.m_condition;
                t.m_next      = std::move( one.m_values );
                t.m_observed += other.m_observed;
            } );

        join_exits( arena, machine.m_exits );
    }

} // namespace devmp::devirt::recovery
