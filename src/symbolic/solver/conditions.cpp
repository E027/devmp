#include "conditions.hpp"

#include <cstddef>
#include <format>
#include <memory>
#include <ranges>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/bit_blaster.hpp"
#include "symbolic/solver/comparison.hpp"
#include "symbolic/solver/needed_bits.hpp"

namespace devmp::symbolic::solver {

    namespace {

        constexpr std::size_t k_max_named{ 6 };
        constexpr std::size_t k_max_nodes{ 400'000 }; ///< of the diagrams for one condition

        /// @brief the outermost selects in @p c. no more than one above k_max_named
        [[nodiscard]] std::vector< id_t > choices_in( const c_arena& arena, const id_t c ) {
            std::vector< id_t > out{ };
            c_walk              walk{ c };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind != e_kind::select ) {
                    walk.add_range( operands( n ) );
                    continue;
                }

                out.push_back( *x );

                if ( out.size( ) > k_max_named )
                    break;
            }

            return out;
        }

        /// @brief @p c as one comparison, or a constant, of @p symbols and @p values. each of the values counts as an
        ///        input that may be anything
        [[nodiscard]] std::optional< id_t > comparison_over(
            c_arena&                                 arena,
            symbols_t                                symbols,
            const std::vector< id_t >&               values,
            const id_t                               c,
            std::uint64_t&                           work,
            const std::shared_ptr< c_table_values >& table_values = nullptr ) {
            std::unordered_map< id_t, id_t >        input_of{ };
            std::unordered_map< std::string, id_t > value_of{ };

            for ( const auto x : values ) {
                const auto name{ std::format( "choice{}", input_of.size( ) ) };
                const auto width{ arena.at( x ).m_width };

                input_of.emplace( x, arena.symbol( name, width ) );
                value_of.emplace( name, x );
                symbols.emplace_back( name, width );
            }

            const auto    over_inputs{ arena.substitute( c, { }, input_of ) };
            c_bit_blaster blaster{ arena, std::move( symbols ), k_max_nodes, table_values };
            const auto    out{ comparison_or_constant( arena, blaster, over_inputs, k_max_named ) };

            work += blaster.bdd( ).operations( );

            if ( !out )
                return std::nullopt;

            std::unordered_map< id_t, id_t > memo{ };

            return arena.substitute( *out, value_of, memo );
        }

        /// @brief the values that all inputs have to go through to reach @p c, the one next to the inputs last
        [[nodiscard]] std::vector< id_t > bottlenecks( const c_arena& arena, const id_t c ) {
            std::vector< id_t > out{ };
            std::set< id_t >    open{ c };

            // an operand has a lower id than what is computed from it. so nothing else that is open leads to the
            // highest
            while ( !open.empty( ) ) {
                const auto x{ *open.rbegin( ) };

                open.erase( x );

                if ( open.empty( ) )
                    out.push_back( x );

                for ( const auto o : operands( arena.at( x ) ) )
                    if ( o != k_none && arena.at( o ).m_kind != e_kind::constant )
                        open.insert( o );
            }

            return out;
        }

        /// @brief @p c where @p condition is @p value, which decides some of @p choices
        [[nodiscard]] id_t decided(
            c_arena& arena, const id_t c, const std::vector< id_t >& choices, const id_t condition, const bool value ) {
            std::unordered_map< id_t, id_t > known{ };

            for ( const auto x : choices )
                if ( const auto& n{ arena.at( x ) }; n.m_a == condition )
                    known.emplace( x, value ? n.m_b : n.m_c );

            const auto& n{ arena.at( condition ) };
            const auto  bare{ n.m_kind == e_kind::extract ? n.m_a : condition };

            // of any other word it is known only that it is 0, or that it is not
            if ( is_comparison( arena.at( bare ).m_kind ) )
                for ( const auto x : { condition, bare } )
                    known.emplace( x, arena.constant( value ? 1 : 0, arena.at( x ).m_width ) );

            return arena.substitute( c, { }, known );
        }

    } // namespace

    id_t needed_condition( c_arena& arena, const id_t c ) {
        constexpr int k_max_rounds{ 8 };
        auto          out{ arena.extract( c, 1 ) };

        // less arithmetic may show that more bits are constant
        for ( int i{ }; i < k_max_rounds; ++i ) {
            const auto next{ needed_bits( arena, out, 1 ) };

            if ( next == out )
                break;

            out = next;
        }

        return out;
    }

    id_t either_condition( c_arena& arena, const id_t c, const id_t a, const id_t b ) {
        if ( a == b )
            return a;

        const auto without_extract{ [ &arena ]( const id_t id ) {
            const auto& n{ arena.at( id ) };
            return n.m_kind == e_kind::extract && is_comparison( arena.at( n.m_a ).m_kind ) ? arena.at( n.m_a ) : n;
        } };

        const auto x{ without_extract( a ) };
        const auto y{ without_extract( b ) };

        if ( x.m_kind == e_kind::constant && y.m_kind == e_kind::constant )
            return arena.compare( x.m_value != 0 ? e_kind::cmp_ne : e_kind::cmp_eq, c, arena.constant( 0, 1 ) );

        const auto is_signed{ x.m_kind == e_kind::cmp_slt
                              || x.m_kind == e_kind::cmp_sle
                              || x.m_kind == e_kind::cmp_sgt
                              || x.m_kind == e_kind::cmp_sge };

        // a select extends the narrower arm with zeroes, which a signed comparison would notice
        if ( is_comparison( x.m_kind ) && x.m_kind == y.m_kind && ( !is_signed || x.m_width == y.m_width ) )
            return arena.compare( x.m_kind, arena.select( c, x.m_a, y.m_a ), arena.select( c, x.m_b, y.m_b ) );

        return arena.select( c, arena.extract( a, 1 ), arena.extract( b, 1 ) );
    }

    id_t readable_condition(
        c_arena&                                 arena,
        const symbols_t&                         symbols,
        const id_t                               c,
        std::uint64_t&                           work,
        const std::shared_ptr< c_table_values >& table_values ) {
        constexpr std::size_t k_max_values{ 4 };

        const auto simple{ [ & ]( const id_t x ) {
            c_bit_blaster blaster{ arena, symbols, k_max_nodes, table_values };
            const auto    out{ simple_condition( arena, blaster, x ) };

            work += blaster.bdd( ).operations( );

            return out;
        } };

        if ( const auto out{ simple( c ) } )
            return *out;

        const auto needed{ needed_condition( arena, c ) };

        if ( needed != c )
            if ( const auto out{ simple( needed ) } )
                return *out;

        for ( const auto x : bottlenecks( arena, needed ) | std::views::reverse | std::views::take( k_max_values ) )
            if ( const auto out{ comparison_over( arena, { }, { x }, needed, work, table_values ) };
                 out && is_comparison( arena.at( *out ).m_kind ) )
                return *out;

        return needed;
    }

    std::optional< id_t > simple_condition_of_choices( c_arena& arena, const symbols_t& symbols, const id_t c ) {
        constexpr std::size_t k_max_splits{ 16 };

        /// a condition that decides a choice. first come the cases where it holds
        struct open_t {
            id_t                  m_condition{ };
            id_t                  m_second{ }; ///< what is left to do for the others
            std::optional< id_t > m_first{ };  ///< the answer for the first ones
        };

        if ( const auto simple{ simple_condition( arena, symbols, c ) } )
            return simple;

        std::vector< open_t > open{ };
        std::size_t           splits{ };
        std::uint64_t         work{ };
        auto                  now{ c };

        while ( true ) {
            now = needed_condition( arena, now );

            const auto            choices{ choices_in( arena, now ) };
            std::optional< id_t > answer{ };

            if ( arena.at( now ).m_kind == e_kind::constant )
                answer = now;
            else if ( choices.size( ) <= k_max_named )
                answer = comparison_over( arena, symbols, choices, now, work );

            if ( !answer ) {
                if ( choices.empty( ) || splits++ == k_max_splits )
                    return std::nullopt;

                const auto condition{ arena.at( choices.front( ) ).m_a };
                const auto first{ decided( arena, now, choices, condition, true ) };

                open.push_back(
                    { .m_condition = condition, .m_second = decided( arena, now, choices, condition, false ) } );

                now = first;
                continue;
            }

            for ( ; !open.empty( ) && open.back( ).m_first; open.pop_back( ) )
                answer = either_condition( arena, open.back( ).m_condition, *open.back( ).m_first, *answer );

            if ( open.empty( ) )
                return answer;

            open.back( ).m_first = answer;

            now = open.back( ).m_second;
        }
    }

} // namespace devmp::symbolic::solver
