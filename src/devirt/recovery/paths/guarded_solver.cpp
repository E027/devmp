#include "guarded_solver.hpp"

#include <algorithm>
#include <format>
#include <unordered_set>

#include "diagnostics/profile.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    using symbolic::id_t;
    using symbolic::k_none;
    using symbolic::solver::c_bdd;
    using symbolic::solver::c_bit_blaster;

    namespace {

        /// @brief whether @p e is the same for every input
        [[nodiscard]] bool is_fixed( const symbolic::c_arena& arena, const id_t e ) {
            constexpr std::size_t k_max_visits{ 100'000 };

            symbolic::c_walk walk{ e };

            while ( const auto id{ walk.next( ) } ) {
                const auto& n{ arena.at( *id ) };

                if ( n.m_kind == symbolic::e_kind::symbol
                     || n.m_kind == symbolic::e_kind::unknown
                     || walk.seen( ) > k_max_visits )
                    return false;

                walk.add_range( symbolic::operands( n ) );
            }

            return true;
        }

        /// @brief whether @p guard says @p c itself
        [[nodiscard]] bool has_conjunct( const symbolic::c_arena& arena, const id_t guard, const id_t c ) {
            symbolic::c_walk walk{ guard };

            while ( const auto id{ walk.next( ) } ) {
                if ( *id == c )
                    return true;

                if ( const auto two{ symbolic::both_of( arena, *id ) } ) {
                    walk.add( two->first );
                    walk.add( two->second );
                }
            }

            return false;
        }

        /// @brief whether nothing below @p kind helps: it has no operands or no diagram
        [[nodiscard]] bool is_opaque( const symbolic::e_kind kind ) noexcept {
            return symbolic::is_leaf( kind )
                || symbolic::is_division( kind )
                || kind == symbolic::e_kind::load
                || kind == symbolic::e_kind::mul;
        }

        /// @brief about @p most nodes, those nearest to @p top
        [[nodiscard]] std::vector< id_t > nearest_to(
            const symbolic::c_arena& arena, const id_t top, const std::size_t most ) {
            std::vector< id_t >        out{ top };
            std::unordered_set< id_t > inside{ top };

            for ( std::size_t i{ }; i < out.size( ) && out.size( ) < most; ++i ) {
                const auto& n{ arena.at( out[ i ] ) };

                if ( is_opaque( n.m_kind ) )
                    continue;

                for ( const auto operand : symbolic::operands( n ) )
                    if ( operand != k_none && inside.insert( operand ).second )
                        out.push_back( operand );
            }

            return out;
        }

        /// @brief @p top made of @p nodes only. where one has an operand that is not among them, a new symbol stands
        ///        for it, which is added to @p symbols
        [[nodiscard]] id_t cut_below(
            symbolic::c_arena& arena, std::vector< id_t > nodes, const id_t top, symbolic::symbols_t& symbols ) {
            std::unordered_map< id_t, id_t > now{ { k_none, k_none } };

            // operands first, their ids are lower
            std::ranges::sort( nodes );

            for ( const auto id : nodes ) {
                const auto n{ arena.at( id ) };
                auto       operands{ symbolic::operands( n ) };

                if ( n.m_kind == symbolic::e_kind::constant || n.m_kind == symbolic::e_kind::symbol ) {
                    now[ id ] = id;
                }
                else if ( !is_opaque( n.m_kind )
                          && std::ranges::all_of( operands, [ & ]( const id_t o ) { return now.contains( o ); } ) ) {
                    for ( auto& o : operands )
                        o = now.at( o );

                    now[ id ] = arena.with_operands( n, operands );
                }
                else {
                    auto name{ std::format( "cut{}", id ) };

                    now[ id ] = arena.symbol( name, n.m_width );

                    symbols.emplace_back( std::move( name ), n.m_width );
                }
            }

            return now.at( top );
        }

    } // namespace

    template < class Query >
    auto c_guarded_solver::ask( const id_t guard, const id_t goal, const Query& query )
        -> std::invoke_result_t< const Query&, c_bit_blaster& > {
        constexpr std::size_t k_max_kept{ 2'000'000 }; // nodes of a diagram that is still used for the next question

        const auto admits_all{ m_arena.constant_of( guard ).has_value( ) };

        if ( is_too_large( goal ) && ( admits_all || is_too_large( guard ) ) )
            return { };

        const auto has_room{ [ this ] { return !m_blaster->bdd( ).overflow( ); } };

        const auto is_used{ m_blaster && has_room( ) && m_blaster->bdd( ).size( ) <= k_max_kept };

        if ( !is_used )
            m_blaster = std::make_unique< c_bit_blaster >( m_arena, m_symbols );

        auto answer{ query( *m_blaster ) };

        if ( is_used && !has_room( ) ) {
            m_blaster = std::make_unique< c_bit_blaster >( m_arena, m_symbols );
            answer    = query( *m_blaster );
        }

        if ( has_room( ) && ( admits_all || m_blaster->blast( goal ) || !has_room( ) ) )
            return answer;
        if ( admits_all )
            return { };

        m_blaster.reset( );

        // behind the bounds check of a switch a read is a choice between the entries of its table, without the check it
        // may read all constant data there is. the answers stay exact: the questions are about these inputs only
        c_bit_blaster restricted{ m_arena, m_symbols };

        if ( !restrict_to( restricted, guard ) ) {
            if ( restricted.bdd( ).overflow( ) )
                m_too_large.insert( guard );

            return { };
        }

        answer = query( restricted );

        if ( restricted.bdd( ).overflow( ) )
            return { };

        return answer;
    }

    bool c_guarded_solver::restrict_to( c_bit_blaster& blaster, const id_t guard ) {
        auto& bdd{ blaster.bdd( ) };
        auto  care{ c_bdd::k_true };

        // one after the other, because some have a diagram only under those before: a switch checks its index and reads
        // where the case begins after that
        for ( const auto c : symbolic::conjuncts( m_arena, m_arena.extract( guard, 1 ) ) ) {
            const auto bits{ blaster.blast( c ) };

            if ( !bits || bdd.overflow( ) )
                return false;

            auto holds{ c_bdd::k_false };

            for ( const auto bit : *bits )
                holds = bdd.lor( holds, bit );

            if ( const auto both{ bdd.land( care, holds ) }; both != care ) {
                care = both;

                blaster.restrict_to( care );
            }
        }

        return !bdd.overflow( );
    }

    bool c_guarded_solver::is_too_large( const id_t e ) const {
        if ( m_too_large.empty( ) )
            return false;

        const auto       lowest{ *m_too_large.begin( ) };
        symbolic::c_walk walk{ e };

        while ( const auto id{ walk.next( ) } ) {
            if ( m_too_large.contains( *id ) )
                return true;

            // the ids of operands are lower, so nothing below the lowest one contains it
            if ( *id > lowest )
                walk.add_range( symbolic::operands( m_arena.at( *id ) ) );
        }

        return false;
    }

    std::optional< bool > c_guarded_solver::implied( const id_t guard, const id_t c ) {
        const auto key{ ( std::uint64_t{ guard } << 32 ) | c };

        if ( const auto it{ m_implied.find( key ) }; it != m_implied.end( ) )
            return it->second;

        const auto out{ prove_implied( guard, c ) };

        m_implied.emplace( key, out );

        return out;
    }

    std::optional< bool > c_guarded_solver::prove_implied( const id_t guard, const id_t c ) {
        const diagnostics::profile::c_scope scope{ diagnostics::profile::e_stage::merge_implied };

        // most are pointers into the context of the VM, which are the same in every call
        if ( is_fixed( m_arena, c ) )
            return m_arena.evaluate( c, { } ).transform( []( const std::uint64_t v ) { return ( v & 1U ) != 0; } );
        if ( has_conjunct( m_arena, guard, c ) )
            return true;

        const auto admits{ m_arena.extract( guard, 1 ) };
        const auto holds{ m_arena.extract( c, 1 ) };

        for ( const auto& input : m_recorded )
            if ( m_arena.evaluate( admits, input ).value_or( 0 ) != 0 && m_arena.evaluate( holds, input ) == 0U )
                return false;

        const auto fails{ symbolic::negation( m_arena, c ) };
        const auto counter{ m_arena.binary( symbolic::e_kind::bit_and, admits, fails ) };

        return ask( guard, counter, [ & ]( c_bit_blaster& blaster ) -> std::optional< bool > {
            if ( !blaster.blast( counter ) )
                return std::nullopt;

            return !blaster.satisfying( counter, { } );
        } );
    }

    std::size_t c_guarded_solver::implied_prefix( const id_t guard, const std::span< const id_t > conditions ) {
        constexpr std::size_t k_few{ 8 };

        if ( conditions.size( ) <= k_few )
            return 0;

        std::vector< id_t > first_ones{ }; // at i: that the first i + 1 of them hold

        first_ones.reserve( conditions.size( ) );

        for ( const auto c : conditions )
            first_ones.push_back(
                first_ones.empty( )
                    ? m_arena.extract( c, 1 )
                    : m_arena.binary( symbolic::e_kind::bit_and, first_ones.back( ), m_arena.extract( c, 1 ) ) );

        const auto all{ implied( guard, first_ones.back( ) ) };

        if ( !all )
            return 0;
        if ( *all )
            return conditions.size( );

        std::size_t hold{ };
        std::size_t fail{ conditions.size( ) };

        while ( fail - hold > 1 ) {
            const auto middle{ hold + ( fail - hold ) / 2 };
            const auto answer{ implied( guard, first_ones[ middle - 1 ] ) };

            if ( !answer )
                return 0;

            ( *answer ? hold : fail ) = middle;
        }

        return hold;
    }

    bool c_guarded_solver::holds_by_its_top( const id_t c ) {
        constexpr std::size_t k_max_nodes{ 1'000'000 };

        const diagnostics::profile::c_scope scope{ diagnostics::profile::e_stage::merge_implied };
        const auto                          condition{ m_arena.extract( c, 1 ) };

        if ( !holds_for_random( condition ) )
            return false;

        for ( const std::size_t most : { 64U, 256U, 1024U, 4096U, 16'384U } ) {
            auto       nodes{ nearest_to( m_arena, condition, most ) };
            const auto is_whole{ nodes.size( ) < most };
            auto       symbols{ m_symbols };

            // what holds whatever the cut off parts are, holds for what they really are
            const auto fails{
                symbolic::negation( m_arena, cut_below( m_arena, std::move( nodes ), condition, symbols ) ) };

            c_bit_blaster blaster{ m_arena, std::move( symbols ), k_max_nodes };

            const auto bits{ blaster.blast( fails ) };

            if ( blaster.bdd( ).overflow( ) )
                return false;
            if ( bits && std::ranges::all_of( *bits, []( const auto bit ) { return bit == c_bdd::k_false; } ) )
                return true;
            if ( is_whole )
                return false;
        }

        return false;
    }

    bool c_guarded_solver::holds_for_random( const id_t c ) const {
        std::mt19937_64 random{ 0x2545'F491'4F6C'DD1DULL };

        for ( int tries{ }; tries < 64; ++tries )
            if ( m_arena.evaluate( c, random_input( random ) ).value_or( 0 ) == 0 )
                return false;

        return true;
    }

    symbolic::bindings_t c_guarded_solver::random_input( std::mt19937_64& random ) const {
        symbolic::bindings_t out{ };

        for ( const auto& [ name, width ] : m_symbols )
            out[ name ] = random( ) & symbolic::width_mask( width );

        return out;
    }

    std::optional< std::vector< std::uint64_t > > c_guarded_solver::values_of(
        const id_t guard, const id_t e, const std::size_t most ) {
        const diagnostics::profile::c_scope scope{ diagnostics::profile::e_stage::merge_values };

        return ask( guard, e, [ & ]( c_bit_blaster& blaster ) -> std::optional< std::vector< std::uint64_t > > {
            const auto                   width{ m_arena.at( e ).m_width };
            auto                         others{ m_arena.extract( guard, 1 ) };
            std::vector< std::uint64_t > out{ };

            while ( out.size( ) < most ) {
                if ( !blaster.blast( others ) )
                    return std::nullopt;

                const auto input{ blaster.satisfying( others, { } ) };

                if ( !input )
                    break;

                const auto value{ m_arena.evaluate( e, *input ) };

                if ( !value )
                    return std::nullopt;

                out.push_back( *value );

                others = m_arena.binary(
                    symbolic::e_kind::bit_and, others,
                    m_arena.compare( symbolic::e_kind::cmp_ne, e, m_arena.constant( *value, width ) ) );
            }

            return out;
        } );
    }

    std::optional< symbolic::bindings_t > c_guarded_solver::solve(
        const id_t guard, const id_t c, const symbolic::bindings_t& near ) {
        const diagnostics::profile::c_scope scope{ diagnostics::profile::e_stage::merge_solve };

        const auto goal{
            m_arena.binary( symbolic::e_kind::bit_and, m_arena.extract( guard, 1 ), m_arena.extract( c, 1 ) ) };

        return ask( guard, goal, [ & ]( c_bit_blaster& blaster ) { return blaster.satisfying( goal, near ); } );
    }

    std::optional< symbolic::bindings_t > c_guarded_solver::solve_by_trying( const id_t guard, const id_t c ) {
        constexpr int k_max_tries{ 1024 };

        const auto goal{ symbolic::both( m_arena, guard, c ) };
        const auto is_met{
            [ & ]( const symbolic::bindings_t& input ) { return m_arena.evaluate( goal, input ).value_or( 0 ) != 0; } };

        if ( const auto it{ std::ranges::find_if( m_recorded, is_met ) }; it != m_recorded.end( ) )
            return *it;

        std::mt19937_64 random{ 0x9E37'79B9'7F4A'7C15ULL ^ m_recorded.size( ) };

        for ( int tries{ }; tries < k_max_tries; ++tries )
            if ( auto input{ random_input( random ) }; is_met( input ) )
                return input;

        return std::nullopt;
    }

} // namespace devmp::devirt::recovery
