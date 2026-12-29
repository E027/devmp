#include "call_conditions.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <set>
#include <span>

#include "arch/registers.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/bit_blaster.hpp"
#include "symbolic/solver/conditions.hpp"

namespace devmp::devirt::recovery {

    namespace {

        /// @brief the symbols of @p root with their widths. none if one of them is no input
        [[nodiscard]] std::optional< symbolic::symbols_t > inputs_of(
            const symbolic::c_arena& arena, const symbolic::id_t root ) {
            std::set< std::string > names{ };

            arena.collect_symbols( root, names );

            symbolic::symbols_t out{ };

            for ( const auto& name : names ) {
                const auto width{ width_of_input( name ) };

                if ( !width )
                    return std::nullopt;

                out.emplace_back( name, *width );
            }

            return out;
        }

    } // namespace

    symbolic::id_t c_call_conditions::plain( const symbolic::id_t c ) {
        if ( const auto known{ m_plain.find( c ) }; known != m_plain.end( ) )
            return known->second;

        const auto symbols{ inputs_of( m_arena, c ) };
        const auto out{ symbols && m_work < m_limits.m_plain
                            ? symbolic::solver::readable_condition( m_arena, *symbols, c, m_work, m_table_values )
                            : c };

        m_plain.emplace( c, out );

        return out;
    }

    symbolic::id_t c_call_conditions::negation( const symbolic::id_t c ) {
        return m_arena.compare( symbolic::e_kind::cmp_eq, c, m_arena.constant( 0, m_arena.at( c ).m_width ) );
    }

    std::expected< std::optional< symbolic::bindings_t >, std::string > c_call_conditions::solve(
        const std::vector< symbolic::id_t >& conditions, const symbolic::bindings_t& defaults ) {
        using found_t = std::optional< symbolic::bindings_t >;

        const auto all{ symbolic::conjunction( m_arena, conditions ) };

        if ( const auto& n{ m_arena.at( all ) }; n.m_kind == symbolic::e_kind::constant )
            return n.m_value != 0 ? found_t{ defaults } : found_t{ };

        const auto symbols{ inputs_of( m_arena, all ) };

        if ( !symbols )
            return std::unexpected( "it takes a value the solver has no bits for" );

        symbolic::solver::c_bit_blaster blaster{ m_arena, *symbols, m_limits.m_diagram, m_table_values };

        const auto made{ blaster.blast( all ) };

        if ( !made )
            return std::unexpected( "the decision is too hard for the solver" );

        if ( std::ranges::all_of( *made, []( const auto b ) { return b == symbolic::solver::c_bdd::k_false; } ) )
            return found_t{ };

        auto values{ blaster.satisfying( all, defaults ) };

        if ( !values )
            return std::unexpected( "the decision is too hard for the solver" );

        return found_t{ std::move( *values ) };
    }

    std::expected< std::vector< symbolic::bindings_t >, std::string > c_call_conditions::solve_near(
        const std::vector< symbolic::id_t >&          conditions,
        const symbolic::bindings_t&                   defaults,
        const std::map< std::string, std::uint64_t >& pointers ) {
        constexpr unsigned k_page_bits{ 12 };
        using arch::k_word;

        const auto any{ solve( conditions, defaults ) };

        if ( !any )
            return std::unexpected( any.error( ) );

        std::vector< symbolic::bindings_t > out{ };

        if ( !*any )
            return out;

        for ( const auto bits : { 0U, k_page_bits } ) {
            auto with_pointers{ conditions };

            for ( const auto& [ name, value ] : pointers ) {
                const auto cut{ is_lent_code( value ) ? 0U : bits }; // a function is at one address
                const auto of{ m_arena.binary(
                    symbolic::e_kind::shr, m_arena.symbol( name, k_word ), m_arena.constant( cut, k_word ) ) };

                with_pointers.push_back(
                    m_arena.compare( symbolic::e_kind::cmp_eq, of, m_arena.constant( value >> cut, k_word ) ) );
            }

            if ( const auto near{ solve( with_pointers, defaults ) };
                 near && *near && !std::ranges::contains( out, **near ) )
                out.push_back( **near );
        }

        if ( !std::ranges::contains( out, **any ) )
            out.push_back( **any );

        return out;
    }

    std::vector< symbolic::id_t > c_call_conditions::without_loads( std::vector< symbolic::id_t > conditions ) {
        constexpr std::size_t k_of_constants{ 1'000'000'000 }; // past the numbers of a run's reads

        symbolic::c_walk                                     left{ };
        std::unordered_map< symbolic::id_t, symbolic::id_t > memo{ };

        left.add_range( conditions );

        while ( const auto e{ left.next( ) } ) {
            // copied: a new symbol moves the nodes
            const auto n{ m_arena.at( *e ) };

            if ( n.m_kind == symbolic::e_kind::load )
                memo.emplace(
                    *e, m_arena.symbol( std::format( "m{}_{}", k_of_constants + *e, n.m_width ), n.m_width ) );
            else
                left.add_range( symbolic::operands( n ) );
        }

        for ( auto& c : conditions )
            c = m_arena.substitute( c, { }, memo );

        return conditions;
    }

    std::optional< bool > c_call_conditions::impossible( const std::vector< symbolic::id_t >& conditions ) {
        if ( const auto any{ solve( conditions, { } ) } )
            return !any->has_value( );

        const auto any{ solve( without_loads( conditions ), { } ) };

        return any && !any->has_value( ) ? std::optional{ true } : std::nullopt;
    }

    std::optional< bool > c_call_conditions::never_both( const symbolic::id_t a, const symbolic::id_t b ) {
        const auto key{ std::minmax( a, b ) };

        if ( const auto known{ m_apart.find( key ) }; known != m_apart.end( ) )
            return known->second;

        const auto out{ impossible( { plain( a ), plain( b ) } ) };

        m_apart.emplace( key, out );

        return out;
    }

    const c_call_conditions::names_t& c_call_conditions::symbols_of( const symbolic::id_t e ) {
        const auto [ it, added ]{ m_symbols.try_emplace( e ) };

        if ( added )
            m_arena.collect_symbols( e, it->second );

        return it->second;
    }

    std::vector< symbolic::id_t > c_call_conditions::related_to_last(
        const std::vector< symbolic::id_t >& conditions ) {
        std::vector< symbolic::id_t > out{ conditions.back( ) };
        std::vector< bool >           taken( conditions.size( ) );
        auto                          about{ symbols_of( conditions.back( ) ) };

        const auto known{ [ &about ]( const std::string& s ) { return about.contains( s ); } };

        taken.back( ) = true;

        for ( auto more{ true }; more; ) {
            more = false;

            for ( std::size_t i{ }; i < conditions.size( ); ++i ) {
                if ( taken[ i ] )
                    continue;

                if ( const auto& symbols{ symbols_of( conditions[ i ] ) }; std::ranges::any_of( symbols, known ) ) {
                    taken[ i ] = more = true;

                    about.insert( symbols.begin( ), symbols.end( ) );
                    out.push_back( conditions[ i ] );
                }
            }
        }

        return out;
    }

} // namespace devmp::devirt::recovery
