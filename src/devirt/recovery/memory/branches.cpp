#include "branches.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <iterator>
#include <ranges>
#include <set>
#include <utility>

#include "arch/registers.hpp"
#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/comparison.hpp"

namespace devmp::devirt::recovery {

    using symbolic::e_kind;
    using symbolic::id_t;
    using symbolic::k_none;
    using symbolic::solver::c_bit_blaster;

    namespace {

        constexpr std::uint8_t k_half_word{ 4 };

        /// a product has no small diagram. after that many proofs which failed over their size there are no more
        constexpr std::size_t k_max_too_large{ 8 };

    } // namespace

    bool same_outcome( const model::native_branch_t& a, const model::native_branch_t& b ) {
        return a.m_target == b.m_target && a.m_next == b.m_next && a.m_result == b.m_result && a.m_stores == b.m_stores;
    }

    bool c_branch_simplifier::simplify( std::vector< draft_t >& branches ) {
        for ( auto& b : branches )
            for ( auto& t : b.m_terms )
                t.m_id = plain( without_loads( t.m_id ) );

        for ( auto& b : branches )
            drop_reach( b, branches );

        for ( auto& b : branches )
            drop_implied( b.m_terms );

        const auto covered{ cover_everything( branches ) };

        for ( auto& b : branches )
            for ( const auto& t : b.m_terms )
                b.m_branch.m_terms.push_back( with_loads( t.m_id ) );

        return covered;
    }

    void c_branch_simplifier::drop_reach( draft_t& branch, const std::vector< draft_t >& all ) {
        auto fewer{ branch.m_terms };

        if ( std::erase_if( fewer, []( const term_t& t ) { return t.m_is_reach; } ) == 0 )
            return;

        const auto stays_apart{ [ & ]( const draft_t& other ) {
            if ( &other == &branch || same_outcome( other.m_branch, branch.m_branch ) )
                return true;

            const auto its{ conjunction( other.m_terms ) };

            return never( m_arena.binary( e_kind::bit_and, conjunction( fewer ), its ) );
        } };

        if ( std::ranges::all_of( all, stays_apart ) )
            branch.m_terms = std::move( fewer );
    }

    void c_branch_simplifier::drop_implied( std::vector< term_t >& terms ) {
        // the longest first. it is most likely arithmetic on flags, over what a shorter one compares
        std::vector< std::size_t > order{ std::from_range, std::views::iota( std::size_t{ }, terms.size( ) ) };

        std::ranges::sort( order, std::ranges::greater{ }, [ & ]( const std::size_t i ) {
            return size_of( m_arena, terms[ i ].m_id );
        } );

        for ( const auto i : order ) {
            const auto id{ std::exchange( terms[ i ].m_id, k_none ) };
            const auto fails{ negated( id ) };

            if ( !never( m_arena.binary( e_kind::bit_and, conjunction( terms ), fails ) ) )
                terms[ i ].m_id = id;
        }

        std::erase_if( terms, []( const term_t& t ) { return t.m_id == k_none; } );
    }

    bool c_branch_simplifier::cover_everything( const std::vector< draft_t >& branches ) {
        auto none{ m_arena.constant( 1, 1 ) };

        for ( const auto& b : branches )
            none = m_arena.binary( e_kind::bit_and, none, negated( conjunction( b.m_terms ) ) );

        return never( none );
    }

    id_t c_branch_simplifier::plain( const id_t e ) {
        if ( const auto done{ m_plain.find( e ) }; done != m_plain.end( ) )
            return done->second;

        const auto needed{ without_idle_symbols( e ) };
        const auto out{ comparison( needed ).or_else( [ & ] { return sign_test( needed ); } ).value_or( needed ) };

        m_plain.emplace( e, out );

        return out;
    }

    id_t c_branch_simplifier::without_idle_symbols( const id_t e ) {
        const auto symbols{ symbols_of( e ) };

        if ( symbols.size( ) < 2 )
            return e;

        auto out{ e };

        for ( const auto& [ name, width ] : symbols ) {
            memo_t     memo{ };
            const auto less{ m_arena.substitute( out, { { name, m_arena.constant( 0, width ) } }, memo ) };
            const auto as_before{ bit_of( out ) };

            if ( never( m_arena.binary( e_kind::bit_xor, bit_of( less ), as_before ) ) )
                out = less;
        }

        return out;
    }

    std::optional< id_t > c_branch_simplifier::comparison( const id_t e ) {
        if ( m_comparisons_too_large >= k_max_too_large || m_proof_nodes == 0 )
            return std::nullopt;

        c_bit_blaster proof{ m_arena, symbols_of( e ), max_nodes( ) };
        const auto    out{ symbolic::solver::simple_condition( m_arena, proof, e ) };

        count( proof, m_comparisons_too_large );

        return out;
    }

    std::optional< id_t > c_branch_simplifier::sign_test( const id_t e ) {
        if ( symbols_of( e ).size( ) != 1 )
            return std::nullopt;

        for ( const auto part : parts_of( e, k_half_word, arch::k_word ) )
            for ( const auto kind : { e_kind::cmp_sge, e_kind::cmp_slt } ) {
                const auto test{ m_arena.compare( kind, part, m_arena.constant( 0, m_arena.at( part ).m_width ) ) };

                if ( size_of( m_arena, test ) >= size_of( m_arena, e ) )
                    continue;

                const auto wanted{ bit_of( e ) };

                if ( never( m_arena.binary( e_kind::bit_xor, bit_of( test ), wanted ) ) )
                    return test;
            }

        return std::nullopt;
    }

    id_t c_branch_simplifier::value( const id_t e ) {
        if ( e == k_none )
            return k_none;

        symbolic::c_walk nodes{ e };

        while ( const auto x{ nodes.next( ) } )
            if ( !find_extension( *x ) )
                nodes.add_range( symbolic::operands( m_arena.at( *x ) ) );

        auto memo{ m_extended };

        return m_arena.substitute( e, { }, memo );
    }

    bool c_branch_simplifier::find_extension( const id_t e ) {
        const auto& n{ m_arena.at( e ) };

        if ( n.m_kind != e_kind::bit_or || n.m_width != arch::k_word || m_no_extension.contains( e ) )
            return false;

        if ( m_extended.contains( e ) )
            return true;

        const auto whole{ without_loads( e ) };

        if ( symbols_of( whole ).size( ) == 1 ) {
            const auto sign{ m_arena.constant( 0x8000'0000, arch::k_word ) };

            for ( const auto part : may_extend_to( whole, parts_of( whole, k_half_word, k_half_word ) ) ) {
                const auto flipped{ m_arena.binary( e_kind::bit_xor, m_arena.extract( part, arch::k_word ), sign ) };
                const auto extended{ m_arena.binary( e_kind::sub, flipped, sign ) };

                if ( size_of( m_arena, extended ) < size_of( m_arena, whole )
                     && never( m_arena.compare( e_kind::cmp_ne, whole, extended ) ) ) {
                    m_extended.emplace( e, with_loads( extended ) );

                    return true;
                }
            }
        }

        m_no_extension.insert( e );

        return false;
    }

    std::vector< id_t > c_branch_simplifier::parts_of(
        const id_t e, const std::uint8_t least, const std::uint8_t most ) const {
        constexpr std::size_t k_max_parts{ 32 };

        std::vector< id_t > nodes{ };
        symbolic::c_walk    left{ e };

        while ( const auto x{ left.next( ) } ) {
            nodes.push_back( *x );
            left.add_range( symbolic::operands( m_arena.at( *x ) ) );
        }

        std::ranges::sort( nodes ); // operands come before what is computed from them

        // to know the size of an expression, all of it has to be walked through. it is larger than its operands, which
        // is enough to leave out most of them
        std::unordered_map< id_t, std::size_t >    at_least{ { k_none, 0 } };
        std::set< std::pair< std::size_t, id_t > > smallest{ };

        for ( const auto x : nodes ) {
            const auto& n{ m_arena.at( x ) };
            const auto  of_operand{ [ & ]( const id_t o ) { return at_least.at( o ); } };
            auto        size{ 1 + std::ranges::max( symbolic::operands( n ) | std::views::transform( of_operand ) ) };

            const auto fits{
                n.m_width >= least && n.m_width <= most && n.m_kind != e_kind::constant && n.m_kind != e_kind::select };

            if ( fits && ( smallest.size( ) < k_max_parts || size < smallest.rbegin( )->first ) ) {
                size = size_of( m_arena, x );

                smallest.emplace( size, x );

                if ( smallest.size( ) > k_max_parts )
                    smallest.erase( std::prev( smallest.end( ) ) );
            }

            at_least.emplace( x, size );
        }

        return { std::from_range, smallest | std::views::values };
    }

    std::vector< id_t > c_branch_simplifier::may_extend_to( const id_t whole, const std::vector< id_t >& parts ) {
        constexpr int k_samples{ 4 };

        // computed together, they have most of their nodes in common
        auto roots{ parts };

        roots.push_back( whole );

        const symbolic::c_compiled program{ m_arena, roots };
        symbolic::values_t         symbols( program.symbols( ).size( ) );
        symbolic::values_t         values{ };
        std::vector< std::size_t > left{ std::from_range, std::views::iota( std::size_t{ }, parts.size( ) ) };

        for ( int s{ }; s < k_samples; ++s ) {
            for ( auto& v : symbols )
                v = sample( s % 2 != 0 );

            program.run( symbols, m_arena.constant_memory( ), values );

            const auto expected{ program.root( parts.size( ), values ) };

            std::erase_if( left, [ & ]( const std::size_t i ) {
                const auto low{ program.root( i, values ) };

                return low
                    && expected
                    && static_cast< std::uint64_t >( std::int64_t{ static_cast< std::int32_t >( *low ) } ) != *expected;
            } );
        }

        return { std::from_range, left | std::views::transform( [ & ]( const std::size_t i ) { return parts[ i ]; } ) };
    }

    id_t c_branch_simplifier::without_loads( const id_t e ) {
        symbolic::c_walk nodes{ e };

        while ( const auto x{ nodes.next( ) } ) {
            const auto& n{ m_arena.at( *x ) };

            if ( n.m_kind != e_kind::load ) {
                nodes.add_range( symbolic::operands( n ) );
            }
            else if ( !m_symbol_of.contains( *x ) ) {
                const auto name{ std::format( "memory {}", m_symbol_of.size( ) ) };

                m_load_of.emplace( name, *x );
                m_symbol_of.emplace( *x, m_arena.symbol( name, n.m_width ) );
            }
        }

        auto memo{ m_symbol_of };

        return m_arena.substitute( e, { }, memo );
    }

    id_t c_branch_simplifier::with_loads( const id_t e ) {
        memo_t memo{ };

        return m_arena.substitute( e, m_load_of, memo );
    }

    symbolic::symbols_t c_branch_simplifier::symbols_of( const id_t e ) const {
        symbolic::symbols_t out{ };
        symbolic::c_walk    nodes{ e };

        while ( const auto x{ nodes.next( ) } ) {
            const auto& n{ m_arena.at( *x ) };

            if ( n.m_kind == e_kind::symbol && !std::ranges::contains( out, n.m_symbol, &symbolic::symbol_t::m_name ) )
                out.emplace_back( n.m_symbol, n.m_width );

            nodes.add_range( symbolic::operands( n ) );
        }

        return out;
    }

    bool c_branch_simplifier::never( const id_t e ) {
        if ( const auto value{ m_arena.constant_of( e ) } )
            return *value == 0;

        if ( m_too_large >= k_max_too_large || m_proof_nodes == 0 )
            return false;

        // most questions are answered by some values already
        constexpr int k_samples{ 32 };
        const auto    symbols{ symbols_of( e ) };

        for ( int s{ }; s < k_samples; ++s ) {
            symbolic::bindings_t values{ };

            for ( const auto& [ name, width ] : symbols )
                values[ name ] = sample( s % 2 != 0 ) & symbolic::width_mask( width );

            if ( m_arena.evaluate( e, values ).value_or( 0 ) != 0 )
                return false;
        }

        c_bit_blaster proof{ m_arena, symbols, max_nodes( ) };
        const auto    is_zero{ proof.equivalent( e, m_arena.constant( 0, 1 ) ) };

        count( proof, m_too_large );

        return is_zero.value_or( false ) && !proof.bdd( ).overflow( );
    }

    id_t c_branch_simplifier::bit_of( const id_t e ) {
        const auto one{ m_arena.constant( 1, 1 ) };

        return m_arena.binary( e_kind::bit_and, m_arena.extract( e, 1 ), one );
    }

    id_t c_branch_simplifier::negated( const id_t e ) {
        return symbolic::negation( m_arena, bit_of( e ) );
    }

    id_t c_branch_simplifier::conjunction( const std::vector< term_t >& terms ) {
        auto out{ m_arena.constant( 1, 1 ) };

        for ( const auto& t : terms )
            if ( t.m_id != k_none )
                out = m_arena.binary( e_kind::bit_and, out, bit_of( t.m_id ) );

        return out;
    }

    std::size_t c_branch_simplifier::max_nodes( ) const noexcept {
        constexpr std::size_t k_max_nodes{ 3'000'000 };

        return std::min( k_max_nodes, m_proof_nodes );
    }

    void c_branch_simplifier::count( const c_bit_blaster& proof, std::size_t& too_large ) {
        too_large += proof.bdd( ).overflow( ) ? 1 : 0;
        m_proof_nodes -= std::min( m_proof_nodes, proof.bdd( ).size( ) );
    }

} // namespace devmp::devirt::recovery
