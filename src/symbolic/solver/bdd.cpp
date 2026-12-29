#include "bdd.hpp"

#include <algorithm>
#include <limits>
#include <unordered_set>

#include "symbolic/solver/statistics.hpp"

namespace devmp::symbolic::solver {

    constinit thread_local statistics_t g_statistics{ };

    namespace {

        constexpr auto        k_no_variable{ std::numeric_limits< std::uint32_t >::max( ) }; ///< below all of them
        constexpr std::size_t k_first_slots{ 1024 };

        /// @note the tables take the low bits of it, that is why the high ones are mixed in at the end
        [[nodiscard]] std::size_t hash( const std::uint64_t a, const std::uint64_t b, const std::uint64_t c ) noexcept {
            auto h{ ( a * 0x9E37'79B9'7F4A'7C15 ) ^ ( b * 0xC2B2'AE3D'27D4'EB4F ) ^ ( c * 0x1656'67B1'9E37'79F9 ) };

            h ^= h >> 29;
            h *= 0xBF58'476D'1CE4'E5B9;
            h ^= h >> 32;

            return h;
        }

    } // namespace

    c_bdd::c_bdd( const std::size_t max_nodes )
        : m_nodes{ { k_no_variable, k_false, k_false }, { k_no_variable, k_true, k_true } },
          m_unique( k_first_slots, k_false ),
          m_answers( k_first_slots ),
          m_max_nodes{ max_nodes } {}

    std::size_t c_bdd::slot_of( const node_t& n ) const noexcept {
        const auto mask{ m_unique.size( ) - 1 };
        auto       at{ hash( n.m_var, n.m_low, n.m_high ) & mask };

        while ( m_unique[ at ] != k_false && m_nodes[ m_unique[ at ] ] != n )
            at = ( at + 1 ) & mask;

        return at;
    }

    std::size_t c_bdd::slot_of( const question_t& q ) const noexcept {
        const auto mask{ m_answers.size( ) - 1 };
        auto       at{ hash( q.m_f, q.m_g, q.m_h ) & mask };

        while ( m_answers[ at ].m_question.m_f != k_false && m_answers[ at ].m_question != q )
            at = ( at + 1 ) & mask;

        return at;
    }

    void c_bdd::grow_unique( ) {
        m_unique.assign( 2 * m_unique.size( ), k_false );

        for ( auto f{ static_cast< ref_t >( k_constants ) }; f < m_nodes.size( ); ++f )
            m_unique[ slot_of( m_nodes[ f ] ) ] = f;
    }

    void c_bdd::grow_answers( ) {
        std::vector< answer_t > old( 2 * m_answers.size( ) );

        std::swap( old, m_answers );

        for ( const auto& a : old )
            if ( a.m_question.m_f != k_false )
                m_answers[ slot_of( a.m_question ) ] = a;
    }

    c_bdd::ref_t c_bdd::make( const std::uint32_t var, const ref_t low, const ref_t high ) {
        if ( low == high )
            return low;

        const node_t n{ var, low, high };
        auto&        slot{ m_unique[ slot_of( n ) ] };

        if ( slot != k_false )
            return slot;

        if ( m_nodes.size( ) >= m_max_nodes ) {
            m_overflow = true;
            return k_false;
        }

        const auto made{ static_cast< ref_t >( m_nodes.size( ) ) };

        slot = made;

        m_nodes.push_back( n );
        ++g_statistics.m_nodes;

        if ( 2 * ( m_nodes.size( ) - k_constants ) > m_unique.size( ) )
            grow_unique( );

        return made;
    }

    c_bdd::ref_t c_bdd::var( const std::uint32_t index ) {
        return make( index, k_false, k_true );
    }

    c_bdd::ref_t c_bdd::ite( ref_t f, ref_t g, ref_t h ) {
        if ( f == k_true )
            return g;
        if ( f == k_false )
            return h;

        // one spelling for equal questions, so that the answer is found again: g matters only where f is true, h only
        // where it is false, and the operands of a conjunction or a disjunction are ordered
        if ( g == f )
            g = k_true;

        if ( h == f )
            h = k_false;

        if ( g == h )
            return g;
        if ( g == k_true && h == k_false )
            return f;

        if ( h == k_false && g < f )
            std::swap( f, g );
        else if ( g == k_true && h < f )
            std::swap( f, h );

        // the answers are limited too. with so many of them the diagram would not be finished anyway
        m_overflow = m_overflow || m_answer_count >= 2 * m_max_nodes;

        if ( m_overflow )
            return k_false;

        ++m_operations;
        ++g_statistics.m_ite;

        const question_t question{ f, g, h };

        if ( const auto& known{ m_answers[ slot_of( question ) ] }; known.m_question == question ) {
            ++g_statistics.m_ite_hits;
            return known.m_result;
        }

        const auto var{ std::min( { top( f ), top( g ), top( h ) } ) };
        const auto low_of{ [ & ]( const ref_t x ) { return top( x ) == var ? m_nodes[ x ].m_low : x; } };
        const auto high_of{ [ & ]( const ref_t x ) { return top( x ) == var ? m_nodes[ x ].m_high : x; } };

        const auto low{ ite( low_of( f ), low_of( g ), low_of( h ) ) };
        const auto high{ ite( high_of( f ), high_of( g ), high_of( h ) ) };
        const auto result{ make( var, low, high ) };

        // looked up again: the table may have grown in between
        m_answers[ slot_of( question ) ] = { question, result };

        if ( 2 * ++m_answer_count > m_answers.size( ) )
            grow_answers( );

        return result;
    }

    std::set< std::uint32_t > c_bdd::support( const std::span< const ref_t > roots ) const {
        std::vector< ref_t >        left{ roots.begin( ), roots.end( ) };
        std::unordered_set< ref_t > seen{ };
        std::set< std::uint32_t >   out{ };

        while ( !left.empty( ) ) {
            const auto f{ left.back( ) };

            left.pop_back( );

            if ( is_constant( f ) || !seen.insert( f ).second )
                continue;

            const auto& [ var, low, high ]{ m_nodes[ f ] };

            out.insert( var );
            left.insert( left.end( ), { low, high } );
        }

        return out;
    }

    std::optional< std::vector< std::pair< std::uint32_t, bool > > > c_bdd::any_sat( ref_t f ) const {
        if ( f == k_false )
            return std::nullopt;

        std::vector< std::pair< std::uint32_t, bool > > out{ };

        // equal functions are one node, so whatever is not k_false can be made true
        while ( f != k_true ) {
            const auto& [ var, low, high ]{ m_nodes[ f ] };
            const auto value{ low == k_false };

            out.emplace_back( var, value );
            f = value ? high : low;
        }

        return out;
    }

} // namespace devmp::symbolic::solver
