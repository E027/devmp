#include "table_reads.hpp"

#include <algorithm>
#include <array>
#include <ranges>
#include <utility>

namespace devmp::symbolic::solver {

    bool c_table_reads::has_data( const std::uint64_t first, const std::uint64_t last ) const {
        return std::ranges::any_of( m_arena.constant_ranges( ), [ & ]( const auto& r ) {
            return first < r.m_begin + r.m_size && r.m_begin <= last;
        } );
    }

    std::optional< std::vector< c_table_reads::entry_t > > c_table_reads::entries( const bits_t& address ) {
        if ( m_arena.constant_ranges( ).empty( ) )
            return std::nullopt;

        /// addresses that differ only in their low bits
        struct open_t {
            std::uint64_t m_first{ };
            std::size_t   m_low_bits{ };
            c_bdd::ref_t  m_condition{ };
        };

        std::vector< entry_t > out{ };
        std::vector< open_t >  left{ { .m_low_bits = address.size( ), .m_condition = m_care } };

        while ( !left.empty( ) ) {
            const auto [ first, low, condition ]{ left.back( ) };

            left.pop_back( );

            if ( m_bdd.overflow( ) )
                return std::nullopt;

            if ( low == 0 ) {
                if ( out.size( ) == k_max_entries )
                    return std::nullopt;

                out.push_back( { first, condition } );
                continue;
            }

            const auto bit{ low - 1 };

            for ( const auto value : { 0ULL, 1ULL } ) {
                const auto half{ first | value << bit };

                if ( !has_data( half, half | low_bits( bit ) ) )
                    continue;

                const auto is_taken{ value != 0 ? address[ bit ] : m_bdd.lnot( address[ bit ] ) };

                if ( const auto both{ m_bdd.land( condition, is_taken ) }; both != c_bdd::k_false )
                    left.push_back( { half, bit, both } );
            }
        }

        return out;
    }

    std::optional< bits_t > c_table_reads::by_entry(
        const std::span< const entry_t > entries, const values_t& values, const std::size_t width ) {
        bits_t out( width, c_bdd::k_false );
        auto   inside{ c_bdd::k_false };

        for ( const auto& [ entry, value ] : std::views::zip( entries, values ) ) {
            if ( !value )
                continue;

            inside = m_bdd.lor( inside, entry.m_condition );

            for ( std::size_t i{ }; i < width; ++i )
                if ( ( *value >> i & 1 ) != 0 )
                    out[ i ] = m_bdd.lor( out[ i ], entry.m_condition );

            if ( m_bdd.overflow( ) )
                return std::nullopt;
        }

        const auto outside{ m_bdd.land( m_bdd.lnot( inside ), m_care ) };

        if ( outside != c_bdd::k_false )
            for ( auto& x : out )
                x = m_bdd.ite( outside, unknown( ), x );

        return m_bdd.overflow( ) ? std::nullopt : std::optional{ std::move( out ) };
    }

    std::optional< bits_t > c_table_reads::read( const bits_t& address, const std::uint8_t size ) {
        if ( m_arena.constant_ranges( ).empty( ) )
            return std::nullopt;

        // one value for all of it, a load reads one address only
        bits_t outside( size * std::size_t{ 8 } );

        std::ranges::generate( outside, [ this ] { return unknown( ); } );

        std::size_t count{ };

        // chooses by one bit of the address after the other, from the top. it stops early where the bits left do not
        // lead to any data, and leaves out addresses that are never taken
        const auto tree{ [ & ](
                             this const auto& self, const std::uint64_t first, const std::size_t low,
                             const c_bdd::ref_t condition ) -> std::optional< bits_t > {
            if ( m_bdd.overflow( ) || ( low == 0 && ++count > k_max_entries ) )
                return std::nullopt;

            if ( low == 0 ) {
                const auto value{ m_arena.read_constant( first, size ) };
                return value ? number( *value, outside.size( ) ) : outside;
            }

            const auto                               bit{ low - 1 };
            std::array< std::optional< bits_t >, 2 > halves{ };

            for ( const auto value : { 0ULL, 1ULL } ) {
                const auto half{ first | value << bit };
                const auto is_taken{ value != 0 ? address[ bit ] : m_bdd.lnot( address[ bit ] ) };
                const auto both{ m_bdd.land( condition, is_taken ) };

                if ( both == c_bdd::k_false )
                    continue;

                halves[ value ] = has_data( half, half | low_bits( bit ) ) ? self( half, bit, both ) : outside;

                if ( !halves[ value ] )
                    return std::nullopt;
            }

            const auto& [ zero, one ]{ halves };

            if ( zero && one )
                return choice( m_bdd, address[ bit ], *one, *zero );

            return zero ? zero : one.value_or( outside );
        } };

        auto out{ tree( 0, address.size( ), m_care ) };

        return m_bdd.overflow( ) ? std::nullopt : out;
    }

} // namespace devmp::symbolic::solver
