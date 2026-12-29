#include "bit_vectors.hpp"

#include <algorithm>
#include <ranges>
#include <tuple>

namespace devmp::symbolic::solver {

    namespace {

        [[nodiscard]] bits_t sum_with_carry( c_bdd& bdd, const bits_t& a, const bits_t& b, c_bdd::ref_t carry ) {
            bits_t out{ };

            for ( const auto& [ x, y ] : std::views::zip( a, b ) ) {
                const auto one{ bdd.lxor( x, y ) };

                out.push_back( bdd.lxor( one, carry ) );

                carry = bdd.lor( bdd.land( x, y ), bdd.land( carry, one ) );
            }

            return out;
        }

        /// @brief @p a moved up by @p count bits, or down if it is negative
        [[nodiscard]] bits_t moved( const bits_t& a, const std::ptrdiff_t count ) {
            bits_t out( a.size( ), c_bdd::k_false );

            if ( count >= 0 )
                std::ranges::copy( a | std::views::take( std::ssize( a ) - count ), out.begin( ) + count );
            else
                std::ranges::copy( a | std::views::drop( -count ), out.begin( ) );

            return out;
        }

        [[nodiscard]] bool is_number( const bits_t& a ) {
            return std::ranges::all_of( a, c_bdd::is_constant );
        }

    } // namespace

    bits_t number( const std::uint64_t value, const std::size_t width ) {
        bits_t out( width );

        for ( std::size_t i{ }; i < width; ++i )
            out[ i ] = ( value >> i & 1 ) != 0 ? c_bdd::k_true : c_bdd::k_false;

        return out;
    }

    bits_t sum( c_bdd& bdd, const bits_t& a, const bits_t& b ) {
        return sum_with_carry( bdd, a, b, c_bdd::k_false );
    }

    bits_t difference( c_bdd& bdd, const bits_t& a, const bits_t& b ) {
        auto inverted{ b };

        for ( auto& x : inverted )
            x = bdd.lnot( x );

        return sum_with_carry( bdd, a, inverted, c_bdd::k_true );
    }

    std::optional< bits_t > product( c_bdd& bdd, const bits_t& a, const bits_t& b ) {
        if ( !is_number( a ) && !is_number( b ) )
            return std::nullopt;

        const auto& [ factor, other ]{ is_number( a ) ? std::tie( a, b ) : std::tie( b, a ) };
        bits_t out( a.size( ), c_bdd::k_false );

        for ( std::size_t i{ }; i < factor.size( ); ++i )
            if ( factor[ i ] == c_bdd::k_true )
                out = sum( bdd, out, moved( other, static_cast< std::ptrdiff_t >( i ) ) );

        return out;
    }

    bits_t shifted( c_bdd& bdd, bits_t a, const bits_t& count, const e_direction direction ) {
        // one step per bit of the count
        for ( std::size_t i{ }, step{ 1 }; step < a.size( ); ++i, step *= 2 ) {
            if ( count[ i ] == c_bdd::k_false )
                continue;

            const auto by{ static_cast< std::ptrdiff_t >( step ) };

            a = choice( bdd, count[ i ], moved( a, direction == e_direction::left ? by : -by ), a );
        }

        return a;
    }

    bits_t choice( c_bdd& bdd, const c_bdd::ref_t condition, const bits_t& yes, const bits_t& no ) {
        bits_t out{ };

        for ( const auto& [ x, y ] : std::views::zip( yes, no ) )
            out.push_back( bdd.ite( condition, x, y ) );

        return out;
    }

    c_bdd::ref_t is_not_zero( c_bdd& bdd, const std::span< const c_bdd::ref_t > a ) {
        auto any{ c_bdd::k_false };

        for ( const auto x : a )
            any = bdd.lor( any, x );

        return any;
    }

    c_bdd::ref_t is_equal( c_bdd& bdd, const bits_t& a, const bits_t& b ) {
        auto all{ c_bdd::k_true };

        for ( const auto& [ x, y ] : std::views::zip( a, b ) )
            all = bdd.land( all, bdd.lnot( bdd.lxor( x, y ) ) );

        return all;
    }

    c_bdd::ref_t is_below( c_bdd& bdd, const bits_t& a, const bits_t& b ) {
        auto borrow{ c_bdd::k_false }; // out of a - b

        for ( const auto& [ x, y ] : std::views::zip( a, b ) ) {
            const auto borrows{ bdd.land( bdd.lnot( x ), y ) };
            const auto passes_on{ bdd.lnot( bdd.lxor( x, y ) ) };

            borrow = bdd.lor( borrows, bdd.land( passes_on, borrow ) );
        }

        return borrow;
    }

    c_bdd::ref_t is_below_signed( c_bdd& bdd, bits_t a, bits_t b ) {
        // with the sign bits flipped the order is that of unsigned numbers
        a.back( ) = bdd.lnot( a.back( ) );
        b.back( ) = bdd.lnot( b.back( ) );

        return is_below( bdd, a, b );
    }

} // namespace devmp::symbolic::solver
