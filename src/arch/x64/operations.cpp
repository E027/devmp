#include "operations.hpp"

namespace devmp::arch::x64 {

    using symbolic::c_value;

    c_value parity_of( const c_value res ) {
        const auto low{ res & 0xFF };
        auto       x{ low & 1 };

        for ( int i{ 1 }; i < 8; ++i )
            x = x ^ low.bit( i );

        return x.as( 1 ).equals( 0 );
    }

    c_value extend( const c_value x, const std::uint8_t from, const std::uint8_t to, const bool is_signed ) {
        const auto narrow{ x.as( from ) };
        const auto wide{ narrow.as( to ) };

        if ( !is_signed || from >= to )
            return wide;

        const auto fill{ -narrow.bit( from * 8 - 1 ).as( to ) }; // 0 or all ones

        return wide | ( fill & ( symbolic::width_mask( to ) & ~symbolic::width_mask( from ) ) );
    }

    // up to 32 bits this is one multiplication of twice the width. for 64 bits the upper half is put together from
    // 32-bit products, which gives the unsigned one: hi_s = hi_u - ( a < 0 ? b : 0 ) - ( b < 0 ? a : 0 )
    wide_t multiply_wide( const c_value a_in, const c_value b_in, const std::uint8_t wb, const bool is_signed ) {
        const auto a{ a_in.as( wb ) };
        const auto b{ b_in.as( wb ) };

        if ( wb <= 4 ) {
            const auto d{ static_cast< std::uint8_t >( wb * 2 ) };
            const auto full{ extend( a, wb, d, is_signed ) * extend( b, wb, d, is_signed ) };

            return { full.as( wb ), ( full >> ( wb * 8 ) ).as( wb ) };
        }

        const auto low{ []( const c_value x ) { return x & 0xFFFF'FFFFULL; } };
        const auto high{ []( const c_value x ) { return x >> 32; } };

        const auto p0{ low( a ) * low( b ) };
        const auto p1{ low( a ) * high( b ) };
        const auto p2{ high( a ) * low( b ) };
        const auto p3{ high( a ) * high( b ) };
        const auto mid{ high( p0 ) + low( p1 ) + low( p2 ) };
        auto       hi{ p3 + high( p1 ) + high( p2 ) + high( mid ) };

        if ( is_signed ) {
            const auto zero{ a.same_width( 0 ) };

            hi = hi - a.sign( ).choose( b, zero ) - b.sign( ).choose( a, zero );
        }

        return { a * b, hi };
    }

    c_value rotate( const symbolic::e_kind first, const c_value x, const c_value n ) {
        const auto bits{ x.width( ) * 8 };
        const auto second{ first == symbolic::e_kind::shl ? symbolic::e_kind::shr : symbolic::e_kind::shl };
        const auto count{ n.as( x.width( ) ) & ( bits - 1 ) };

        return x.apply( first, count ) | x.apply( second, count.same_width( bits ) - count );
    }

} // namespace devmp::arch::x64
