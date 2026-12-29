#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <iostream>
#include <optional>
#include <random>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "check.hpp"
#include "devirt/recovery/measure.hpp"
#include "random.hpp"
#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/fold.hpp"
#include "symbolic/expr/value_set.hpp"
#include "symbolic/solver/bit_blaster.hpp"
#include "symbolic/solver/comparison.hpp"
#include "symbolic/solver/needed_bits.hpp"
#include "symbolic/solver/synthesis.hpp"

namespace devmp::tests {

    /// @brief a shift of @p width bytes by @p count: its values, its value set and the bits needed_bits is asked for
    static bool shift_is_right( const symbolic::e_kind kind, const std::uint8_t width, const std::uint64_t count ) {
        constexpr std::array< std::uint64_t, 8 > k_count_masks{ 7, 15, 31, 31, 63, 63, 63, 63 };
        constexpr std::uint64_t                  k_one{ 0xA5C3'96F0'1B2D'4E87 };
        constexpr std::uint64_t                  k_other{ 0x0123'4567'89AB'CDEF };
        constexpr std::uint64_t                  k_needed{ 0x4D93'0A51'C027'8E1D };

        symbolic::c_arena a{ };
        const auto        x{ a.symbol( "x", width ) };
        const auto        c{ a.symbol( "c", 1 ) };
        const auto        amount{ a.constant( count, 1 ) };
        const auto        one{ a.constant( k_one, width ) };
        const auto        other{ a.constant( k_other, width ) };
        const auto        whole{ a.binary( kind, x, amount ) };
        const auto        set{ symbolic::value_set( a, a.binary( kind, a.select( c, one, other ), amount ), 4 ) };
        const auto        part{ symbolic::solver::needed_bits(
            a, a.binary( kind, a.binary( symbolic::e_kind::bit_or, x, other ), amount ), k_needed ) };

        const auto by{ count & k_count_masks[ width - 1U ] };
        const auto mask{ symbolic::width_mask( width ) };
        const auto shifted{ [ kind, by, mask ]( const std::uint64_t v ) {
            return ( kind == symbolic::e_kind::shl ? v << by : ( v & mask ) >> by ) & mask;
        } };
        const auto of_x{ [ & ]( const symbolic::id_t id, const std::uint64_t v ) {
            return a.evaluate( id, { { "x", v & mask } } );
        } };

        return std::ranges::all_of( std::array{ k_one, k_other }, [ & ]( const std::uint64_t v ) {
            const auto bits{ of_x( part, v ) };

            return of_x( whole, v ) == shifted( v )
                && set
                && std::ranges::contains( *set, shifted( v ) )
                && bits
                && ( ( *bits ^ shifted( v | k_other ) ) & k_needed ) == 0;
        } );
    }

    /// @brief shifts at every width by every count, those that shift everything out included
    static void check_shift_counts( ) {
        std::size_t wrong{ };

        for ( std::uint8_t width{ 1 }; width <= 8; ++width )
            for ( std::uint64_t count{ }; count < 80; ++count )
                for ( const auto kind : { symbolic::e_kind::shl, symbolic::e_kind::shr } )
                    wrong += shift_is_right( kind, width, count ) ? 0U : 1U;

        expect_true( std::format( "shifts: {} of 1280 wrong", wrong ), wrong == 0 );
    }

    /// @brief x - c as VMProtect writes it, through any of the complements
    static void check_counted_down( ) {
        using enum symbolic::e_kind;

        symbolic::c_arena arena{ };

        const auto x{ arena.symbol( "rcx", 4 ) };
        const auto all{ arena.constant( 0xFFFF'FFFFU, 4 ) };
        const auto three{ arena.constant( 3, 4 ) };
        const auto less{ arena.binary( add, x, arena.constant( 0 - 3U, 4 ) ) };

        for ( const auto inner : { arena.binary( bit_xor, x, all ), arena.binary( nor, x, x ) } ) {
            const auto sum{ arena.binary( add, inner, three ) };

            expect_true( "~( ~x + 3 )", arena.binary( bit_xor, sum, all ) == less );
            expect_true( "nand of ~x + 3", arena.binary( nand, sum, sum ) == less );
            expect_true( "nor of ~x + 3", arena.binary( nor, sum, sum ) == less );
        }

        expect_true(
            "~( x + 3 ) stays a complement",
            arena.evaluate( arena.binary( bit_xor, arena.binary( add, x, three ), all ), { { "rcx", 5 } } )
                == 0xFFFF'FFF7U );
        expect_true(
            "nand( ~x + 3, x ) is of two",
            arena.evaluate(
                arena.binary( nand, arena.binary( add, arena.binary( nor, x, x ), three ), x ), { { "rcx", 5 } } )
                == 0xFFFF'FFFAU );
        expect_true( "( x - 3 ) + 3", arena.binary( add, arena.binary( sub, x, three ), three ) == x );
        expect_true( "( 3 - x ) + 3 has two terms", arena.binary( add, arena.binary( sub, three, x ), three ) != x );
    }

    /// @brief one value through bitwise operations with constants is as few of them as do
    static void check_one_value( ) {
        using enum symbolic::e_kind;

        constexpr std::uint64_t k_place{ 0x7FF0'5AD8'FE90 };

        symbolic::c_arena arena{ };

        const auto x{ arena.symbol( "rcx", 8 ) };
        const auto place{ arena.constant( k_place, 8 ) };
        const auto other{ arena.constant( ~k_place, 8 ) };
        const auto of_not{ [ & ]( const symbolic::id_t e ) { return arena.binary( nand, e, e ); } };

        // the x ^ place of a stack cookie, as VMProtect writes it
        const auto a{ arena.binary( bit_and, arena.binary( bit_xor, x, place ), place ) };
        const auto b{ arena.binary( bit_or, arena.binary( bit_xor, x, other ), place ) };

        expect_true(
            "x ^ c from and, or and complements",
            of_not( arena.binary( bit_and, of_not( a ), b ) ) == arena.binary( bit_xor, x, place ) );
        expect_true( "~~x", of_not( of_not( x ) ) == x );
        expect_true( "~( x ^ c )", of_not( arena.binary( bit_xor, x, other ) ) == arena.binary( bit_xor, x, place ) );
        expect_equal(
            "( x ^ c ) & c is no fewer otherwise", arena.print( a ),
            std::format( "((rcx ^ 0x{0:X}) & 0x{0:X})", k_place ) );
        expect_true(
            "x & 0xF0 | 1 is as it was",
            arena.at( arena.binary(
                          bit_or, arena.binary( bit_and, x, arena.constant( 0xF0, 8 ) ), arena.constant( 1, 8 ) ) )
                    .m_kind
                == bit_or );

        // the narrower one has zeroes above it
        const auto low{ arena.symbol( "edx", 4 ) };

        expect_true(
            "~( edx ^ c ) in 8 bytes",
            arena.evaluate(
                of_not( arena.binary( bit_xor, low, arena.constant( 0xFF, 8 ) ) ), { { "edx", 0x1234'5678 } } )
                == ~std::uint64_t{ 0x1234'5687 } );
    }

    /// @brief what is added and taken away is gone
    static void check_there_and_back( ) {
        using enum symbolic::e_kind;

        symbolic::c_arena arena{ };

        const auto a{ arena.symbol( "rcx", 8 ) };
        const auto b{ arena.symbol( "rdx", 8 ) };
        const auto c{ arena.symbol( "r8", 8 ) };
        const auto eight{ arena.constant( 8, 8 ) };
        const auto of_not{ [ & ]( const symbolic::id_t e ) { return arena.binary( nand, e, e ); } };

        const auto less{ of_not( arena.binary( add, of_not( a ), b ) ) };

        expect_true( "~( ~a + b )", less == arena.binary( sub, a, b ) );
        expect_true( "~( b + ~a )", of_not( arena.binary( add, b, of_not( a ) ) ) == less );
        expect_true( "~( ~a - b )", of_not( arena.binary( sub, of_not( a ), b ) ) == arena.binary( add, a, b ) );
        expect_true( "( a - b ) + b", arena.binary( add, less, b ) == a );
        expect_true( "b + ( a - b )", arena.binary( add, b, less ) == a );
        expect_true( "( a + b ) - a", arena.binary( sub, arena.binary( add, a, b ), a ) == b );
        expect_true( "a - ( a - b )", arena.binary( sub, a, less ) == b );
        expect_true( "( a - b ) - a", arena.evaluate( arena.binary( sub, less, a ), { { "rdx", 5 } } ) == 0 - 5ULL );
        expect_true(
            "( ( a - b ) + 8 + c ) + b",
            arena.binary( add, arena.binary( add, arena.binary( add, less, eight ), c ), b )
                == arena.binary( add, arena.binary( add, a, eight ), c ) );
        expect_true(
            "a + b + b keeps both", arena.binary( add, arena.binary( add, a, b ), b ) != arena.binary( add, a, b ) );

        // ~( ~x + y ) where the complement is one of x ^ c
        const auto coded{ arena.binary( bit_xor, a, eight ) };

        expect_true(
            "~( ~( a ^ 8 ) + b )", of_not( arena.binary( add, of_not( coded ), b ) ) == arena.binary( sub, coded, b ) );
        expect_true(
            "~( ~( a ^ 8 ) + 8 )",
            of_not( arena.binary( add, of_not( coded ), eight ) ) == arena.binary( sub, coded, eight )
                || arena.evaluate( of_not( arena.binary( add, of_not( coded ), eight ) ), { { "rcx", 3 } } ) == 3 );
    }

    static int run( ) {
        check_counted_down( );
        check_one_value( );
        check_there_and_back( );

        symbolic::c_arena arena{ };

        // two identical leaves get the same id
        const auto three_a{ arena.constant( 3, 4 ) };
        const auto three_b{ arena.constant( 3, 4 ) };
        expect_true( "constant dedup", three_a == three_b );

        const auto rcx_a{ arena.symbol( "rcx", 8 ) };
        const auto rcx_b{ arena.symbol( "rcx", 8 ) };
        expect_true( "symbol dedup", rcx_a == rcx_b );

        // constant folding: 3 + 4 == 7
        const auto seven{ arena.binary( symbolic::e_kind::add, three_a, arena.constant( 4, 4 ) ) };
        expect_equal( "3 + 4", arena.print( seven ), "0x7" );

        // add with zero
        const auto rcx32{ arena.symbol( "rcx", 4 ) };
        const auto rcx_plus_zero{ arena.binary( symbolic::e_kind::add, rcx32, arena.constant( 0, 4 ) ) };
        expect_equal( "x + 0", arena.print( rcx_plus_zero ), "rcx" );

        // NAND identities: NAND(x, x) = ~x, NAND(x, ~0) = ~x, NAND(x, 0) = ~0
        const auto nand_xx{ arena.binary( symbolic::e_kind::nand, rcx32, rcx32 ) };
        expect_equal( "nand(x, x)", arena.print( nand_xx ), "~rcx" );
        const auto nand_x_all{ arena.binary( symbolic::e_kind::nand, rcx32, arena.constant( 0xFFFF'FFFFU, 4 ) ) };
        expect_equal( "nand(x, ~0)", arena.print( nand_x_all ), "~rcx" );
        const auto nand_x_zero{ arena.binary( symbolic::e_kind::nand, rcx32, arena.constant( 0, 4 ) ) };
        expect_equal( "nand(x, 0)", arena.print( nand_x_zero ), "0xFFFFFFFF" );

        // a 32-bit sum widened to 64 bits has wrapped: with x it is not 3 * x
        {
            const auto sum{ arena.extract( arena.binary( symbolic::e_kind::add, rcx32, rcx32 ), 8 ) };
            const auto folded{ symbolic::fold_bitwise(
                arena, arena.binary( symbolic::e_kind::add, sum, arena.extract( rcx32, 8 ) ) ) };

            expect_true(
                "zext( x + x ) + zext( x )", arena.evaluate( folded, { { "rcx", 0xC000'0005 } } ) == 0x1'4000'000FULL );
        }

        // a value against its complement (~x as x ^ ~0, nand(x, x) or nor(x, x)), in either operand order
        {
            const auto all{ arena.constant( 0xFFFF'FFFFU, 4 ) };
            const auto not_x{ arena.binary( symbolic::e_kind::bit_xor, rcx32, all ) };
            const auto not_x_nor{ arena.binary( symbolic::e_kind::nor, rcx32, rcx32 ) };
            const auto rdx32{ arena.symbol( "rdx", 4 ) };

            expect_equal( "x & ~x", arena.print( arena.binary( symbolic::e_kind::bit_and, rcx32, not_x ) ), "0x0" );
            expect_equal( "~x & x", arena.print( arena.binary( symbolic::e_kind::bit_and, not_x, rcx32 ) ), "0x0" );
            expect_equal(
                "x & (~0 ^ x)",
                arena.print( arena.binary(
                    symbolic::e_kind::bit_and, rcx32, arena.binary( symbolic::e_kind::bit_xor, all, rcx32 ) ) ),
                "0x0" );
            expect_equal(
                "x | nand(x, x)", arena.print( arena.binary( symbolic::e_kind::bit_or, rcx32, nand_xx ) ),
                "0xFFFFFFFF" );
            expect_equal(
                "x ^ nor(x, x)", arena.print( arena.binary( symbolic::e_kind::bit_xor, rcx32, not_x_nor ) ),
                "0xFFFFFFFF" );
            expect_equal(
                "nand(x, ~x)", arena.print( arena.binary( symbolic::e_kind::nand, rcx32, not_x ) ), "0xFFFFFFFF" );
            expect_equal( "nor(x, ~x)", arena.print( arena.binary( symbolic::e_kind::nor, not_x, rcx32 ) ), "0x0" );

            // not a complement: another value, a mask short of all ones, another width
            expect_true(
                "x & ~y is no constant",
                arena.print( arena.binary(
                    symbolic::e_kind::bit_and, rcx32, arena.binary( symbolic::e_kind::bit_xor, rdx32, all ) ) )
                    != "0x0" );
            expect_true(
                "x & (x ^ 0x7FFFFFFF) is no constant",
                arena.print( arena.binary(
                    symbolic::e_kind::bit_and, rcx32,
                    arena.binary( symbolic::e_kind::bit_xor, rcx32, arena.constant( 0x7FFF'FFFFU, 4 ) ) ) )
                    != "0x0" );
            expect_true(
                "x64 & ~(x32) is no constant",
                arena.print( arena.binary( symbolic::e_kind::bit_and, arena.symbol( "rcx", 8 ), not_x ) ) != "0x0" );
        }

        // mul and shift by constants
        const auto three_x{ arena.binary( symbolic::e_kind::mul, rcx32, arena.constant( 3, 4 ) ) };
        expect_equal( "3 * x", arena.print( three_x ), "(rcx * 0x3)" );
        const auto one_x{ arena.binary( symbolic::e_kind::mul, rcx32, arena.constant( 1, 4 ) ) };
        expect_equal( "1 * x", arena.print( one_x ), "rcx" );
        const auto zero_x{ arena.binary( symbolic::e_kind::mul, rcx32, arena.constant( 0, 4 ) ) };
        expect_equal( "0 * x", arena.print( zero_x ), "0x0" );
        const auto shl_zero{ arena.binary( symbolic::e_kind::shl, rcx32, arena.constant( 0, 4 ) ) };
        expect_equal( "x << 0", arena.print( shl_zero ), "rcx" );

        // the low 4 bytes of a symbol with 8 are a node of their own. a second extract changes nothing, and one of a
        // constant gives a constant
        const auto rcx_narrow{ arena.extract( rcx_a, 4 ) };
        expect_equal( "extract(rcx64, 4)", arena.print( rcx_narrow ), "(rcx).32" );
        expect_true( "extract repeat is no-op", arena.extract( rcx_narrow, 4 ) == rcx_narrow );
        const auto huge{ arena.constant( 0xDEAD'BEEF'CAFE'BABEULL, 8 ) };
        expect_equal( "extract(const, 4)", arena.print( arena.extract( huge, 4 ) ), "0xCAFEBABE" );

        // (rcx * 3 + rdx) ^ 0x1234 as the VM computes it, with an xor made of NANDs
        const auto ecx{ arena.symbol( "rcx", 4 ) };
        const auto edx{ arena.symbol( "rdx", 4 ) };
        const auto three_times_rcx{ arena.binary( symbolic::e_kind::mul, ecx, arena.constant( 3, 4 ) ) };
        const auto a_plus_b{ arena.binary( symbolic::e_kind::add, three_times_rcx, edx ) };
        expect_equal( "(rcx*3+rdx)", arena.print( a_plus_b ), "((rcx * 0x3) + rdx)" );

        // another xor of VMProtect: (x | ~c) ^ (~x | c) == x ^ c
        {
            const auto x{ arena.symbol( "x", 4 ) };
            const auto c{ arena.constant( 0x1234, 4 ) };
            const auto not_c{ arena.binary( symbolic::e_kind::nand, c, c ) };         // ~C
            const auto left{ arena.binary( symbolic::e_kind::bit_or, x, not_c ) };    // x | ~C
            const auto right{ arena.binary( symbolic::e_kind::nand, x, not_c ) };     // ~(X & ~C) == ~X | C
            const auto net{ arena.binary( symbolic::e_kind::bit_xor, left, right ) }; // the obfuscated xor, == X ^ C
            expect_equal( "fold xor net", arena.print( symbolic::fold_bitwise( arena, net ) ), "(x ^ 0x1234)" );
        }

        // an expression that is the same as an AND of one leaf with a constant
        {
            const auto x{ arena.symbol( "y", 4 ) };
            const auto m{ arena.constant( 0x00FF, 4 ) };
            const auto net{ arena.binary(
                symbolic::e_kind::nand, arena.binary( symbolic::e_kind::nand, x, m ),
                arena.binary( symbolic::e_kind::nand, x, m ) ) }; // ~~(x & m) == x & m
            expect_equal( "fold and net", arena.print( symbolic::fold_bitwise( arena, net ) ), "(y & 0xFF)" );
        }

        // equal terms of a sum become one with a coefficient: x + x + x is 3 * x
        {
            const auto x{ arena.symbol( "z", 4 ) };
            const auto w{ arena.symbol( "w", 4 ) };
            const auto sum{ arena.binary(
                symbolic::e_kind::add,
                arena.binary( symbolic::e_kind::add, arena.binary( symbolic::e_kind::add, x, x ), x ), w ) };
            expect_equal( "fold add chain", arena.print( symbolic::fold_bitwise( arena, sum ) ), "((0x3 * z) + w)" );
        }

        // ~~x is x
        {
            const auto x{ arena.symbol( "p", 8 ) };
            const auto not_x{ arena.binary( symbolic::e_kind::nand, x, x ) };             // ~x
            const auto not_not_x{ arena.binary( symbolic::e_kind::nand, not_x, not_x ) }; // ~~x
            expect_equal( "fold ~~x", arena.print( symbolic::fold_bitwise( arena, not_not_x ) ), "p" );
        }

        // (q & 0xFF) ^ r ^ 0x55 in another order, and with something that is xor-ed twice
        {
            const auto q{ arena.symbol( "q", 4 ) };
            const auto r{ arena.symbol( "r", 4 ) };
            const auto qm{ arena.binary( symbolic::e_kind::bit_and, q, arena.constant( 0xFF, 4 ) ) };
            const auto net{ arena.binary(
                symbolic::e_kind::bit_xor, arena.binary( symbolic::e_kind::bit_xor, qm, arena.constant( 0x55, 4 ) ),
                r ) };
            expect_equal(
                "fold xor chain", arena.print( symbolic::fold_bitwise( arena, net ) ), "(((q & 0xFF) ^ r) ^ 0x55)" );
        }

        // the VM has no subtraction and computes a - b as ~( ~a + b ). the complement may be nand( a, a ) or a ^ ~0,
        // and the operands may be in any order
        {
            const auto a{ arena.symbol( "a", 4 ) };
            const auto b{ arena.symbol( "b", 4 ) };
            const auto ones{ arena.constant( 0xFFFF'FFFF, 4 ) };

            // ((a ^ ~0) + b) ^ ~0 == a - b
            const auto not_a{ arena.binary( symbolic::e_kind::bit_xor, a, ones ) };
            const auto sum{ arena.binary( symbolic::e_kind::add, not_a, b ) };
            const auto net{ arena.binary( symbolic::e_kind::bit_xor, sum, ones ) };
            expect_equal( "fold sub (a-b)", arena.print( symbolic::fold_bitwise( arena, net ) ), "(a - b)" );

            // operand order swapped on both the add and the outer xor: (b + nand(a,a)) ^ ~0 == a - b
            const auto nand_a{ arena.binary( symbolic::e_kind::nand, a, a ) };
            const auto sum2{ arena.binary( symbolic::e_kind::add, b, nand_a ) };
            const auto net2{ arena.binary( symbolic::e_kind::bit_xor, ones, sum2 ) };
            expect_equal( "fold sub (reordered)", arena.print( symbolic::fold_bitwise( arena, net2 ) ), "(a - b)" );
        }

        // div and idiv raise an exception for a zero divisor and for MIN / -1, so these have no value and must not be
        // folded. MIN / -1 with 64 bits is also undefined in C++
        {
            const std::unordered_map< std::string, std::uint64_t > none{ };
            const auto min64{ arena.constant( 0x8000'0000'0000'0000ULL, 8 ) };
            const auto m1{ arena.constant( ~0ULL, 8 ) };
            const auto zero{ arena.constant( 0, 8 ) };
            const auto x{ arena.symbol( "x", 8 ) };

            for ( const auto k : { symbolic::e_kind::sdiv, symbolic::e_kind::smod } ) {
                const auto e{ arena.binary( k, min64, m1 ) };
                expect_true(
                    "signed MIN / -1 is not folded to a constant", arena.at( e ).m_kind != symbolic::e_kind::constant );
                expect_true( "signed MIN / -1 has no value", !arena.evaluate( e, none ).has_value( ) );
                expect_true(
                    "signed MIN / -1 has no value with x bound",
                    !arena.evaluate( arena.binary( k, x, m1 ), { { "x", 0x8000'0000'0000'0000ULL } } ).has_value( ) );
                const auto e32{
                    arena.binary( k, arena.constant( 0x8000'0000ULL, 4 ), arena.constant( 0xFFFF'FFFFULL, 4 ) ) };
                expect_true( "signed 32-bit MIN / -1 has no value", !arena.evaluate( e32, none ).has_value( ) );
            }

            for ( const auto k :
                  { symbolic::e_kind::sdiv, symbolic::e_kind::smod, symbolic::e_kind::udiv, symbolic::e_kind::umod } ) {
                expect_true(
                    "x / 0 is not folded",
                    arena.at( arena.binary( k, arena.constant( 7, 8 ), zero ) ).m_kind != symbolic::e_kind::constant );
                expect_true(
                    "x / 0 has no value", !arena.evaluate( arena.binary( k, x, zero ), { { "x", 7 } } ).has_value( ) );
            }

            expect_equal(
                "-7 / 2 (signed, truncating)",
                arena.print(
                    arena.binary( symbolic::e_kind::sdiv, arena.constant( ~6ULL, 8 ), arena.constant( 2, 8 ) ) ),
                "0xFFFFFFFFFFFFFFFD" );
            expect_equal(
                "-7 % 2 (signed)",
                arena.print(
                    arena.binary( symbolic::e_kind::smod, arena.constant( ~6ULL, 8 ), arena.constant( 2, 8 ) ) ),
                "0xFFFFFFFFFFFFFFFF" );
            expect_true(
                "7 /u 2 evaluates",
                arena.evaluate( arena.binary( symbolic::e_kind::udiv, x, arena.constant( 2, 8 ) ), { { "x", 7 } } )
                    == std::optional< std::uint64_t >{ 3 } );
        }

        // a long trace makes expressions that are millions of nodes deep, so nothing may walk them recursively
        {
            constexpr auto    k_depth{ 50'000 }; // too deep for recursion
            symbolic::c_arena deep{ };
            auto              e{ deep.symbol( "x", 8 ) };

            for ( int i{ }; i < k_depth; ++i )
                e = deep.binary(
                    i % 2 == 0 ? symbolic::e_kind::add : symbolic::e_kind::bit_xor, e,
                    deep.symbol( std::format( "s{}", i % 64 ), 8 ) );

            std::unordered_map< std::string, std::uint64_t > bind{ { "x", 1 } };

            for ( int i{ }; i < 64; ++i )
                bind[ std::format( "s{}", i ) ] = static_cast< std::uint64_t >( i ) * 0x9E37'79B9'7F4A'7C15ULL;

            std::uint64_t ref{ 1 };

            for ( int i{ }; i < k_depth; ++i )
                ref = i % 2 == 0 ? ref + bind[ std::format( "s{}", i % 64 ) ]
                                 : ref ^ bind[ std::format( "s{}", i % 64 ) ];

            expect_true( "deep evaluate", deep.evaluate( e, bind ) == std::optional{ ref } );
            expect_true( "deep print", deep.print( e ).size( ) > static_cast< std::size_t >( k_depth ) );
            expect_true(
                "deep fold_bitwise keeps the value",
                deep.evaluate( symbolic::fold_bitwise( deep, e ), bind ) == std::optional{ ref } );
            std::unordered_map< symbolic::id_t, symbolic::id_t > memo{ };
            const symbolic::id_t renamed{ deep.substitute( e, { { "x", deep.constant( 1, 8 ) } }, memo ) };
            bind.erase( "x" );
            expect_true( "deep substitute", deep.evaluate( renamed, bind ) == std::optional{ ref } );

            // synthesis walks it too
            symbolic::symbols_t symbols{ };
            for ( int i{ }; i < 64; ++i )
                symbols.emplace_back( std::format( "s{}", i ), std::uint8_t{ 8 } );
            symbolic::solver::c_synthesizer synth{ deep, symbols, 24'000'000 };
            std::ignore = synth.synthesize( renamed );
            const auto short_form{ synth.simplify( renamed ) };
            expect_true( "deep simplify keeps the value", deep.evaluate( short_form, bind ) == std::optional{ ref } );
        }

        // the diagram of a chain of xors stays small, so this only tests the depth
        {
            constexpr auto    k_depth{ 50'000 };
            symbolic::c_arena deep{ };
            auto              e{ deep.symbol( "x", 1 ) };

            for ( int i{ }; i < k_depth; ++i )
                e = deep.binary( symbolic::e_kind::bit_xor, e, deep.symbol( std::format( "s{}", i % 8 ), 1 ) );

            symbolic::symbols_t symbols{ { "x", 1 } };

            for ( int i{ }; i < 8; ++i )
                symbols.emplace_back( std::format( "s{}", i ), std::uint8_t{ 1 } );

            symbolic::solver::c_bit_blaster bb{ deep, std::move( symbols ) };
            expect_true( "deep blast", bb.blast( e ).has_value( ) );
            expect_true( "deep equivalent to itself", bb.equivalent( e, e ) == std::optional{ true } );
        }

        // a read through a pointer is a long chain of selects, which is evaluated with a table. the result has to be
        // the one of the nested selects: the outer one wins if an address occurs twice, and there is no value if the
        // pointer or the chosen value has none
        {
            symbolic::c_arena       c{ };
            constexpr std::uint64_t k_base{ 0x7000 };
            const auto              p{ c.symbol( "p", 8 ) };
            auto                    chain{ c.symbol( "d", 4 ) };
            for ( std::uint64_t k{ 12 }; k-- > 0; )
                chain = c.select(
                    c.compare( symbolic::e_kind::cmp_eq, p, c.constant( k_base + 4 * k, 8 ) ),
                    c.symbol( std::format( "c{}", k ), 4 ), chain );
            chain = c.select(
                c.compare( symbolic::e_kind::cmp_eq, p, c.constant( k_base + 4, 8 ) ), c.symbol( "outer", 4 ), chain );

            std::unordered_map< std::string, std::uint64_t > bind{ { "d", 0xD }, { "outer", 0x0E } };
            for ( std::uint64_t k{ }; k < 12; ++k )
                if ( k != 5 )
                    bind[ std::format( "c{}", k ) ] = 0x100 + k;
            const auto at{ [ & ]( const std::optional< std::uint64_t > pointer ) {
                auto b{ bind };

                if ( pointer )
                    b[ "p" ] = *pointer;

                return c.evaluate( chain, b );
            } };

            expect_true(
                "select chain: each cell",
                at( k_base ) == 0x100U && at( k_base + 8 ) == 0x102U && at( k_base + 44 ) == 0x10BU );
            expect_true( "select chain: the outer arm where an address repeats", at( k_base + 4 ) == 0x0EU );
            expect_true( "select chain: the default elsewhere", at( k_base + 2 ) == 0xDU && at( k_base + 48 ) == 0xDU );
            expect_true( "select chain: no value without the pointer", !at( std::nullopt ).has_value( ) );
            expect_true( "select chain: no value where the chosen arm has none", !at( k_base + 20 ).has_value( ) );

            // a one-byte key against two-byte constants 0x100 + k: the byte never equals them, whatever its low bits
            const auto byte{ c.symbol( "b", 1 ) };
            auto       wide{ c.constant( 0xEE, 4 ) };
            for ( std::uint64_t k{ 12 }; k-- > 0; )
                wide = c.select(
                    c.compare( symbolic::e_kind::cmp_eq, byte, c.constant( 0x100 + k, 2 ) ), c.constant( k, 4 ), wide );
            expect_true(
                "select chain: a constant compared at its own width", c.evaluate( wide, { { "b", 5 } } ) == 0xEEU );
        }

        // compile and run give the same values as evaluate, for random expressions of every kind and for symbols
        // without a value
        {
            symbolic::c_arena p{ };
            p.set_constant_memory(
                []( const std::uint64_t address, const std::uint8_t size ) -> std::optional< std::uint64_t > {
                    if ( address < 0x2000 || address + size > 0x2040 )
                        return std::nullopt;

                    return ( address * 0x9E37'79B9'7F4A'7C15ULL ) >> ( 64 - 8 * size );
                } );
            c_random                      rnd{ 0xC0DE'5EEDULL };
            std::vector< symbolic::id_t > pool{ p.symbol( "x", 8 ), p.symbol( "y", 8 ), p.symbol( "z", 1 ),
                                                p.symbol( "w", 4 ), p.constant( 0, 8 ), p.constant( 1, 8 ),
                                                p.constant( 7, 4 ) };
            constexpr std::array< symbolic::e_kind, 14 > k_binary{ symbolic::e_kind::add,     symbolic::e_kind::sub,
                                                                   symbolic::e_kind::mul,     symbolic::e_kind::bit_xor,
                                                                   symbolic::e_kind::bit_and, symbolic::e_kind::bit_or,
                                                                   symbolic::e_kind::shl,     symbolic::e_kind::shr,
                                                                   symbolic::e_kind::udiv,    symbolic::e_kind::umod,
                                                                   symbolic::e_kind::sdiv,    symbolic::e_kind::smod,
                                                                   symbolic::e_kind::nor,     symbolic::e_kind::nand };
            constexpr std::array< symbolic::e_kind, 4 > k_compares{ symbolic::e_kind::cmp_eq, symbolic::e_kind::cmp_ult,
                                                                    symbolic::e_kind::cmp_slt,
                                                                    symbolic::e_kind::cmp_ne };
            const auto                                  pick{ [ & ] { return pool[ rnd( ) % pool.size( ) ]; } };
            for ( int i{ }; i < 400; ++i ) {
                switch ( rnd( ) % 6 ) {
                    case 0:
                    case 1:
                        pool.push_back( p.binary( k_binary[ rnd( ) % k_binary.size( ) ], pick( ), pick( ) ) );
                        break;
                    case 2:
                        pool.push_back( p.compare( k_compares[ rnd( ) % k_compares.size( ) ], pick( ), pick( ) ) );
                        break;
                    case 3: pool.push_back( p.select( pick( ), pick( ), pick( ) ) ); break;
                    case 4:
                        pool.push_back( p.extract( pick( ), static_cast< std::uint8_t >( 1U << ( rnd( ) % 4 ) ) ) );
                        break;
                    default:
                        pool.push_back( p.load(
                            p.binary(
                                symbolic::e_kind::add, p.constant( 0x2000, 8 ),
                                p.binary( symbolic::e_kind::bit_and, p.extract( pick( ), 8 ), p.constant( 0x3F, 8 ) ) ),
                            static_cast< std::uint8_t >( 1U << ( rnd( ) % 3 ) ) ) );
                        break;
                }
            }
            // a chain of selects on one value (looked up, not compared), with an arm repeated and an arm without a
            // value
            auto chain{ p.symbol( "d", 4 ) };
            for ( std::uint64_t k{ 10 }; k-- > 0; )
                chain = p.select(
                    p.compare( symbolic::e_kind::cmp_eq, pool[ 0 ], p.constant( k * 3, 8 ) ),
                    k == 4 ? p.symbol( "none", 4 ) : pool[ 7 + k ], chain );
            chain = p.select( p.compare( symbolic::e_kind::cmp_eq, pool[ 0 ], p.constant( 6, 8 ) ), pool[ 1 ], chain );
            pool.push_back( chain );
            pool.push_back( p.binary( symbolic::e_kind::add, chain, pool.back( ) ) );

            const std::vector< symbolic::id_t > roots( pool.begin( ) + 7, pool.end( ) );
            const symbolic::c_compiled          code{ p, roots };
            const auto                          names{ code.symbols( ) };
            symbolic::values_t                  values{ };
            std::size_t                         agree{ };
            std::size_t                         checked{ };
            for ( int t{ }; t < 200; ++t ) {
                std::unordered_map< std::string, std::uint64_t > bind{ };

                for ( const char* name : { "x", "y", "z", "w", "d" } )
                    if ( rnd( ) % 8 != 0 )
                        bind[ name ] = t % 3 == 0
                                         ? rnd( ) % 32
                                         : rnd( ); // small values reach the chain's arms; wide ones test masking

                symbolic::values_t symbols{ };

                for ( const auto& [ name, width ] : names )
                    symbols.push_back( bind.contains( name ) ? std::optional{ bind.at( name ) } : std::nullopt );

                code.run( symbols, p.constant_memory( ), values );

                for ( std::size_t r{ }; r < roots.size( ); ++r ) {
                    ++checked;
                    agree += code.root( r, values ) == p.evaluate( roots[ r ], bind );
                }
            }
            // one symbol changed after a full run: its dependents alone bring every slot up to date
            std::size_t stale{ };

            for ( std::size_t changed{ }; changed < names.size( ); ++changed ) {
                std::vector< std::uint8_t > changing( names.size( ) );

                changing[ changed ] = 1;

                const auto nodes{ code.dependents( changing ) };

                for ( std::uint64_t key{ }; key < 32; ++key ) {
                    symbolic::values_t symbols( names.size( ), key );
                    symbolic::values_t full{ };

                    code.run( symbols, p.constant_memory( ), values );

                    symbols[ changed ] = rnd( ) % 32;

                    code.run_nodes( nodes, symbols, p.constant_memory( ), values );
                    code.run( symbols, p.constant_memory( ), full );

                    stale += values != full ? 1 : 0;
                }
            }

            expect_true( std::format( "program: {} partial run(s) left a value behind", stale ), stale == 0 );

            std::cout << std::format( "program: {}/{} values as evaluate gives them\n", agree, checked );
            expect_true( "program: every value as evaluate gives it", agree == checked );
        }

        // a table read with a symbolic index (a switch's jump table): blasted per entry of the constant data. past the
        // table the value is unknown, so a result that depends on it is refused; under the bounds check it is exact
        {
            symbolic::c_arena t{ };
            t.set_constant_memory(
                []( const std::uint64_t address, const std::uint8_t size ) -> std::optional< std::uint64_t > {
                    constexpr std::array< std::uint32_t, 4 > k_table{ 0x11, 0x22, 0x33, 0x44 };

                    if ( address < 0x1000 || address + size > 0x1010 || size != 4 || ( address & 3 ) != 0 )
                        return std::nullopt;

                    return k_table[ ( address - 0x1000 ) / 4 ];
                },
                { { 0x1000, 0x10 } } );

            const auto x{ t.symbol( "x", 1 ) };
            const auto address{ t.binary(
                symbolic::e_kind::add, t.constant( 0x1000, 8 ),
                t.binary( symbolic::e_kind::shl, t.extract( x, 8 ), t.constant( 2, 8 ) ) ) };
            const auto value{ t.load( address, 4 ) };
            const auto bounded{ t.compare( symbolic::e_kind::cmp_ult, x, t.constant( 4, 1 ) ) };
            const auto under{ [ & ]( const symbolic::id_t c ) {
                return t.binary( symbolic::e_kind::bit_and, t.extract( bounded, 1 ), t.extract( c, 1 ) );
            } };
            const auto is{ [ & ]( const std::uint64_t k ) {
                return t.compare( symbolic::e_kind::cmp_eq, x, t.constant( k, 1 ) );
            } };

            symbolic::solver::c_bit_blaster bb{ t, { { "x", 1 } } };

            const auto picked{ t.compare( symbolic::e_kind::cmp_eq, value, t.constant( 0x33, 4 ) ) };
            expect_true(
                "table read: refused where the read past the table matters", !bb.blast( picked ).has_value( ) );
            expect_true(
                "table read: under the bounds check, value 0x33 is entry 2",
                bb.equivalent( under( picked ), under( is( 2 ) ) ) == std::optional{ true } );

            // a decrypted table value, as VMProtect's dispatch computes the target
            const auto decrypted{ t.binary(
                symbolic::e_kind::add, t.binary( symbolic::e_kind::bit_xor, value, t.constant( 0x5A, 4 ) ),
                t.constant( 7, 4 ) ) };
            const auto target{ t.compare( symbolic::e_kind::cmp_eq, decrypted, t.constant( ( 0x22 ^ 0x5A ) + 7, 4 ) ) };
            expect_true(
                "table read: a decrypted target is entry 1",
                bb.equivalent( under( target ), under( is( 1 ) ) ) == std::optional{ true } );
            expect_true(
                "table read: and not entry 0",
                bb.equivalent( under( target ), under( is( 0 ) ) ) == std::optional{ false } );
        }

        // 200 levels of e = ( e + 1 ) * ( e + 2 ) are a few hundred nodes, but the text has 2^200 leaves. printing has
        // to stop at its limit
        {
            symbolic::c_arena p{ };
            auto              e{ p.symbol( "x", 8 ) };

            for ( int i{ }; i < 200; ++i )
                e = p.binary(
                    symbolic::e_kind::mul, p.binary( symbolic::e_kind::add, e, p.constant( 1, 8 ) ),
                    p.binary( symbolic::e_kind::add, e, p.constant( 2, 8 ) ) );

            expect_true( std::format( "bounded print: the DAG is small ({} nodes)", p.size( ) ), p.size( ) < 1000 );
            const auto text{ p.print( e, 1000 ) };
            expect_true(
                std::format( "bounded print: 1000 chars + \"...\" (got {})", text.size( ) ),
                text.size( ) == 1003 && text.ends_with( "..." ) );
            expect_true( "bounded print: a short expression is whole", p.print( p.symbol( "x", 8 ), 1000 ) == "x" );
            expect_true(
                "bounded print: equal to the unbounded one when it fits",
                p.print( p.binary( symbolic::e_kind::add, p.symbol( "x", 8 ), p.constant( 1, 8 ) ), 1000 )
                    == p.print( p.binary( symbolic::e_kind::add, p.symbol( "x", 8 ), p.constant( 1, 8 ) ) ) );
        }

        // a select has the value of the chosen side, even if the other one has none. without a value for the condition
        // it has no value
        {
            symbolic::c_arena s{ };
            const auto        c{ s.symbol( "c", 1 ) };
            const auto        unbound{ s.symbol( "nobody", 8 ) };
            const auto        loaded{ s.load( s.symbol( "p", 8 ), 8 ) };
            const auto        five{ s.constant( 5, 8 ) };
            const auto        pick_then{ s.select( c, five, unbound ) };
            const auto        pick_else{ s.select( c, loaded, s.constant( 7, 8 ) ) };
            const std::unordered_map< std::string, std::uint64_t > one{ { "c", 1 }, { "p", 0x1000 } };
            const std::unordered_map< std::string, std::uint64_t > zero{ { "c", 0 }, { "p", 0x1000 } };
            expect_true(
                "select: c=1 takes then (else unbound)",
                s.evaluate( pick_then, one ) == std::optional< std::uint64_t >{ 5 } );
            expect_true( "select: c=0 takes the unbound else -> no value", !s.evaluate( pick_then, zero ) );
            expect_true(
                "select: c=0 takes else (then a load)",
                s.evaluate( pick_else, zero ) == std::optional< std::uint64_t >{ 7 } );
            expect_true( "select: c=1 takes the load -> no value", !s.evaluate( pick_else, one ) );
            expect_true( "select: unknown condition -> no value", !s.evaluate( pick_then, { } ) );

            // the memo is shared: a later evaluation under the same binding reuses what the first stored
            symbolic::c_arena::eval_memo_t memo{ };
            expect_true(
                "select: memo, first", s.evaluate( pick_then, one, memo ) == std::optional< std::uint64_t >{ 5 } );
            expect_true(
                "select: memo, second", s.evaluate( pick_then, one, memo ) == std::optional< std::uint64_t >{ 5 } );

            // 50,000 nested selects, which would be too deep for recursion
            constexpr auto k_levels{ 50'000 };
            auto           e{ s.symbol( "x", 8 ) };

            for ( int i{ }; i < k_levels; ++i )
                e = s.select(
                    s.symbol( std::format( "k{}", i % 4 ), 1 ), e, s.constant( static_cast< std::uint64_t >( i ), 8 ) );

            std::unordered_map< std::string, std::uint64_t > keep{ { "x", 42 } };

            for ( int i{ }; i < 4; ++i )
                keep[ std::format( "k{}", i ) ] = 1;

            expect_true(
                "select: deep chain, every condition true -> x",
                s.evaluate( e, keep ) == std::optional< std::uint64_t >{ 42 } );
            keep[ "k3" ] = 0; // the outermost level with k3 is i = 49'999 (49'999 % 4 == 3): it picks its leaf
            expect_true(
                "select: deep chain, outermost k3 false -> its leaf",
                s.evaluate( e, keep ) == std::optional< std::uint64_t >{ 49'999 } );
        }

        // a value that is put together from its own bytes becomes the value again
        {
            symbolic::c_arena s{ };
            const auto        x{ s.symbol( "x", 8 ) };
            auto              bytes{ s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFF, 8 ) ) };

            for ( std::uint64_t k{ 1 }; k < 4; ++k ) {
                const auto field{ s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::shr, x, s.constant( 8 * k, 8 ) ),
                    s.constant( 0xFF, 8 ) ) };
                bytes = s.binary(
                    symbolic::e_kind::bit_or, bytes, s.binary( symbolic::e_kind::shl, field, s.constant( 8 * k, 8 ) ) );
            }

            expect_equal(
                "coalesce: four bytes of x", s.print( bytes ),
                s.print( s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFFFF'FFFF, 8 ) ) ) );

            const auto r8{ s.extract( s.extract( s.symbol( "r8", 8 ), 4 ), 8 ) };
            auto       widened{ s.binary( symbolic::e_kind::bit_and, r8, s.constant( 0xFF, 8 ) ) };

            for ( std::uint64_t k{ 1 }; k < 4; ++k ) {
                const auto field{ s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::shr, r8, s.constant( 8 * k, 8 ) ),
                    s.constant( 0xFF, 8 ) ) };
                widened = s.binary(
                    symbolic::e_kind::bit_or, widened,
                    s.binary( symbolic::e_kind::shl, field, s.constant( 8 * k, 8 ) ) );
            }

            expect_true( "coalesce: a widened 32-bit value reassembles to itself", widened == r8 );

            // the same, each byte cut and widened
            const auto word{ s.symbol( "word", 4 ) };
            auto       moved{ s.extract( s.extract( word, 1 ), 4 ) };

            for ( std::uint64_t k{ 1 }; k < 4; ++k ) {
                const auto low{ s.extract( s.binary( symbolic::e_kind::shr, word, s.constant( 8 * k, 4 ) ), 1 ) };
                moved = s.binary(
                    symbolic::e_kind::bit_or, moved,
                    s.binary( symbolic::e_kind::shl, s.extract( low, 4 ), s.constant( 8 * k, 4 ) ) );
            }

            expect_true( "coalesce: four bytes, each cut and widened, are the word", moved == word );

            // a field that begins in the node's last byte has nothing past it: byte 4 is in neither here
            const auto last{ s.binary(
                symbolic::e_kind::shl,
                s.extract( s.extract( s.binary( symbolic::e_kind::shr, x, s.constant( 24, 8 ) ), 2 ), 4 ),
                s.constant( 24, 4 ) ) };
            const auto fifth{ s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFF00'0000'0000, 8 ) ) };

            expect_true(
                "coalesce: a field cut by its node",
                s.evaluate( s.binary( symbolic::e_kind::bit_or, last, fifth ), { { "x", 0x1122'3344'5566'7788 } } )
                    == std::optional< std::uint64_t >{ 0x3300'5500'0000 } );

            // not a run: bytes 0 and 2 stay two fields, and the value is still right
            const auto      gap{ s.binary(
                symbolic::e_kind::bit_or, s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFF, 8 ) ),
                s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFF0000, 8 ) ) ) };
            std::mt19937_64 random{ 0xC0A1U };
            auto            same{ true };

            for ( int i{ }; i < 200; ++i ) {
                const auto v{ random( ) };
                same = same
                    && s.evaluate( bytes, { { "x", v } } ) == std::optional{ v & 0xFFFF'FFFFULL }
                    && s.evaluate( gap, { { "x", v } } ) == std::optional{ v & 0xFF00FFULL }
                    && s.evaluate( widened, { { "r8", v } } ) == std::optional{ v & 0xFFFF'FFFFULL };
            }

            expect_true( "coalesce: values unchanged on 200 random inputs", same );
        }

        // a bitwise operation repeated with constants: one operation; a double complement is gone
        {
            symbolic::c_arena s{ };
            const auto        x{ s.symbol( "x", 4 ) };
            const auto        ones{ s.constant( 0xFFFF'FFFF, 4 ) };
            expect_true(
                "chain: (x ^ ~0) ^ ~0 = x",
                s.binary( symbolic::e_kind::bit_xor, s.binary( symbolic::e_kind::bit_xor, x, ones ), ones ) == x );
            expect_equal(
                "chain: (x & 0xFF0) & 0x0FF",
                s.print( s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::bit_and, x, s.constant( 0xFF0, 4 ) ),
                    s.constant( 0x0FF, 4 ) ) ),
                s.print( s.binary( symbolic::e_kind::bit_and, x, s.constant( 0x0F0, 4 ) ) ) );
            const auto      ored{ s.binary(
                symbolic::e_kind::bit_or, s.constant( 0x100, 4 ),
                s.binary( symbolic::e_kind::bit_or, x, s.constant( 0x3, 4 ) ) ) };
            const auto      xored{ s.binary(
                symbolic::e_kind::bit_xor, s.binary( symbolic::e_kind::bit_xor, x, s.constant( 0x5A, 4 ) ),
                s.constant( 0x0F, 4 ) ) };
            std::mt19937_64 random{ 0xC4A1U };
            auto            same{ true };

            for ( int i{ }; i < 200; ++i ) {
                const auto v{ random( ) & 0xFFFF'FFFFULL };
                same = same
                    && s.evaluate( ored, { { "x", v } } ) == std::optional{ v | 0x103ULL }
                    && s.evaluate( xored, { { "x", v } } ) == std::optional{ v ^ 0x55ULL };
            }

            expect_true( "chain: values unchanged on 200 random inputs", same );
        }

        // a condition built from flag arithmetic is rewritten as the comparison proven equal to it, and only then
        {
            symbolic::c_arena         s{ };
            const symbolic::symbols_t symbols{ { "x", 4 }, { "y", 4 } };
            const auto                x{ s.symbol( "x", 4 ) };
            const auto                y{ s.symbol( "y", 4 ) };
            const auto                less_than{ [ & ]( const symbolic::id_t a, const symbolic::id_t b ) {
                // SF ^ OF of a - b: what jl tests
                const auto d{ s.binary( symbolic::e_kind::sub, a, b ) };
                const auto of{ s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::bit_xor, a, b ),
                    s.binary( symbolic::e_kind::bit_xor, a, d ) ) };
                const auto flags{ s.binary( symbolic::e_kind::bit_xor, d, of ) };
                return s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::shr, flags, s.constant( 31, 4 ) ),
                    s.constant( 1, 4 ) );
            } };

            const auto two{ symbolic::solver::simple_condition( s, symbols, less_than( x, y ) ) };
            expect_true(
                "condition: SF^OF of x - y is x <s y", two && *two == s.compare( symbolic::e_kind::cmp_slt, x, y ) );

            const auto one{ symbolic::solver::simple_condition( s, symbols, less_than( x, s.constant( 17, 4 ) ) ) };
            expect_true(
                "condition: SF^OF of x - 17 is x <s 17",
                one && *one == s.compare( symbolic::e_kind::cmp_slt, x, s.constant( 17, 4 ) ) );

            const auto none{ symbolic::solver::simple_condition(
                s, symbols,
                s.binary(
                    symbolic::e_kind::bit_and, s.binary( symbolic::e_kind::bit_and, x, y ), s.constant( 1, 4 ) ) ) };
            expect_true( "condition: (x & y) & 1 is no comparison and stays", !none );

            // low 9 bits all zero, written as VMProtect writes it: ((x ^ ~0) | 0xFFFFFE00) == ~0. the field compare
            const auto all_ones{ s.constant( 0xFFFF'FFFF, 4 ) };
            const auto low_zero{ s.compare(
                symbolic::e_kind::cmp_eq,
                s.binary(
                    symbolic::e_kind::bit_or, s.binary( symbolic::e_kind::bit_xor, x, all_ones ),
                    s.constant( 0xFFFF'FE00, 4 ) ),
                all_ones ) };
            const auto field{ symbolic::solver::simple_condition( s, symbols, low_zero ) };
            expect_true(
                "condition: a low field of x is a field compare",
                field
                    && *field
                           == s.compare(
                               symbolic::e_kind::cmp_eq,
                               s.binary( symbolic::e_kind::bit_and, s.extract( x, 2 ), s.constant( 0x1FF, 2 ) ),
                               s.constant( 0, 2 ) ) );
        }

        // constants added along a chain fold into one (x + c1) + c2, (x - c1) + c2, (c1 + x) - c2
        {
            symbolic::c_arena s{ };
            const auto        x{ s.symbol( "x", 8 ) };
            const auto        k{ [ & ]( const std::uint64_t v ) { return s.constant( v, 8 ); } };
            const auto        chain{ s.binary(
                symbolic::e_kind::add, s.binary( symbolic::e_kind::add, k( 0xFFFF'FFFF'B3FE'79EEULL ), x ),
                k( 0x4C01'8612 ) ) };
            expect_true(
                "add chain: (k1 + x) + k2 is x + (k1 + k2)",
                chain == s.binary( symbolic::e_kind::add, x, k( 0xFFFF'FFFF'B3FE'79EEULL + 0x4C01'8612 ) ) );
            const auto sub_chain{
                s.binary( symbolic::e_kind::sub, s.binary( symbolic::e_kind::sub, x, k( 5 ) ), k( 7 ) ) };
            expect_true(
                "add chain: (x - 5) - 7 is x + -12",
                sub_chain == s.binary( symbolic::e_kind::add, x, k( 0 - 12ULL ) ) );
            const auto back{ s.binary( symbolic::e_kind::add, s.binary( symbolic::e_kind::sub, x, k( 3 ) ), k( 3 ) ) };
            expect_true( "add chain: (x - 3) + 3 is x", back == x );
        }

        // diagrams of random functions of five variables against their truth tables: one node per table. equal calls
        // spelled differently meet in the computed table
        {
            constexpr std::uint32_t                                  k_vars{ 5 };
            symbolic::solver::c_bdd                                  bdd{ };
            std::mt19937_64                                          random{ 5 };
            std::vector< std::pair< std::uint32_t, std::uint32_t > > pool{ { symbolic::solver::c_bdd::k_false, 0 },
                                                                           { symbolic::solver::c_bdd::k_true, ~0U } };
            std::unordered_map< std::uint32_t, std::uint32_t >       node_of{ };
            std::unordered_map< std::uint32_t, std::uint32_t >       table_of{ };
            bool                                                     one_to_one{ true };

            for ( std::uint32_t v{ }; v < k_vars; ++v ) {
                std::uint32_t table{ };

                for ( std::uint32_t row{ }; row < 32; ++row )
                    table |= ( ( row >> v ) & 1U ) << row;

                pool.emplace_back( bdd.var( v ), table );
            }

            for ( int i{ }; i < 20'000; ++i ) {
                const auto any{ [ & ] { return pool[ random( ) % pool.size( ) ]; } };
                const auto [ f, tf ]{ any( ) };
                const auto [ g, tg ]{ any( ) };
                const auto [ h, th ]{ any( ) };

                pool.emplace_back( bdd.ite( f, g, h ), ( tf & tg ) | ( ~tf & th ) );
            }

            for ( const auto& [ node, table ] : pool )
                one_to_one = one_to_one
                          && node_of.try_emplace( table, node ).first->second == node
                          && table_of.try_emplace( node, table ).first->second == table;

            expect_true(
                std::format( "diagram: {} functions, one node each", node_of.size( ) ),
                one_to_one && node_of.size( ) > 1000 );

            const auto              hits{ [] { return symbolic::solver::g_statistics.m_ite_hits; } };
            symbolic::solver::c_bdd fresh{ };
            const auto              x{ fresh.var( 0 ) };
            const auto              y{ fresh.var( 1 ) };
            const auto              before{ hits( ) };
            const auto              same{ fresh.land( x, y ) == fresh.land( y, x )
                                          && fresh.lor( x, y ) == fresh.lor( y, x )
                                          && fresh.ite( x, x, y ) == fresh.lor( x, y )
                                          && fresh.ite( x, y, x ) == fresh.land( x, y ) };

            expect_true( "diagram: operands in either order are one entry", same && hits( ) - before == 6 );
        }

        // the work a budget is made of: 16 per node asked for, 1 per node computed, 10 per diagram operation
        {
            symbolic::c_arena       ar{ };
            symbolic::solver::c_bdd d{ };
            const auto              u{ d.var( 0 ) };
            const auto              v{ d.var( 1 ) };
            const auto              spent{ []( const auto& what ) {
                const auto before{ devirt::recovery::work( ) };
                what( );
                return devirt::recovery::work( ) - before;
            } };

            symbolic::id_t s{ };
            expect_true( "work: a node asked for", spent( [ & ] { s = ar.symbol( "s", 8 ); } ) == 16 );
            expect_true( "work: one that was there", spent( [ & ] { s = ar.symbol( "s", 8 ); } ) == 16 );
            expect_true( "work: a node computed", spent( [ & ] {
                                                      expect_true( "work: s", ar.evaluate( s, { { "s", 7 } } ) == 7U );
                                                  } ) == 1 );
            expect_true( "work: a diagram operation", spent( [ & ] {
                                                          expect_true( "work: u and v", d.land( u, v ) != d.k_false );
                                                      } ) == 10 );
        }

        // work done for this thread on another one counts as its own
        {
            devirt::recovery::measured_t other{ };

            other.m_expressions.m_eval_nodes = 1000;

            const auto before{ devirt::recovery::work( ) };

            devirt::recovery::absorb( other );
            expect_true( "profile: another thread's work is absorbed", devirt::recovery::work( ) == before + 1000 );
        }

        // if the diagram of an expression is too large, the next proof does not build it again. x * K == C is 0 for all
        // samples, so there is a candidate, and the product is too large
        {
            symbolic::c_arena s{ };
            const auto        x{ s.symbol( "x", 8 ) };
            const auto product{ s.binary( symbolic::e_kind::mul, x, s.constant( 0x9E37'79B9'7F4A'7C15ULL, 8 ) ) };
            const auto hit{ s.select(
                s.compare( symbolic::e_kind::cmp_eq, product, s.constant( 0x1234'5678'9ABC'DEF1ULL, 8 ) ),
                s.constant( 1, 8 ), s.constant( 0, 8 ) ) };
            symbolic::solver::c_synthesizer synth{ s, { { "x", 8 } } };
            const auto                      nodes{ [] { return symbolic::solver::g_statistics.m_nodes; } };

            const auto first{ synth.synthesize( hit ) };
            const auto before{ nodes( ) };
            const auto again{ synth.synthesize( hit ) };

            expect_true( "too large: not proven", !first && !again && synth.proofs( ) == 2 );
            expect_true(
                std::format( "too large: the second proof is not tried ({} node(s) made)", nodes( ) - before ),
                nodes( ) == before );
        }

        // the budget of the synthesis is work and not time, so that every machine writes the same expressions.
        // operations on diagrams that were given up count as well
        {
            symbolic::c_arena         s{ };
            const symbolic::symbols_t symbols{ { "x", 8 }, { "y", 8 } };
            const auto                x{ s.symbol( "x", 8 ) };
            const auto                y{ s.symbol( "y", 8 ) };
            const auto b{ [ & ]( const symbolic::e_kind kind, const symbolic::id_t l, const symbolic::id_t r ) {
                return s.binary( kind, l, r );
            } };
            std::vector< symbolic::id_t > work{ };

            // (x ^ v) + 2*(x & v) is x + v; between them x * K == C, which no diagram holds: it drops one
            for ( std::uint64_t i{ }; i < 24; ++i ) {
                const auto v{ b( symbolic::e_kind::add, y, s.constant( 0x1000 + i, 8 ) ) };

                work.push_back(
                    b( symbolic::e_kind::add, b( symbolic::e_kind::bit_xor, x, v ),
                       b( symbolic::e_kind::mul, s.constant( 2, 8 ), b( symbolic::e_kind::bit_and, x, v ) ) ) );

                if ( i % 8 == 3 )
                    work.push_back( s.select(
                        s.compare(
                            symbolic::e_kind::cmp_eq,
                            b( symbolic::e_kind::mul, x, s.constant( 0x9E37'79B9'7F4A'7C15ULL + i, 8 ) ),
                            s.constant( 0x1234'5678'9ABC'DEF1ULL, 8 ) ),
                        s.constant( 1, 8 ), s.constant( 0, 8 ) ) );
            }

            struct run_t {
                std::vector< symbolic::id_t > m_out{ };
                std::uint64_t                 m_work{ };
                std::uint64_t                 m_ite{ }; ///< the diagram operations the profile saw
                bool                          m_out_of_work{ };
            };

            const auto ite{ [] { return symbolic::solver::g_statistics.m_ite; } };
            const auto run{ [ & ]( const std::uint64_t budget ) {
                run_t                           r{ };
                const auto                      before{ ite( ) };
                symbolic::solver::c_synthesizer synth{ s, symbols, budget };

                for ( const auto e : work )
                    r.m_out.push_back( synth.simplify( e ) );

                r.m_work        = synth.work( );
                r.m_ite         = ite( ) - before;
                r.m_out_of_work = synth.out_of_work( );

                return r;
            } };

            const auto all{ run( ~0ULL ) };
            const auto part{ run( all.m_work / 3 ) };
            const auto again{ run( all.m_work / 3 ) };

            expect_true(
                std::format( "work budget: every operation counted ({} of {})", all.m_work, all.m_ite ),
                all.m_work == all.m_ite && part.m_work == part.m_ite && !all.m_out_of_work );
            expect_true(
                std::format( "work budget: a third of it stops early ({} of {})", part.m_work, all.m_work ),
                part.m_out_of_work && part.m_work < all.m_work && part.m_out != all.m_out );
            expect_true(
                "work budget: the same budget, the same expressions",
                again.m_out == part.m_out && again.m_work == part.m_work );
        }

        // a short form is only used if it is proven equal, not if just the samples agree
        {
            symbolic::c_arena         s{ };
            const symbolic::symbols_t symbols{ { "x", 4 }, { "y", 4 }, { "z", 4 } };
            const auto                x{ s.symbol( "x", 4 ) };
            const auto                y{ s.symbol( "y", 4 ) };
            const auto                z{ s.symbol( "z", 4 ) };
            const auto                k{ [ & ]( const std::uint64_t v ) { return s.constant( v, 4 ); } };
            const auto b{ [ & ]( const symbolic::e_kind kind, const symbolic::id_t l, const symbolic::id_t r ) {
                return s.binary( kind, l, r );
            } };
            const auto inv{ [ & ]( const symbolic::id_t v ) { return b( symbolic::e_kind::nand, v, v ); } };
            symbolic::solver::c_synthesizer synth{ s, symbols };

            // ~((~y & ~y) + 1), the form a VM leaves for y - 1
            const auto minus_one{
                inv( b( symbolic::e_kind::add, b( symbolic::e_kind::bit_and, inv( y ), inv( y ) ), k( 1 ) ) ) };
            expect_true(
                "synthesis: ~((~y & ~y) + 1) is y - 1",
                synth.simplify( minus_one ) == b( symbolic::e_kind::add, y, k( 0xFFFF'FFFF ) ) );

            // (x ^ y) + 2 * (x & y): mixed boolean-arithmetic for x + y
            const auto mba_add{
                b( symbolic::e_kind::add, b( symbolic::e_kind::bit_xor, x, y ),
                   b( symbolic::e_kind::mul, k( 2 ), b( symbolic::e_kind::bit_and, x, y ) ) ) };
            expect_true(
                "synthesis: (x ^ y) + 2*(x & y) is x + y",
                synth.simplify( mba_add ) == b( symbolic::e_kind::add, x, y ) );

            // (x | y) - (x & y) is x ^ y; inside a larger expression it is rewritten in place
            const auto mba_xor{
                b( symbolic::e_kind::sub, b( symbolic::e_kind::bit_or, x, y ), b( symbolic::e_kind::bit_and, x, y ) ) };
            const auto outer{ b( symbolic::e_kind::mul, mba_xor, b( symbolic::e_kind::udiv, z, k( 3 ) ) ) };
            expect_true(
                "synthesis: the part (x|y)-(x&y) of a larger expression becomes x ^ y",
                synth.simplify( outer )
                    == b(
                        symbolic::e_kind::mul, b( symbolic::e_kind::bit_xor, x, y ),
                        b( symbolic::e_kind::udiv, z, k( 3 ) ) ) );

            // three inputs: ((x ^ z) + 2*(x & z)) - y is (x + z) - y
            const auto three{
                b( symbolic::e_kind::sub,
                   b( symbolic::e_kind::add, b( symbolic::e_kind::bit_xor, x, z ),
                      b( symbolic::e_kind::mul, k( 2 ), b( symbolic::e_kind::bit_and, x, z ) ) ),
                   y ) };
            const auto three_s{ synth.simplify( three ) };
            expect_true(
                "synthesis: three inputs, two operations",
                three_s == b( symbolic::e_kind::sub, b( symbolic::e_kind::add, x, z ), y )
                    || three_s == b( symbolic::e_kind::add, b( symbolic::e_kind::sub, x, y ), z ) );

            // equal to x except at x == 0x12345678: every sample agrees with x, the proof does not
            const auto near_miss{ s.select( s.compare( symbolic::e_kind::cmp_eq, x, k( 0x1234'5678 ) ), k( 0 ), x ) };
            const auto kept{ synth.simplify( near_miss ) };
            expect_true( "synthesis: an expression that differs from x at one value is not replaced by x", kept != x );
            expect_true(
                "synthesis: ...the candidate x matched every sample and was refused by the proof",
                synth.unproven( ) >= 1 );

            // a division cannot be bit-blasted: nothing about it is taken unproven
            const auto division{ b( symbolic::e_kind::add, b( symbolic::e_kind::udiv, x, k( 7 ) ), k( 0 ) ) };
            const auto division_s{ synth.simplify( division ) };
            expect_true( "synthesis: a division stays", division_s == division );

            // a net around an intermediate value (not an input): ~(~(t & 0x55) & (t | 0x55)) is t ^ ~0x55
            const auto t_mid{
                b( symbolic::e_kind::bit_xor, b( symbolic::e_kind::add, x, y ),
                   b( symbolic::e_kind::shl, z, k( 1 ) ) ) };
            const auto net{ inv(
                b( symbolic::e_kind::bit_and, inv( b( symbolic::e_kind::bit_and, t_mid, k( 0x55 ) ) ),
                   b( symbolic::e_kind::bit_or, t_mid, k( 0x55 ) ) ) ) };
            const auto net_s{ synth.simplify( net ) };
            expect_true(
                "synthesis: a net around an intermediate t folds to t ^ k",
                s.at( net_s ).m_kind == symbolic::e_kind::bit_xor
                    && ( s.at( net_s ).m_a == t_mid || s.at( net_s ).m_b == t_mid ) );

            // a value merged byte by byte from selects on one condition: one select
            const auto cond{ s.compare( symbolic::e_kind::cmp_slt, x, y ) };
            const auto then_v{ b( symbolic::e_kind::add, x, k( 1 ) ) };
            const auto else_v{ b( symbolic::e_kind::bit_xor, y, z ) };
            auto       merged{ k( 0 ) };

            for ( std::uint64_t i{ }; i < 4; ++i ) {
                const auto byte{ [ & ]( const symbolic::id_t v ) {
                    return s.extract( b( symbolic::e_kind::shr, v, k( 8 * i ) ), 1 );
                } };

                merged =
                    b( symbolic::e_kind::bit_or, merged,
                       b( symbolic::e_kind::shl, s.extract( s.select( cond, byte( then_v ), byte( else_v ) ), 4 ),
                          k( 8 * i ) ) );
            }

            const auto merged_s{ synth.simplify( merged ) };
            expect_true(
                "synthesis: four byte selects on one condition become one select",
                merged_s == s.select( cond, then_v, else_v ) );

            // every rewrite keeps the value: the expressions on random inputs
            std::mt19937_64 random{ 0x5717U };
            bool            same{ true };

            for ( int i{ }; i < 500 && same; ++i ) {
                const std::unordered_map< std::string, std::uint64_t > v{ { "x", random( ) & 0xFFFF'FFFF },
                                                                          { "y", random( ) & 0xFFFF'FFFF },
                                                                          { "z", random( ) & 0xFFFF'FFFF } };

                for ( const auto& [ before, after ] :
                      { std::pair{ minus_one, synth.simplify( minus_one ) },
                        std::pair{ outer, synth.simplify( outer ) }, std::pair{ three, three_s },
                        std::pair{ near_miss, kept }, std::pair{ net, net_s }, std::pair{ merged, merged_s } } )
                    same = same && s.evaluate( before, v ) == s.evaluate( after, v );
            }

            expect_true( "synthesis: values unchanged on 500 random inputs", same );
            std::cout << std::format(
                "synthesis: {} rewrite(s), {} proof(s), {} unproven candidate(s)\n", synth.rewrites( ), synth.proofs( ),
                synth.unproven( ) );
        }

        // value_set finds a few values behind masks and sums. a deep expression, or one with many shared parts, must
        // not make it slow
        {
            symbolic::c_arena a{ };
            const auto        x{ a.symbol( "x", 8 ) };
            const auto        idx{ a.binary( symbolic::e_kind::bit_and, x, a.constant( 63, 8 ) ) };
            const auto        small{
                symbolic::value_set( a, a.binary( symbolic::e_kind::add, idx, a.constant( 0x1000, 8 ) ), 64 ) };
            expect_true(
                "value_set: base + (x & 63) is 64 addresses",
                small && small->size( ) == 64 && small->front( ) == 0x1000 );

            // one bit of what is worked out hardly at all, as a processor's flag is
            const auto flag{ a.binary(
                symbolic::e_kind::shr,
                a.binary(
                    symbolic::e_kind::bit_or, a.binary( symbolic::e_kind::mul, x, x ),
                    a.constant( 0xFFFF'FFFF'FFFF'F700, 8 ) ),
                a.constant( 8, 8 ) ) };

            expect_true(
                "value_set: two where all other bits are known",
                symbolic::value_set( a, flag, 8 )
                    == std::vector< std::uint64_t >{ 0xFF'FFFF'FFFF'FFF7, 0xFF'FFFF'FFFF'FFFF } );

            auto deep{ idx };

            for ( int i{ }; i < 200'000; ++i )
                deep = a.select(
                    a.compare( symbolic::e_kind::cmp_eq, x, a.constant( static_cast< std::uint64_t >( i ), 8 ) ), deep,
                    a.binary( symbolic::e_kind::bit_xor, deep, a.constant( 1, 8 ) ) );
            expect_true(
                "value_set: a 200000-deep chain gets no set (and no stack overflow)",
                !symbolic::value_set( a, deep, 64 ) );

            auto shared{ idx };

            for ( int i{ }; i < 40; ++i )
                shared = a.select(
                    a.compare( symbolic::e_kind::cmp_ult, x, a.constant( static_cast< std::uint64_t >( i ) + 100, 8 ) ),
                    shared,
                    a.binary(
                        symbolic::e_kind::bit_xor, shared, a.constant( 1, 8 ) ) ); // each level walks shared twice
            expect_true(
                "value_set: a widely shared 40-level net gets no set (no exponential walk)",
                !symbolic::value_set( a, shared, 64 ) );
        }

        check_shift_counts( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
