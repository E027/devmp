#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <format>
#include <functional>
#include <iostream>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "check.hpp"
#include "random.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/llvm/expressions.hpp"
#include "symbolic/solver/replacement.hpp"

namespace devmp::tests {

    namespace {

        /// @brief roots built at random over x (8 bytes), y (4), z (1), w (2) and every kind of node
        std::vector< symbolic::id_t > random_roots( symbolic::c_arena& a, c_random& rnd, const int count ) {
            std::vector< symbolic::id_t > pool{ a.symbol( "x", 8 ),       a.symbol( "y", 4 ), a.symbol( "z", 1 ),
                                                a.symbol( "w", 2 ),       a.constant( 0, 8 ), a.constant( 3, 1 ),
                                                a.constant( 0xFF00FF, 4 ) };
            constexpr std::array          k_binary{ symbolic::e_kind::add,    symbolic::e_kind::sub,
                                                    symbolic::e_kind::mul,    symbolic::e_kind::bit_and,
                                                    symbolic::e_kind::bit_or, symbolic::e_kind::bit_xor,
                                                    symbolic::e_kind::nand,   symbolic::e_kind::nor,
                                                    symbolic::e_kind::shl,    symbolic::e_kind::shr,
                                                    symbolic::e_kind::udiv,   symbolic::e_kind::sdiv,
                                                    symbolic::e_kind::umod,   symbolic::e_kind::smod };
            constexpr std::array          k_compare{ symbolic::e_kind::cmp_eq,  symbolic::e_kind::cmp_ne,
                                                     symbolic::e_kind::cmp_slt, symbolic::e_kind::cmp_sle,
                                                     symbolic::e_kind::cmp_sgt, symbolic::e_kind::cmp_sge,
                                                     symbolic::e_kind::cmp_ult, symbolic::e_kind::cmp_ule,
                                                     symbolic::e_kind::cmp_ugt, symbolic::e_kind::cmp_uge };
            const auto                    pick{ [ & ] { return pool[ rnd( ) % pool.size( ) ]; } };

            for ( int i{ }; i < count; ++i ) {
                switch ( rnd( ) % 7 ) {
                    case 0:
                    case 1:
                    case 2:
                        pool.push_back( a.binary( k_binary[ rnd( ) % k_binary.size( ) ], pick( ), pick( ) ) );
                        break;
                    case 3:
                        pool.push_back( a.compare( k_compare[ rnd( ) % k_compare.size( ) ], pick( ), pick( ) ) );
                        break;
                    case 4: pool.push_back( a.select( pick( ), pick( ), pick( ) ) ); break;
                    case 5:
                        pool.push_back( a.extract( pick( ), static_cast< std::uint8_t >( 1U + rnd( ) % 8 ) ) );
                        break;
                    default: pool.push_back( a.load( pick( ), 4 ) ); break;
                }
            }

            return { pool.begin( ) + 7, pool.end( ) };
        }

        struct verdicts_t {
            std::size_t m_present{ };
            std::size_t m_exact{ }; ///< the same value, or the same absence, everywhere
            std::size_t m_wrong{ }; ///< another value somewhere
            std::size_t m_more{ };  ///< a value somewhere its root has none
            std::size_t m_fewer{ }; ///< none somewhere its root has one, and nothing worse
        };

        /// @brief compares each candidate with its root for @p samples random inputs. it counts different values, which
        ///        is a wrong translation, values where the root has none, which the caller of the optimizer has to
        ///        reject, and missing ones, which are harmless
        verdicts_t judge(
            const symbolic::c_arena&                              a,
            const std::vector< symbolic::id_t >&                  roots,
            const std::vector< std::optional< symbolic::id_t > >& candidates,
            c_random&                                             rnd,
            const int                                             samples ) {
            verdicts_t out{ };

            for ( std::size_t r{ }; r < roots.size( ); ++r ) {
                if ( !candidates[ r ] )
                    continue;

                ++out.m_present;

                bool wrong{ };
                bool more{ };
                bool fewer{ };

                for ( int s{ }; s < samples && !wrong; ++s ) {
                    std::unordered_map< std::string, std::uint64_t > bind{ };

                    for ( const char* name : { "x", "y", "z", "w" } )
                        if ( rnd( ) % 16 != 0 )
                            switch ( s % 4 ) { // small, small negated, anything
                                case 0:  bind[ name ] = rnd( ) % 8; break;
                                case 1:  bind[ name ] = ~( rnd( ) % 8 ); break;
                                default: bind[ name ] = rnd( ); break;
                            }

                    const auto before{ a.evaluate( roots[ r ], bind ) };
                    const auto after{ a.evaluate( *candidates[ r ], bind ) };
                    wrong = wrong || ( before && after && *before != *after );
                    more  = more || ( !before && after );
                    fewer = fewer || ( before && !after );

                    if ( wrong )
                        std::cout << std::format(
                            "  root {} differs: {}\n    vs {}\n", r, a.print( roots[ r ], 300 ),
                            a.print( *candidates[ r ], 300 ) );
                }

                out.m_wrong += wrong;
                out.m_more += !wrong && more;
                out.m_fewer += !wrong && !more && fewer;
                out.m_exact += !wrong && !more && !fewer;
            }

            return out;
        }

        std::size_t nodes_under( const symbolic::c_arena& a, const symbolic::id_t root ) {
            std::vector< symbolic::id_t >              stack{ root };
            std::unordered_map< symbolic::id_t, bool > seen{ };

            while ( !stack.empty( ) ) {
                const auto x{ stack.back( ) };

                stack.pop_back( );

                if ( x == symbolic::k_none || !seen.emplace( x, true ).second )
                    continue;

                const auto& n{ a.at( x ) };

                if ( n.m_kind != symbolic::e_kind::symbol && n.m_kind != symbolic::e_kind::constant )
                    for ( const auto c : { n.m_a, n.m_b, n.m_c } )
                        stack.push_back( c );
            }

            return seen.size( );
        }

    } // namespace

    /// @brief shifts at every width by every count: one that reaches the width shifts everything out, which LLVM's own
    ///        shift does not promise
    static void check_shift_counts( c_random& rnd ) {
        symbolic::c_arena             a{ };
        const auto                    x{ a.symbol( "x", 8 ) };
        std::vector< symbolic::id_t > roots{ };

        for ( std::uint8_t width{ 1 }; width <= 8; ++width )
            for ( std::uint64_t count{ 1 }; count < 72; ++count )
                for ( const auto kind : { symbolic::e_kind::shl, symbolic::e_kind::shr } )
                    roots.push_back( a.binary( kind, a.extract( x, width ), a.constant( count, width ) ) );

        const auto candidates{ symbolic::llvm::optimize_expressions( a, roots, "O2" ) };

        expect_true( "shifts: LLVM runs", candidates.has_value( ) );

        if ( candidates ) {
            const auto v{ judge( a, roots, *candidates, rnd, 40 ) };

            expect_true(
                std::format(
                    "shifts: {} of {} read back, {} wrong, {} with fewer values", v.m_present, roots.size( ), v.m_wrong,
                    v.m_fewer ),
                v.m_present == roots.size( ) && v.m_wrong == 0 && v.m_fewer == 0 );
        }
    }

    static int run( ) {
        c_random rnd{ 0x11BB'5EEDULL };

        // 1, 2: random expressions, translated only and simplified
        for ( const char* level : { "O0", "O2" } ) {
            symbolic::c_arena a{ };

            a.set_constant_memory(
                []( const std::uint64_t address, const std::uint8_t size ) -> std::optional< std::uint64_t > {
                    if ( address >= 0x100 )
                        return std::nullopt;

                    return ( ( address + 1 ) * 0x9E37'79B9'7F4A'7C15ULL ) & symbolic::width_mask( size );
                } );

            const auto roots{ random_roots( a, rnd, 600 ) };
            const auto candidates{ symbolic::llvm::optimize_expressions( a, roots, level ) };
            expect_true( std::format( "{}: LLVM runs", level ), candidates.has_value( ) );

            if ( !candidates )
                continue;

            const auto v{ judge( a, roots, *candidates, rnd, 400 ) };

            std::cout << std::format(
                "llvm {}: {}/{} read back: {} exact, {} with a value where the root has none, {} with fewer values, {} "
                "wrong\n",
                level, v.m_present, roots.size( ), v.m_exact, v.m_more, v.m_fewer, v.m_wrong );

            expect_true(
                std::format( "{}: no candidate gives another value where both have one", level ), v.m_wrong == 0 );

            {
                // a root that may not trap: its candidate has a value exactly where it has one (a symbol without a
                // value aside), so with every symbol given, the same value everywhere
                std::size_t trap_free{ };
                std::size_t exact_free{ };
                for ( std::size_t r{ }; r < roots.size( ); ++r )
                    if ( ( *candidates )[ r ] && !a.may_lack_value( roots[ r ] ) ) {
                        ++trap_free;

                        bool same{ true };

                        for ( int t{ }; t < 400 && same; ++t ) {
                            std::unordered_map< std::string, std::uint64_t > bind{ };

                            for ( const char* name : { "x", "y", "z", "w" } )
                                bind[ name ] = t % 4 == 0 ? rnd( ) % 8 : rnd( );

                            same = a.evaluate( roots[ r ], bind ) == a.evaluate( *( *candidates )[ r ], bind );
                        }

                        exact_free += same;
                    }
                std::cout << std::format(
                    "llvm {}: roots that may not trap: {}/{} exact with every symbol given\n", level, exact_free,
                    trap_free );
                expect_true(
                    std::format( "{}: every root that may not trap, exact with every symbol given", level ),
                    exact_free == trap_free );
            }

            if ( std::string_view{ level } == "O0" ) {
                expect_true(
                    "-O0: every function is read back (the translation knows every node)",
                    v.m_present == roots.size( ) );
                expect_true(
                    "-O0: translated both ways, every value and every absence as before", v.m_exact == roots.size( ) );
            }
            else {
                expect_true( "-O2: most functions are read back", v.m_present * 10 >= roots.size( ) * 9 );
                // the check before a candidate is kept: it refuses every one whose root may trap (a division, a load:
                // LLVM folds over them as over any value), and keeps the exact ones of the others
                std::size_t refused{ };
                std::size_t kept{ };
                std::size_t must_refuse{ };
                std::size_t must_keep{ };

                for ( std::size_t r{ }; r < roots.size( ); ++r ) {
                    if ( !( *candidates )[ r ] )
                        continue;

                    const auto ok{ symbolic::solver::equality( a, roots[ r ], *( *candidates )[ r ] )
                                   != symbolic::solver::e_equality::refuted };

                    if ( a.may_lack_value( roots[ r ] ) ) {
                        ++must_refuse;
                        refused += !ok;
                    }
                    else {
                        ++must_keep;
                        kept += ok;
                    }
                }

                std::cout << std::format(
                    "llvm check: refuses {}/{} that may trap, keeps {}/{} that may not\n", refused, must_refuse, kept,
                    must_keep );

                expect_true( "check: every candidate of a root that may trap is refused", refused == must_refuse );
                expect_true( "check: every candidate of a root that may not trap is kept", kept == must_keep );
            }
        }

        // 3: ~( ~x - y ) as a VM computes it becomes x + y. ( x ^ y ) + 2 * ( x & y ) does not, -O2 has no rule for
        // that, but its value has to stay the same
        {
            symbolic::c_arena                   a{ };
            const auto                          x{ a.symbol( "x", 4 ) };
            const auto                          y{ a.symbol( "y", 4 ) };
            const auto                          nx{ a.binary( symbolic::e_kind::nor, x, x ) };
            const auto                          d{ a.binary( symbolic::e_kind::sub, nx, y ) };
            const auto                          sum{ a.binary( symbolic::e_kind::nor, d, d ) };
            const auto                          mba{ a.binary(
                symbolic::e_kind::add, a.binary( symbolic::e_kind::bit_xor, x, y ),
                a.binary( symbolic::e_kind::shl, a.binary( symbolic::e_kind::bit_and, x, y ), a.constant( 1, 4 ) ) ) };
            const std::vector< symbolic::id_t > roots{ sum, mba };
            const auto                          candidates{ symbolic::llvm::optimize_expressions( a, roots, "O2" ) };
            expect_true( "handler sum: LLVM runs", candidates.has_value( ) );
            if ( candidates ) {
                const auto v{ judge( a, roots, *candidates, rnd, 400 ) };
                expect_true( "handler sum: read back, every value as before", v.m_present == 2 && v.m_exact == 2 );

                if ( v.m_present == 2 ) {
                    std::cout << std::format(
                        "llvm sum: {} nodes -> {}; mba {} nodes -> {}\n", nodes_under( a, sum ),
                        a.print( *( *candidates )[ 0 ] ), nodes_under( a, mba ), a.print( *( *candidates )[ 1 ] ) );

                    expect_true(
                        "handler sum: ~(~x - y) is x + y",
                        ( *candidates )[ 0 ] == a.binary( symbolic::e_kind::add, x, y ) );
                }
            }
        }

        // 4: what LLVM writes with no node of its own here, read back exactly
        {
            symbolic::c_arena a{ };
            const auto        x{ a.symbol( "x", 4 ) };
            const auto        y{ a.symbol( "y", 4 ) };
            const auto        z{ a.symbol( "z", 1 ) };
            const auto        k{ [ & ]( const std::uint64_t v, const std::uint8_t w ) { return a.constant( v, w ); } };
            const auto        sign{ a.compare( symbolic::e_kind::cmp_slt, x, k( 0, 4 ) ) };
            const std::vector< symbolic::id_t > roots{
                // arithmetic shift right by 3: sign ? ~(~x >> 3) : x >> 3
                a.select(
                    sign,
                    a.binary(
                        symbolic::e_kind::nor,
                        a.binary( symbolic::e_kind::shr, a.binary( symbolic::e_kind::nor, x, x ), k( 3, 4 ) ),
                        k( 0, 4 ) ),
                    a.binary( symbolic::e_kind::shr, x, k( 3, 4 ) ) ),
                // sign extension of z to 4 bytes
                a.select(
                    a.compare( symbolic::e_kind::cmp_slt, z, k( 0, 1 ) ),
                    a.binary( symbolic::e_kind::bit_or, a.extract( z, 4 ), k( 0xFFFF'FF00, 4 ) ), a.extract( z, 4 ) ),
                // signed and unsigned minimum and maximum
                a.select( a.compare( symbolic::e_kind::cmp_slt, x, y ), x, y ),
                a.select( a.compare( symbolic::e_kind::cmp_ugt, x, y ), x, y ),
                // rotate left by y
                a.binary(
                    symbolic::e_kind::bit_or, a.binary( symbolic::e_kind::shl, x, y ),
                    a.binary(
                        symbolic::e_kind::shr, x,
                        a.binary(
                            symbolic::e_kind::sub, k( 32, 4 ),
                            a.binary( symbolic::e_kind::bit_and, y, k( 31, 4 ) ) ) ) ),
                // a funnel shift of two values by y, x where the amount is 0: LLVM's fshl, whose amount 0 gives its
                // first operand
                a.select(
                    a.compare(
                        symbolic::e_kind::cmp_eq, a.binary( symbolic::e_kind::bit_and, y, k( 31, 4 ) ), k( 0, 4 ) ),
                    x,
                    a.binary(
                        symbolic::e_kind::bit_or, a.binary( symbolic::e_kind::shl, x, y ),
                        a.binary(
                            symbolic::e_kind::shr, a.binary( symbolic::e_kind::bit_xor, x, k( 0x5A5A'5A5A, 4 ) ),
                            a.binary(
                                symbolic::e_kind::sub, k( 32, 4 ),
                                a.binary( symbolic::e_kind::bit_and, y, k( 31, 4 ) ) ) ) ) ),
                // absolute value, saturating difference
                a.select( sign, a.binary( symbolic::e_kind::sub, k( 0, 4 ), x ), x ),
                a.select(
                    a.compare( symbolic::e_kind::cmp_ult, x, y ), k( 0, 4 ),
                    a.binary( symbolic::e_kind::sub, x, y ) ) };
            const auto candidates{ symbolic::llvm::optimize_expressions( a, roots, "O2" ) };
            expect_true( "LLVM's own shapes: LLVM runs", candidates.has_value( ) );
            if ( candidates ) {
                const auto v{ judge( a, roots, *candidates, rnd, 2000 ) };

                std::cout << std::format(
                    "llvm shapes: {}/{} read back, {} exact\n", v.m_present, roots.size( ), v.m_exact );

                for ( std::size_t r{ }; r < roots.size( ); ++r )
                    if ( ( *candidates )[ r ] )
                        std::cout << std::format( "  shape {}: {}\n", r, a.print( *( *candidates )[ r ], 400 ) );

                expect_true( "LLVM's own shapes: every one read back", v.m_present == roots.size( ) );
                expect_true( "LLVM's own shapes: every value as before", v.m_exact == v.m_present );
            }
        }

        check_shift_counts( rnd );

        // 6: the check's sampled values decide where the bit-blaster cannot (a product of 32-bit values): a candidate
        // off by one where x is 1 is refused, the expression itself kept
        {
            symbolic::c_arena a{ };
            const auto        x{ a.symbol( "x", 4 ) };
            const auto        y{ a.symbol( "y", 4 ) };
            const auto        product{ a.binary(
                symbolic::e_kind::mul, a.binary( symbolic::e_kind::mul, x, y ),
                a.binary( symbolic::e_kind::add, x, y ) ) };
            const auto        off{ a.binary(
                symbolic::e_kind::add, product,
                a.extract( a.compare( symbolic::e_kind::cmp_eq, x, a.constant( 1, 4 ) ), 4 ) ) };
            expect_true(
                "check: a product is kept as itself",
                symbolic::solver::equality( a, product, product ) != symbolic::solver::e_equality::refuted );
            expect_true(
                "check: a product off by one where x is 1 is refused",
                symbolic::solver::equality( a, product, off ) == symbolic::solver::e_equality::refuted );
        }

        // 5: reads modules written by hand, with one instruction each that LLVM may produce, and compares the values
        // with those computed here
        {
            symbolic::c_arena                                  a{ };
            const auto                                         x{ a.symbol( "x", 4 ) };
            const auto                                         y{ a.symbol( "y", 4 ) };
            const auto                                         z{ a.symbol( "z", 1 ) };
            const auto                                         ir{ std::string{ R"(
define i32 @f0(i32 %0, i32 %1, i8 %2) {
  %4 = and i32 %1, 31
  %5 = ashr i32 %0, %4
  ret i32 %5
}
define i32 @f1(i32 %0, i32 %1, i8 %2) {
  %4 = sext i8 %2 to i32
  ret i32 %4
}
define i32 @f2(i32 %0, i32 %1, i8 %2) {
  %4 = icmp slt i32 %0, %1
  %5 = sext i1 %4 to i32
  ret i32 %5
}
define i32 @f3(i32 %0, i32 %1, i8 %2) {
  %4 = icmp ult i32 %0, %1
  %5 = icmp eq i8 %2, 0
  %6 = icmp slt i1 %4, %5
  %7 = icmp sge i1 %4, %5
  %8 = zext i1 %6 to i32
  %9 = zext i1 %7 to i32
  %10 = shl i32 %9, 1
  %11 = or i32 %8, %10
  ret i32 %11
}
define i32 @f4(i32 %0, i32 %1, i8 %2) {
  %4 = tail call i32 @llvm.fshl.i32(i32 %0, i32 %1, i32 %1)
  ret i32 %4
}
define i32 @f5(i32 %0, i32 %1, i8 %2) {
  %4 = tail call i32 @llvm.fshr.i32(i32 %0, i32 %1, i32 %1)
  ret i32 %4
}
define i32 @f6(i32 %0, i32 %1, i8 %2) {
  %4 = tail call i32 @llvm.smin.i32(i32 %0, i32 %1)
  %5 = tail call i32 @llvm.umax.i32(i32 %0, i32 %1)
  %6 = tail call i32 @llvm.abs.i32(i32 %0, i1 false)
  %7 = tail call i32 @llvm.usub.sat.i32(i32 %0, i32 %1)
  %8 = tail call i32 @llvm.uadd.sat.i32(i32 %0, i32 %1)
  %9 = tail call i32 @llvm.smax.i32(i32 %4, i32 %6)
  %10 = tail call i32 @llvm.umin.i32(i32 %5, i32 %7)
  %11 = xor i32 %9, %10
  %12 = add nuw nsw i32 %11, %8
  ret i32 %12
}
define i32 @f7(i32 %0, i32 %1, i8 %2) {
  %4 = trunc nuw i32 %0 to i1
  %5 = zext i1 %4 to i32
  %6 = sext i8 %2 to i16
  %7 = zext nneg i16 %6 to i32
  %8 = add i32 %5, %7
  ret i32 %8
}
define i32 @f8(i32 %0, i32 %1, i8 %2) {
  %4 = zext i32 %0 to i48
  %5 = shl i48 %4, 16
  %6 = lshr i48 %5, 24
  %7 = sext i32 %1 to i56
  %8 = ashr i56 %7, 8
  %9 = xor i56 %8, 1
  %10 = trunc i48 %6 to i32
  %11 = trunc i56 %9 to i32
  %12 = add i32 %10, %11
  ret i32 %12
}
)" } };
            const std::vector< symbolic::id_t >                roots( 9, a.constant( 0, 4 ) );
            const std::vector< std::vector< symbolic::id_t > > leaves( 9, { x, y, z } );
            const auto parsed{ symbolic::llvm::read_module( a, ir, roots, leaves ) };

            expect_true( "LLVM reads the hand-written module", parsed.has_value( ) );

            const auto read{ parsed.value_or( std::vector< std::optional< symbolic::id_t > >( roots.size( ) ) ) };
            const auto fshl{ []( const std::uint32_t hi, const std::uint32_t lo, const std::uint32_t c ) {
                const auto k{ c & 31U };
                return k == 0 ? hi : ( hi << k ) | ( lo >> ( 32 - k ) );
            } };
            const auto fshr{ []( const std::uint32_t hi, const std::uint32_t lo, const std::uint32_t c ) {
                const auto k{ c & 31U };
                return k == 0 ? lo : ( lo >> k ) | ( hi << ( 32 - k ) );
            } };
            const std::array< std::function< std::uint32_t( std::uint32_t, std::uint32_t, std::uint8_t ) >, 9 >
                        reference{ []( std::uint32_t p, std::uint32_t q, std::uint8_t ) {
                              return static_cast< std::uint32_t >( static_cast< std::int32_t >( p ) >> ( q & 31 ) );
                                  },
                                   []( std::uint32_t, std::uint32_t, std::uint8_t r ) {
                               return static_cast< std::uint32_t >(
                                   static_cast< std::int32_t >( static_cast< std::int8_t >( r ) ) );
                                   },
                                   []( std::uint32_t p, std::uint32_t q, std::uint8_t ) {
                               return static_cast< std::int32_t >( p ) < static_cast< std::int32_t >( q ) ? 0xFFFF'FFFFU
                                                                                                          : 0U;
                                   },
                                   []( std::uint32_t p, std::uint32_t q, std::uint8_t r ) {
                               // i1 as signed: true is -1
                               const int b4{ p < q ? -1 : 0 };
                               const int b5{ r == 0 ? -1 : 0 };
                               return static_cast< std::uint32_t >( ( b4 < b5 ? 1 : 0 ) | ( b4 >= b5 ? 2 : 0 ) );
                                   },
                                   [ & ]( std::uint32_t p, std::uint32_t q, std::uint8_t ) { return fshl( p, q, q ); },
                                   [ & ]( std::uint32_t p, std::uint32_t q, std::uint8_t ) { return fshr( p, q, q ); },
                                   []( std::uint32_t p, std::uint32_t q, std::uint8_t ) {
                               const auto sp{ static_cast< std::int32_t >( p ) };
                               const auto sq{ static_cast< std::int32_t >( q ) };
                               const auto smin{ static_cast< std::uint32_t >( std::min( sp, sq ) ) };
                               const auto umax{ std::max( p, q ) };
                               const auto abs{ sp < 0 ? 0U - p : p };
                               const auto usub{ p < q ? 0U : p - q };
                               const auto uadd{ p + q < p ? 0xFFFF'FFFFU : p + q };
                               const auto smax{ static_cast< std::uint32_t >( std::max(
                                   static_cast< std::int32_t >( smin ), static_cast< std::int32_t >( abs ) ) ) };
                               return ( smax ^ std::min( umax, usub ) ) + uadd;
                                   },
                                   []( std::uint32_t p, std::uint32_t, std::uint8_t r ) {
                               return ( p & 1U )
                                    + static_cast< std::uint32_t >( static_cast< std::uint16_t >(
                                        static_cast< std::int16_t >( static_cast< std::int8_t >( r ) ) ) );
                                   },
                                   []( std::uint32_t p, std::uint32_t q, std::uint8_t ) {
                               const auto high{ ( ( std::uint64_t{ p } << 16 ) & 0xFFFF'FFFF'FFFFU ) >> 24 };
                               const auto low{ static_cast< std::uint32_t >( static_cast< std::int32_t >( q ) >> 8 ) };
                               return static_cast< std::uint32_t >( high ) + ( low ^ 1U );
                                   } };
            std::size_t present{ };
            std::size_t exact{ };
            for ( std::size_t f{ }; f < read.size( ); ++f ) {
                if ( !read[ f ] )
                    continue;

                ++present;

                bool same{ true };

                for ( int s{ }; s < 4000 && same; ++s ) {
                    const auto p{ static_cast< std::uint32_t >( s % 3 == 0 ? rnd( ) % 40 : rnd( ) ) };
                    const auto q{ static_cast< std::uint32_t >( s % 5 == 0 ? rnd( ) % 40 : rnd( ) ) };
                    const auto r{ static_cast< std::uint8_t >( s % 7 == 0 ? 0 : rnd( ) ) };
                    const auto got{ a.evaluate( *read[ f ], { { "x", p }, { "y", q }, { "z", r } } ) };
                    same = got == std::optional< std::uint64_t >{ reference[ f ]( p, q, r ) };

                    if ( !same )
                        std::cout << std::format(
                            "  hand f{} at ({:#x}, {:#x}, {:#x}): {} vs {:#x}\n", f, p, q, r,
                            got ? std::format( "{:#x}", *got ) : "none", reference[ f ]( p, q, r ) );
                }

                exact += same;
            }
            std::cout << std::format(
                "llvm reader: {}/{} hand-written functions read, {} exact\n", present, read.size( ), exact );
            expect_true( "reader: every hand-written function read", present == read.size( ) );
            expect_true( "reader: every one computes what LLVM's instruction computes", exact == present );
        }

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
