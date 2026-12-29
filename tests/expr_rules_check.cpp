#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iostream>
#include <random>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/fold.hpp"
#include "symbolic/expr/value_set.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::tests {

    namespace {

        using symbolic::e_kind;
        using symbolic::solver::c_bdd;
        using bits_t = std::vector< c_bdd::ref_t >; ///< lowest first

        constexpr unsigned    k_seeds{ 5000 };
        constexpr unsigned    k_max_printed{ 10 };
        constexpr std::size_t k_node_limit{ 50'000 }; ///< of a round's diagram: past it the round ends early
        constexpr std::size_t k_max_values{ 64 };     ///< asked of value_set

        /// @brief an expression and what it must compute
        struct built_t {
            symbolic::id_t m_id{ };
            bits_t         m_bits{ };

            [[nodiscard]] std::uint8_t width( ) const { return static_cast< std::uint8_t >( m_bits.size( ) / 8 ); }
        };

        /// @brief the operations bit by bit, for operands of the same width
        class c_meaning {
        public:
            explicit c_meaning( c_bdd& bdd ) : m_bdd{ bdd } {}

            [[nodiscard]] static bits_t resized( bits_t a, const std::size_t size ) {
                a.resize( size, c_bdd::k_false );
                return a;
            }

            [[nodiscard]] static bits_t constant( const std::uint64_t value, const std::uint8_t width ) {
                bits_t out( std::size_t{ width } * 8 );

                for ( std::size_t i{ }; i < out.size( ); ++i )
                    out[ i ] = ( ( value >> i ) & 1U ) != 0 ? c_bdd::k_true : c_bdd::k_false;

                return out;
            }

            [[nodiscard]] bits_t binary( const e_kind kind, const bits_t& a, const bits_t& b ) {
                switch ( kind ) {
                    case e_kind::add:     return sum( a, b, c_bdd::k_false );
                    case e_kind::sub:     return sum( a, inverted( b ), c_bdd::k_true );
                    case e_kind::mul:     return product( a, b );
                    case e_kind::shl:     return shifted( a, b, true );
                    case e_kind::shr:     return shifted( a, b, false );
                    case e_kind::bit_and: return each( a, b, [ & ]( auto x, auto y ) { return m_bdd.land( x, y ); } );
                    case e_kind::bit_or:  return each( a, b, [ & ]( auto x, auto y ) { return m_bdd.lor( x, y ); } );
                    case e_kind::bit_xor: return each( a, b, [ & ]( auto x, auto y ) { return m_bdd.lxor( x, y ); } );
                    case e_kind::nand:
                        return inverted( each( a, b, [ & ]( auto x, auto y ) { return m_bdd.land( x, y ); } ) );
                    default:
                        return inverted( each( a, b, [ & ]( auto x, auto y ) { return m_bdd.lor( x, y ); } ) ); // nor
                }
            }

            [[nodiscard]] c_bdd::ref_t compared( const e_kind kind, const bits_t& a, const bits_t& b ) {
                switch ( kind ) {
                    case e_kind::cmp_eq:  return equal( a, b );
                    case e_kind::cmp_ne:  return m_bdd.lnot( equal( a, b ) );
                    case e_kind::cmp_ult: return below( a, b );
                    case e_kind::cmp_ugt: return below( b, a );
                    case e_kind::cmp_ule: return m_bdd.lnot( below( b, a ) );
                    case e_kind::cmp_uge: return m_bdd.lnot( below( a, b ) );
                    case e_kind::cmp_slt: return below( biased( a ), biased( b ) );
                    case e_kind::cmp_sgt: return below( biased( b ), biased( a ) );
                    case e_kind::cmp_sle: return m_bdd.lnot( below( biased( b ), biased( a ) ) );
                    default:              return m_bdd.lnot( below( biased( a ), biased( b ) ) ); // cmp_sge
                }
            }

            [[nodiscard]] bits_t chosen( const bits_t& when, const bits_t& a, const bits_t& b ) {
                auto any{ c_bdd::k_false };

                for ( const auto x : when )
                    any = m_bdd.lor( any, x );

                return each( a, b, [ & ]( auto x, auto y ) { return m_bdd.ite( any, x, y ); } );
            }

            [[nodiscard]] c_bdd::ref_t equal( const bits_t& a, const bits_t& b ) {
                auto all{ c_bdd::k_true };

                for ( std::size_t i{ }; i < a.size( ); ++i )
                    all = m_bdd.ite( m_bdd.lxor( a[ i ], b[ i ] ), c_bdd::k_false, all );

                return all;
            }

        private:
            template < class F >
            [[nodiscard]] static bits_t each( const bits_t& a, const bits_t& b, const F& f ) {
                bits_t out( a.size( ) );

                std::ranges::transform( a, b, out.begin( ), f );
                return out;
            }

            [[nodiscard]] bits_t inverted( bits_t a ) {
                for ( auto& x : a )
                    x = m_bdd.lnot( x );

                return a;
            }

            /// @brief @p a with its sign bit flipped: signed order as unsigned
            [[nodiscard]] bits_t biased( bits_t a ) {
                a.back( ) = m_bdd.lnot( a.back( ) );
                return a;
            }

            [[nodiscard]] bits_t sum( const bits_t& a, const bits_t& b, c_bdd::ref_t carry ) {
                bits_t out( a.size( ) );

                for ( std::size_t i{ }; i < a.size( ); ++i ) {
                    const auto differ{ m_bdd.lxor( a[ i ], b[ i ] ) };

                    out[ i ] = m_bdd.lxor( differ, carry );
                    carry    = m_bdd.ite( differ, carry, a[ i ] );
                }

                return out;
            }

            [[nodiscard]] c_bdd::ref_t below( const bits_t& a, const bits_t& b ) {
                auto less{ c_bdd::k_false };

                for ( std::size_t i{ }; i < a.size( ); ++i ) // the highest bit that differs decides
                    less = m_bdd.ite( m_bdd.lxor( a[ i ], b[ i ] ), b[ i ], less );

                return less;
            }

            /// @brief one of the two is constant
            [[nodiscard]] bits_t product( const bits_t& a, const bits_t& b ) {
                const auto  known{ std::ranges::all_of( a, []( const auto x ) { return x <= c_bdd::k_true; } ) };
                const auto& factor{ known ? a : b };
                auto        term{ known ? b : a };
                bits_t      out( a.size( ), c_bdd::k_false );

                for ( const auto bit : factor ) {
                    if ( bit == c_bdd::k_true )
                        out = sum( out, term, c_bdd::k_false );

                    term.insert( term.begin( ), c_bdd::k_false );
                    term.pop_back( );
                }

                return out;
            }

            [[nodiscard]] bits_t shifted( bits_t a, const bits_t& count, const bool left ) {
                for ( std::size_t stage{ }; ( std::size_t{ 1 } << stage ) < a.size( ); ++stage ) {
                    const auto by{ std::size_t{ 1 } << stage };
                    bits_t     moved( a.size( ), c_bdd::k_false );

                    if ( left )
                        std::copy(
                            a.begin( ), a.end( ) - static_cast< std::ptrdiff_t >( by ),
                            moved.begin( ) + static_cast< std::ptrdiff_t >( by ) );
                    else
                        std::copy( a.begin( ) + static_cast< std::ptrdiff_t >( by ), a.end( ), moved.begin( ) );

                    a = each( moved, a, [ & ]( auto x, auto y ) { return m_bdd.ite( count[ stage ], x, y ); } );
                }

                return a;
            }

            c_bdd& m_bdd;
        };

        class c_round {
        public:
            explicit c_round( const unsigned seed ) : m_seed{ seed }, m_random{ seed } {
                for ( const auto& [ name, width ] : m_symbols ) {
                    const auto id{ m_arena.symbol( name, width ) };

                    if ( auto bits{ m_blaster.blast( id ) } )
                        m_pool.push_back( { id, std::move( *bits ) } );
                }
            }

            /// @brief the proofs that failed
            [[nodiscard]] unsigned run( ) {
                for ( auto left{ 3 + pick( 10 ) }; left != 0 && !m_bdd.overflow( ); --left ) {
                    m_pool.push_back( next( ) );

                    check( m_pool.back( ) );
                }

                return m_wrong;
            }

            [[nodiscard]] unsigned proven( ) const noexcept { return m_proven; }

            [[nodiscard]] unsigned sets( ) const noexcept { return m_sets; }

        private:
            [[nodiscard]] std::size_t pick( const std::size_t count ) { return m_random( ) % count; }

            /// @brief a register's width mostly; LLVM narrows values to the widths between too
            [[nodiscard]] std::uint8_t any_width( ) {
                return static_cast< std::uint8_t >( pick( 4 ) == 0 ? 1 + pick( 8 ) : std::size_t{ 1 } << pick( 4 ) );
            }

            /// @brief an earlier expression, the last one often: rules look at what an operand is made of
            [[nodiscard]] built_t any( ) { return pick( 3 ) == 0 ? m_pool.back( ) : m_pool[ pick( m_pool.size( ) ) ]; }

            [[nodiscard]] built_t constant( const std::uint8_t width ) {
                const auto                           shift{ 8 * pick( width ) };
                const std::array< std::uint64_t, 9 > common{ 0,
                                                             ~0ULL,
                                                             1,
                                                             1ULL << ( width * 8 - 1 ),
                                                             0xFFULL << shift,
                                                             0xFFFFULL << shift,
                                                             ~0ULL << shift,
                                                             shift,
                                                             m_random( ) };
                const auto value{ common[ pick( common.size( ) ) ] & symbolic::width_mask( width ) };
                return { m_arena.constant( value, width ), c_meaning::constant( value, width ) };
            }

            [[nodiscard]] built_t resized( const built_t& from, const std::uint8_t width ) {
                return { m_arena.extract( from.m_id, width ),
                         c_meaning::resized( from.m_bits, std::size_t{ width } * 8 ) };
            }

            /// @brief the operands keep their widths: the narrower one is zero-extended
            [[nodiscard]] built_t binary( const e_kind kind, const built_t& a, const built_t& b ) {
                const auto size{ std::max( a.m_bits.size( ), b.m_bits.size( ) ) };
                return { m_arena.binary( kind, a.m_id, b.m_id ),
                         m_meaning.binary(
                             kind, c_meaning::resized( a.m_bits, size ), c_meaning::resized( b.m_bits, size ) ) };
            }

            /// @brief an operand for @p a: of its width mostly, as the lifter gives them
            [[nodiscard]] built_t beside( const built_t& a ) {
                switch ( pick( 6 ) ) {
                    case 0:  return any( );
                    case 1:  return constant( any_width( ) );
                    case 2:
                    case 3:  return constant( a.width( ) );
                    default: return resized( any( ), a.width( ) );
                }
            }

            [[nodiscard]] built_t operation( ) {
                constexpr std::array k_kinds{ e_kind::add,     e_kind::sub,    e_kind::nand,    e_kind::nor,
                                              e_kind::bit_and, e_kind::bit_or, e_kind::bit_xor, e_kind::shl,
                                              e_kind::shr,     e_kind::mul };
                const auto           kind{ k_kinds[ pick( k_kinds.size( ) ) ] };
                auto                 a{ any( ) };
                auto b{ kind == e_kind::mul ? constant( pick( 4 ) == 0 ? any_width( ) : a.width( ) ) : beside( a ) };

                if ( pick( 2 ) == 0 )
                    std::swap( a, b );

                return binary( kind, a, b );
            }

            /// @brief ~@p a, in one of the ways VMProtect writes it
            [[nodiscard]] built_t complement( const built_t& a ) {
                const auto    width{ pick( 4 ) == 0 ? any_width( ) : a.width( ) };
                const built_t ones{ m_arena.constant( ~0ULL, width ), c_meaning::constant( ~0ULL, width ) };

                switch ( pick( 4 ) ) {
                    case 0:  return binary( e_kind::nand, a, a );
                    case 1:  return binary( e_kind::nor, a, a );
                    case 2:  return binary( e_kind::nand, ones, a );
                    default: return binary( e_kind::bit_xor, a, ones );
                }
            }

            /// @brief a value against its complement
            [[nodiscard]] built_t against_complement( ) {
                const auto a{ any( ) };
                const auto b{ complement( a ) };
                const auto kind{ any_bitwise( ) };
                return pick( 2 ) == 0 ? binary( kind, a, b ) : binary( kind, b, a );
            }

            /// @brief ~(~a + b), which is a - b where the widths agree
            [[nodiscard]] built_t subtraction( ) {
                const auto a{ any( ) };
                const auto b{ beside( a ) };
                const auto inverse{ complement( a ) };
                const auto sum{ pick( 2 ) == 0 ? binary( e_kind::add, inverse, b )
                                               : binary( e_kind::add, b, inverse ) };
                return pick( 4 ) == 0 ? binary( e_kind::bit_xor, sum, constant( any_width( ) ) ) : complement( sum );
            }

            [[nodiscard]] e_kind any_bitwise( ) {
                constexpr std::array k_kinds{ e_kind::nand, e_kind::nor, e_kind::bit_and, e_kind::bit_or,
                                              e_kind::bit_xor };
                return k_kinds[ pick( k_kinds.size( ) ) ];
            }

            /// @brief one value through bitwise operations with constants, on two ways that meet
            [[nodiscard]] built_t with_constants( ) {
                const auto of{ any( ) };
                const auto way{ [ & ] {
                    auto out{ of };

                    for ( auto left{ pick( 4 ) }; left != 0; --left )
                        out = pick( 4 ) == 0
                                ? complement( out )
                                : binary(
                                      any_bitwise( ), out, constant( pick( 8 ) == 0 ? any_width( ) : of.width( ) ) );

                    return out;
                } };
                const auto a{ way( ) };
                return binary( any_bitwise( ), a, way( ) );
            }

            /// @brief a sum of a few terms one of which is added and taken away
            [[nodiscard]] built_t there_and_back( ) {
                const auto a{ any( ) };
                const auto b{ beside( a ) };
                const auto first{ pick( 2 ) == 0 ? e_kind::add : e_kind::sub };
                auto       out{ pick( 3 ) == 0 ? binary( first, b, a ) : binary( first, a, b ) };

                if ( pick( 2 ) == 0 )
                    out = binary( pick( 2 ) == 0 ? e_kind::add : e_kind::sub, out, beside( out ) );

                if ( pick( 3 ) == 0 )
                    out = complement( out );

                const auto other{ first == e_kind::add ? e_kind::sub : e_kind::add };
                const auto last{ pick( 4 ) == 0 ? first : other };

                return pick( 3 ) == 0 ? binary( last, b, out ) : binary( last, out, b );
            }

            /// @brief bytes [@p first, @p end) of @p v at their place in @p width bytes, masked there or below it
            [[nodiscard]] built_t piece(
                const built_t& v, const std::uint8_t width, const std::size_t first, const std::size_t end ) {
                const auto low{ symbolic::width_mask( static_cast< std::uint8_t >( end - first ) ) };
                const auto known{ [ & ]( const std::uint64_t value, const std::uint8_t bytes ) {
                    return built_t{ m_arena.constant( value, bytes ), c_meaning::constant( value, bytes ) };
                } };

                const auto cut{ static_cast< std::uint8_t >( end - first ) }; // widened again: masked too
                const auto widens{ pick( 2 ) == 0 && ( cut == 1 || cut == 2 || cut == 4 ) };

                if ( first == 0 && widens )
                    return resized( resized( v, cut ), width );

                if ( first == 0 || pick( 2 ) == 0 )
                    return binary( e_kind::bit_and, v, known( low << ( 8 * first ), width ) );

                const auto shift{ known( 8 * first, 1 ) };

                if ( widens )
                    return binary(
                        e_kind::shl, resized( resized( binary( e_kind::shr, v, shift ), cut ), width ), shift );

                const auto mask{ pick( 8 ) == 0 ? low << 8
                                                : low }; // a mask that does not begin with the lowest byte is no field
                return binary(
                    e_kind::shl, binary( e_kind::bit_and, binary( e_kind::shr, v, shift ), known( mask, width ) ),
                    shift );
            }

            /// @brief a value put together again from its bytes, moved a few at a time: adjacent pieces mostly
            [[nodiscard]] built_t pieces( ) {
                const auto  v{ any( ) };
                const auto  width{ pick( 3 ) == 0 ? any_width( ) : v.width( ) };
                std::size_t at{ pick( width ) };
                const auto  take{ [ & ] {
                    const auto first{ at };

                    at = first + 1 + pick( width );

                    const auto out{
                        piece( v, width, first, pick( 8 ) == 0 ? at : std::min< std::size_t >( at, width ) ) };

                    at = pick( 8 ) == 0 || at >= width ? pick( width ) : at;

                    return out;
                } };
                auto        out{ take( ) };

                for ( auto more{ 1 + pick( 2 ) }; more != 0; --more ) {
                    const auto next{ take( ) };

                    out = pick( 2 ) == 0 ? binary( e_kind::bit_or, out, next ) : binary( e_kind::bit_or, next, out );
                }

                return out;
            }

            /// @brief a widened value under a mask that may cover all it had
            [[nodiscard]] built_t masked_widening( ) {
                const auto x{ any( ) };
                const auto width{ any_width( ) };
                const auto mask{ symbolic::width_mask( x.width( ) ) | ( m_random( ) & m_random( ) ) };
                const auto cut{ pick( 4 ) == 0 ? mask << 1 : mask };
                return binary(
                    e_kind::bit_and, resized( x, any_width( ) ),
                    { m_arena.constant( cut, width ), c_meaning::constant( cut, width ) } );
            }

            /// @brief a sum of a few terms over two values, multiples and cut or widened copies of them included
            [[nodiscard]] built_t repeated_sum( ) {
                const std::array of{ any( ), any( ) };
                const auto       width{ any_width( ) };
                const auto       term{ [ & ] {
                    auto t{ of[ pick( 2 ) ] };

                    if ( pick( 2 ) == 0 )
                        t = binary( e_kind::mul, t, constant( t.width( ) ) );

                    return pick( 5 ) == 0 ? t : resized( t, width );
                } };
                auto             out{ term( ) };

                for ( auto more{ 1 + pick( 4 ) }; more != 0; --more )
                    out = binary( e_kind::add, out, pick( 5 ) == 0 ? constant( width ) : term( ) );

                return out;
            }

            [[nodiscard]] built_t comparison( ) {
                constexpr std::array k_kinds{ e_kind::cmp_eq,  e_kind::cmp_ne,  e_kind::cmp_slt, e_kind::cmp_sle,
                                              e_kind::cmp_sgt, e_kind::cmp_sge, e_kind::cmp_ult, e_kind::cmp_ule,
                                              e_kind::cmp_ugt, e_kind::cmp_uge };
                const auto           kind{ k_kinds[ pick( k_kinds.size( ) ) ] };
                const auto           a{ pick( 4 ) == 0 ? constant( any_width( ) ) : any( ) };
                const auto           b{ beside( a ) };
                const auto           size{ std::max( a.m_bits.size( ), b.m_bits.size( ) ) };
                bits_t               bits( 8, c_bdd::k_false );

                bits[ 0 ] = m_meaning.compared(
                    kind, c_meaning::resized( a.m_bits, size ), c_meaning::resized( b.m_bits, size ) );

                // the node carries the width it compares at; its value is the byte 0 or 1
                const auto id{ m_arena.compare( kind, a.m_id, b.m_id ) };

                if ( pick( 2 ) == 0 )
                    return { m_arena.extract( id, 1 ), std::move( bits ) };

                // what computes with it is that wide, whatever the comparison folds to later
                return { id, c_meaning::resized( std::move( bits ), std::size_t{ m_arena.at( id ).m_width } * 8 ) };
            }

            [[nodiscard]] built_t choice( ) {
                const auto when{ pick( 4 ) == 0 ? constant( 1 ) : comparison( ) };
                const auto a{ any( ) };
                const auto b{ beside( a ) };
                const auto size{ std::max( a.m_bits.size( ), b.m_bits.size( ) ) };
                return { m_arena.select( when.m_id, a.m_id, b.m_id ),
                         m_meaning.chosen(
                             when.m_bits, c_meaning::resized( a.m_bits, size ),
                             c_meaning::resized( b.m_bits, size ) ) };
            }

            [[nodiscard]] built_t next( ) {
                switch ( pick( 16 ) ) {
                    case 0:  return resized( any( ), any_width( ) );
                    case 1:  return comparison( );
                    case 2:  return choice( );
                    case 3:  return against_complement( );
                    case 4:  return subtraction( );
                    case 5:  return pieces( );
                    case 6:  return repeated_sum( );
                    case 7:  return masked_widening( );
                    case 8:
                    case 9:  return with_constants( );
                    case 10: return there_and_back( );
                    default: return operation( );
                }
            }

            void fail( const char* what, const built_t& built, const symbolic::id_t got ) {
                if ( ++m_wrong > 1 )
                    return;

                std::cerr << std::format(
                    "FAIL seed {} {}: {} for {}\n", m_seed, what, m_arena.print( got, 300 ),
                    m_arena.print( built.m_id, 300 ) );
            }

            void prove( const char* what, const built_t& built, const symbolic::id_t id, const bits_t& bits ) {
                const auto got{ m_blaster.blast( id ) };

                if ( m_bdd.overflow( ) )
                    return;

                ++m_proven;

                if ( !got || c_meaning::resized( *got, 64 ) != c_meaning::resized( bits, 64 ) )
                    fail( what, built, id );
                else if ( m_arena.at( id ).m_width != bits.size( ) / 8 )
                    fail( "width", built, id );
            }

            void check( const built_t& built ) {
                if ( m_bdd.overflow( ) )
                    return;

                prove( "built", built, built.m_id, built.m_bits );
                prove( "folded", built, symbolic::fold_bitwise( m_arena, built.m_id ), built.m_bits );
                check_substitute( built );
                check_values( built );
            }

            /// @brief z replaced by a constant: the bits where z has that value
            void check_substitute( const built_t& built ) {
                const auto& z{ m_pool[ 2 ] };
                const auto  value{ constant( z.width( ) ) };
                const auto  there{ m_meaning.equal( z.m_bits, value.m_bits ) };

                std::unordered_map< symbolic::id_t, symbolic::id_t > memo{ };
                const auto id{ m_arena.substitute( built.m_id, { { "z", value.m_id } }, memo ) };
                auto       got{ m_blaster.blast( id ) };

                // a comparison folds to one byte, whatever width it compared at
                if ( got && symbolic::is_comparison( m_arena.at( built.m_id ).m_kind ) )
                    got = c_meaning::resized( std::move( *got ), built.m_bits.size( ) );

                if ( !got || got->size( ) != built.m_bits.size( ) ) {
                    if ( !m_bdd.overflow( ) )
                        fail( "substituted", built, id );

                    return;
                }

                auto differ{ c_bdd::k_false };

                for ( std::size_t i{ }; i < got->size( ); ++i )
                    differ = m_bdd.lor( differ, m_bdd.lxor( ( *got )[ i ], built.m_bits[ i ] ) );

                const auto wrong{ m_bdd.land( there, differ ) };

                if ( m_bdd.overflow( ) )
                    return;

                ++m_proven;

                if ( wrong != c_bdd::k_false )
                    fail( "substituted", built, id );
            }

            /// @brief the expression is one of the values value_set names, whatever the input
            void check_values( const built_t& built ) {
                const auto values{ symbolic::value_set( m_arena, built.m_id, k_max_values ) };

                if ( !values )
                    return;

                auto one_of{ c_bdd::k_false };

                for ( const auto v : *values )
                    one_of =
                        m_bdd.lor( one_of, m_meaning.equal( built.m_bits, c_meaning::constant( v, built.width( ) ) ) );

                if ( m_bdd.overflow( ) )
                    return;

                ++m_proven;
                ++m_sets;

                if ( one_of != c_bdd::k_true )
                    fail( "value set", built, built.m_id );
            }

            unsigned            m_seed{ };
            std::mt19937_64     m_random;
            symbolic::c_arena   m_arena{ };
            symbolic::symbols_t m_symbols{ { "x", any_width( ) }, { "y", any_width( ) }, { "z", any_width( ) } };
            symbolic::solver::c_bit_blaster m_blaster{ m_arena, m_symbols, k_node_limit };
            c_bdd&                          m_bdd{ m_blaster.bdd( ) };
            c_meaning                       m_meaning{ m_bdd };
            std::vector< built_t >          m_pool{ };
            unsigned                        m_proven{ };
            unsigned                        m_sets{ };
            unsigned                        m_wrong{ };
        };

    } // namespace

    static int run( ) {
        std::uint64_t proven{ };
        std::uint64_t sets{ };
        unsigned      bad{ };

        for ( unsigned seed{ }; seed < k_seeds && bad < k_max_printed; ++seed ) {
            c_round round{ seed };

            if ( round.run( ) != 0 )
                ++bad;

            proven += round.proven( );
            sets += round.sets( );
        }

        std::cout << std::format( "{} proofs, {} of them of value sets, {} seed(s) failed\n", proven, sets, bad );

        return bad == 0 && sets > 1000 ? 0 : 1;
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
