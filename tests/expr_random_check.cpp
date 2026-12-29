#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <format>
#include <iostream>
#include <optional>
#include <random>
#include <ranges>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/fold.hpp"
#include "symbolic/solver/needed_bits.hpp"
#include "symbolic/solver/table_values.hpp"

namespace devmp::tests {

    namespace {

        using symbolic::e_kind;
        using value_t = std::optional< std::uint64_t >; ///< none if the operation traps

        constexpr std::size_t   k_inputs{ 8 };
        constexpr unsigned      k_seeds{ 60'000 };
        constexpr unsigned      k_max_printed{ 10 };
        constexpr std::uint64_t k_table{ 0x1000 };
        constexpr std::uint64_t k_entry_size{ 8 };

        using values_t = std::array< value_t, k_inputs >;

        struct built_t {
            symbolic::id_t m_id{ };
            std::uint8_t   m_width{ };
            values_t       m_values{ };
        };

        [[nodiscard]] std::uint64_t mask_of( const std::uint8_t width ) {
            return width >= 8 ? ~0ULL : ( 1ULL << ( width * 8 ) ) - 1;
        }

        [[nodiscard]] std::int64_t signed_of( const std::uint64_t value, const std::uint8_t width ) {
            const auto shift{ 64 - width * 8 };
            return static_cast< std::int64_t >( value << shift ) >> shift;
        }

        /// @brief the bits of a shift's count that are read: as many as a register holding the width needs
        [[nodiscard]] std::uint64_t count_mask( const std::uint8_t width ) {
            constexpr std::array< std::uint64_t, 8 > k_masks{ 7, 15, 31, 31, 63, 63, 63, 63 };
            return k_masks[ width - 1U ];
        }

        /// @brief what @p kind gives for @p a and @p b, both already of @p width bytes; the caller truncates
        [[nodiscard]] value_t compute(
            const e_kind kind, const std::uint64_t a, const std::uint64_t b, const std::uint8_t width ) {
            const auto count{ b & count_mask( width ) };
            const auto signed_a{ signed_of( a, width ) };
            const auto signed_b{ signed_of( b, width ) };

            switch ( kind ) {
                case e_kind::add:     return a + b;
                case e_kind::sub:     return a - b;
                case e_kind::mul:     return a * b;
                case e_kind::nand:    return ~( a & b );
                case e_kind::nor:     return ~( a | b );
                case e_kind::bit_and: return a & b;
                case e_kind::bit_or:  return a | b;
                case e_kind::bit_xor: return a ^ b;
                case e_kind::shl:     return a << count;
                case e_kind::shr:     return a >> count;
                case e_kind::udiv:    return b == 0 ? value_t{ } : a / b;
                case e_kind::umod:    return b == 0 ? value_t{ } : a % b;
                case e_kind::sdiv:
                case e_kind::smod:    {
                    if ( b == 0 || ( signed_b == -1 && a == 1ULL << ( width * 8 - 1 ) ) )
                        return value_t{ };

                    return static_cast< std::uint64_t >(
                        kind == e_kind::sdiv ? signed_a / signed_b : signed_a % signed_b );
                }
                case e_kind::cmp_eq:  return a == b;
                case e_kind::cmp_ne:  return a != b;
                case e_kind::cmp_ult: return a < b;
                case e_kind::cmp_ule: return a <= b;
                case e_kind::cmp_slt: return signed_a < signed_b;
                case e_kind::cmp_ugt: return a > b;
                case e_kind::cmp_uge: return a >= b;
                case e_kind::cmp_sle: return signed_a <= signed_b;
                case e_kind::cmp_sgt: return signed_a > signed_b;
                case e_kind::cmp_sge: return signed_a >= signed_b;
                default:              std::abort( ); // not one of the kinds this test draws
            }
        }

        class c_round {
        public:
            explicit c_round( const unsigned seed ) : m_seed{ seed }, m_random{ seed } {}

            /// @brief the comparisons that failed
            [[nodiscard]] unsigned run( ) {
                const auto over_a_table{ m_seed % 4 == 0 };

                if ( over_a_table )
                    add_table_read( );
                else
                    for ( const auto* name : { "x", "y", "z" } )
                        add_symbol( name );

                for ( auto left{ 4 + pick( 14 ) }; left != 0; --left ) {
                    m_pool.push_back( next( ) );

                    check( m_pool.back( ) );
                }

                check_partial_runs( m_pool.back( ) );

                if ( over_a_table )
                    check_table_values( );

                return m_wrong;
            }

            [[nodiscard]] unsigned compared( ) const noexcept { return m_compared; }

        private:
            [[nodiscard]] std::size_t pick( const std::size_t count ) { return m_random( ) % count; }

            /// @brief a register's width mostly; LLVM narrows values to the widths between too
            [[nodiscard]] std::uint8_t any_width( ) {
                return static_cast< std::uint8_t >( pick( 4 ) == 0 ? 1 + pick( 8 ) : std::size_t{ 1 } << pick( 4 ) );
            }

            [[nodiscard]] const built_t& any( ) { return m_pool[ pick( m_pool.size( ) ) ]; }

            /// @brief a value of @p width for every input, the edges of the width among them
            [[nodiscard]] values_t any_values( const std::uint8_t width ) {
                values_t out{ 0, ~0ULL, 1ULL << ( width * 8 - 1 ) };

                for ( auto& value : out )
                    value = value.value_or( m_random( ) ) & mask_of( width );

                return out;
            }

            void add_symbol( const std::string& name ) {
                const auto    width{ any_width( ) };
                const built_t out{ m_arena.symbol( name, width ), width, any_values( width ) };

                for ( std::size_t i{ }; i < k_inputs; ++i )
                    m_inputs[ i ][ name ] = *out.m_values[ i ];

                m_pool.push_back( out );
            }

            /// @brief a read of constant memory, for every input another entry of a table
            void add_table_read( ) {
                const auto width{ any_width( ) };
                const auto table{ any_values( width ) };

                m_arena.set_constant_memory( [ table ]( const std::uint64_t address, const std::uint8_t ) {
                    return table[ ( address - k_table ) / k_entry_size ];
                } );

                for ( std::size_t i{ }; i < k_inputs; ++i )
                    m_inputs[ i ][ "p" ] = m_entries.emplace_back( k_table + i * k_entry_size );

                m_pool.push_back( { m_arena.load( m_arena.symbol( "p", 8 ), width ), width, table } );
            }

            /// @brief the values for all entries at once, with room for a few expressions only. now and then the read
            ///        is one of the same entries the other way round
            void check_table_values( ) {
                const auto                       load{ m_pool.front( ).m_id };
                symbolic::solver::c_table_values values{ m_arena, pick( 400 ) };

                for ( auto left{ 2 * m_pool.size( ) }; left != 0; --left ) {
                    if ( pick( 8 ) == 0 )
                        std::ranges::reverse( m_entries );

                    const auto& built{ any( ) };
                    const auto& got{ values.of( built.m_id, load, m_entries ) };

                    for ( const auto& [ entry, value ] : std::views::zip( m_entries, got ) )
                        if ( const auto input{ ( entry - k_table ) / k_entry_size }; built.m_values[ input ] )
                            compare( "by entry", built, input, value );
                }
            }

            /// @brief @p from at @p width: truncated or zero-extended
            [[nodiscard]] built_t resized( const built_t& from, const std::uint8_t width ) {
                if ( from.m_width == width )
                    return from;

                built_t out{ m_arena.extract( from.m_id, width ), width, from.m_values };

                for ( auto& value : out.m_values )
                    if ( value )
                        *value &= mask_of( width );

                return out;
            }

            /// @brief an operand for @p a: of its width mostly; a narrower or wider one is as good
            [[nodiscard]] built_t beside( const built_t& a ) {
                return pick( 4 ) == 0 ? any( ) : resized( any( ), a.m_width );
            }

            [[nodiscard]] built_t constant( ) {
                const auto                           width{ any_width( ) };
                const std::array< std::uint64_t, 7 > common{ 0, ~0ULL, 1, 3, 0xFF, 0x80, m_random( ) };
                const auto                           value{ common[ pick( common.size( ) ) ] & mask_of( width ) };
                built_t                              out{ m_arena.constant( value, width ), width };

                out.m_values.fill( value );

                return out;
            }

            [[nodiscard]] built_t operation( ) {
                constexpr std::array k_kinds{ e_kind::add,     e_kind::add,    e_kind::add,     e_kind::sub,
                                              e_kind::mul,     e_kind::mul,    e_kind::nand,    e_kind::nor,
                                              e_kind::bit_and, e_kind::bit_or, e_kind::bit_xor, e_kind::shl,
                                              e_kind::shr,     e_kind::udiv,   e_kind::umod,    e_kind::sdiv,
                                              e_kind::smod };

                const auto kind{ k_kinds[ pick( k_kinds.size( ) ) ] };
                auto       a{ any( ) };
                auto       b{ beside( a ) };

                if ( pick( 2 ) == 0 )
                    std::swap( a, b );

                const auto width{ std::max( a.m_width, b.m_width ) };
                built_t    out{ m_arena.binary( kind, a.m_id, b.m_id ), width };

                for ( std::size_t i{ }; i < k_inputs; ++i )
                    if ( a.m_values[ i ] && b.m_values[ i ] ) {
                        if ( const auto value{ compute( kind, *a.m_values[ i ], *b.m_values[ i ], width ) } )
                            out.m_values[ i ] = *value & mask_of( width );
                        else if ( ++m_compared; m_arena.evaluate( out.m_id, m_inputs[ i ] ) && ++m_wrong == 1 )
                            std::cerr << std::format(
                                "FAIL seed {}: a value for a division that traps: {}\n", m_seed,
                                m_arena.print( out.m_id, 300 ) );
                    }

                return out;
            }

            [[nodiscard]] built_t choice( ) {
                constexpr std::array k_kinds{ e_kind::cmp_eq,  e_kind::cmp_ne,  e_kind::cmp_ult, e_kind::cmp_ule,
                                              e_kind::cmp_ugt, e_kind::cmp_uge, e_kind::cmp_slt, e_kind::cmp_sle,
                                              e_kind::cmp_sgt, e_kind::cmp_sge };

                const auto kind{ k_kinds[ pick( k_kinds.size( ) ) ] };
                const auto a{ any( ) };
                const auto b{ beside( a ) };
                const auto taken{ any( ) };
                const auto other{ beside( taken ) };
                const auto width{ std::max( a.m_width, b.m_width ) };
                const auto when{ m_arena.compare( kind, a.m_id, b.m_id ) };
                built_t out{ m_arena.select( when, taken.m_id, other.m_id ), std::max( taken.m_width, other.m_width ) };

                for ( std::size_t i{ }; i < k_inputs; ++i )
                    if ( a.m_values[ i ] && b.m_values[ i ] )
                        out.m_values[ i ] = compute( kind, *a.m_values[ i ], *b.m_values[ i ], width ) != 0U
                                              ? taken.m_values[ i ]
                                              : other.m_values[ i ];

                return out;
            }

            [[nodiscard]] built_t next( ) {
                const auto what{ pick( 10 ) };

                if ( what < 2 )
                    return constant( );

                if ( what < 4 )
                    return resized( any( ), any_width( ) );

                return what == 4 ? choice( ) : operation( );
            }

            void compare( const char* what, const built_t& built, const std::size_t input, const value_t got ) {
                ++m_compared;

                if ( got == built.m_values[ input ] )
                    return;

                if ( ++m_wrong > 1 )
                    return;

                std::cerr << std::format(
                    "FAIL seed {} {}: got {:#x}, want {:#x} for {}\n", m_seed, what, got.value_or( 0 ),
                    *built.m_values[ input ], m_arena.print( built.m_id, 300 ) );
            }

            /// @brief inputs an operation traps on are left out: a rewrite may drop an unused division
            void check( const built_t& built ) {
                const symbolic::c_compiled code{ m_arena, std::array{ built.m_id } };
                const auto                 folded{ symbolic::fold_bitwise( m_arena, built.m_id ) };
                const auto                 needed{ m_random( ) & m_random( ) };
                const auto                 cut{ symbolic::solver::needed_bits( m_arena, built.m_id, needed ) };
                symbolic::values_t         values{ };

                for ( std::size_t i{ }; i < k_inputs; ++i ) {
                    if ( !built.m_values[ i ] )
                        continue;

                    code.run( symbols_of( code, m_inputs[ i ] ), m_arena.constant_memory( ), values );

                    compare( "built", built, i, m_arena.evaluate( built.m_id, m_inputs[ i ] ) );
                    compare( "compiled", built, i, code.root( 0, values ) );
                    compare( "folded", built, i, m_arena.evaluate( folded, m_inputs[ i ] ) );

                    ++m_compared;

                    const auto read{ m_arena.evaluate( cut, m_inputs[ i ] ) };

                    if ( ( !read || ( ( *read ^ *built.m_values[ i ] ) & needed ) != 0 ) && ++m_wrong == 1 )
                        std::cerr << std::format(
                            "FAIL seed {} bits {:#x} needed of {}\n", m_seed, needed,
                            m_arena.print( built.m_id, 300 ) );
                }
            }

            [[nodiscard]] static symbolic::values_t symbols_of(
                const symbolic::c_compiled& code, const symbolic::bindings_t& input ) {
                symbolic::values_t out{ };

                for ( const auto& [ name, width ] : code.symbols( ) )
                    out.emplace_back( input.at( name ) );

                return out;
            }

            /// @brief some symbols changed after a full run: running only their dependents gives every slot the value
            ///        of a full run on the new symbols
            void check_partial_runs( const built_t& built ) {
                const symbolic::c_compiled  code{ m_arena, std::array{ built.m_id } };
                const auto&                 memory{ m_arena.constant_memory( ) };
                std::vector< std::uint8_t > changing( code.symbols( ).size( ) );

                for ( auto& c : changing )
                    c = static_cast< std::uint8_t >( pick( 2 ) );

                const auto         nodes{ code.dependents( changing ) };
                auto               symbols{ symbols_of( code, m_inputs[ 0 ] ) };
                symbolic::values_t partial{ };
                symbolic::values_t full{ };

                code.run( symbols, memory, partial );

                for ( std::size_t i{ 1 }; i < k_inputs; ++i ) {
                    for ( std::size_t s{ }; s < symbols.size( ); ++s )
                        if ( changing[ s ] != 0 )
                            symbols[ s ] = i % 4 == 3 ? value_t{ } : m_inputs[ i ].at( code.symbols( )[ s ].m_name );

                    code.run_nodes( nodes, symbols, memory, partial );
                    code.run( symbols, memory, full );

                    ++m_compared;

                    if ( partial != full && ++m_wrong == 1 )
                        std::cerr << std::format(
                            "FAIL seed {} partial run on input {} for {}\n", m_seed, i,
                            m_arena.print( built.m_id, 300 ) );
                }
            }

            unsigned                                                                 m_seed{ };
            std::mt19937_64                                                          m_random;
            symbolic::c_arena                                                        m_arena{ };
            std::vector< built_t >                                                   m_pool{ };
            std::array< std::unordered_map< std::string, std::uint64_t >, k_inputs > m_inputs{ };
            std::vector< std::uint64_t >                                             m_entries{ }; ///< of the table
            unsigned                                                                 m_compared{ };
            unsigned                                                                 m_wrong{ };
        };

    } // namespace

    static int run( ) {
        std::uint64_t compared{ };
        unsigned      bad{ };

        for ( unsigned seed{ }; seed < k_seeds && bad < k_max_printed; ++seed ) {
            c_round round{ seed };

            if ( round.run( ) != 0 )
                ++bad;

            compared += round.compared( );
        }

        std::cout << std::format( "{} values compared, {} seed(s) failed\n", compared, bad );

        return bad == 0 ? 0 : 1;
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
