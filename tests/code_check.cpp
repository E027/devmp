#include <array>
#include <bit>
#include <cstdint>
#include <expected>
#include <format>
#include <iostream>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

#include "arch/x64/encoder.hpp"
#include "binary/pe/object.hpp"
#include "check.hpp"
#include "devirt/codegen/compile.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/live_code.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/native_function.hpp"
#include "devirt/model/run.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::tests {

    namespace {

        using symbolic::e_kind;
        using symbolic::id_t;

        constexpr std::uint64_t     k_refused{ 0xDEAD'DEAD'DEAD'DEAD };
        constexpr binary::c_address k_buffer{ 0x7FF0'3000'0100 };
        constexpr binary::c_address k_data{ 0x1'4000'0000 };
        constexpr std::uint64_t     k_data_size{ 0x40 };
        constexpr std::uint64_t     k_max_rounds{ 7 }; ///< a loop's counter starts at most here

        /// @brief two words of a buffer rcx points to
        struct words_t {
            std::uint64_t m_wide{ };
            std::uint32_t m_narrow{ };
        };

        class c_random_model {
        public:
            c_random_model( symbolic::c_arena& a, const std::uint64_t seed ) : m_a{ a }, m_r{ seed } {}

            enum class e_shape : std::uint8_t {
                straight,
                loop,
                machine,
            };

            devirt::model::function_model_t make( const e_shape shape ) {
                devirt::model::function_model_t fm{ };

                fm.m_outputs       = { { k_buffer, 8, "buf_100" }, { k_buffer + 8, 4, "buf_108" } };
                fm.m_writes_memory = true;

                const std::vector< id_t > inputs{ m_a.symbol( "rdx", 8 ), m_a.symbol( "r8", 8 ),
                                                  m_a.symbol( "buf_100", 8 ), m_a.symbol( "buf_108", 4 ) };
                const auto                ways{ 1 + m_r( ) % 3 };

                for ( std::uint64_t w{ }; w < ways; ++w ) {
                    devirt::model::path_alt_t alt{ };

                    alt.m_path = condition( inputs );

                    if ( shape == e_shape::loop && w == 0 ) {
                        alt.m_loop = 0;
                        fm.m_loops.push_back( loop( inputs ) );
                    }
                    else if ( shape == e_shape::machine && w == 0 ) {
                        alt.m_machine = 0;
                        fm.m_machines.push_back( machine( inputs ) );
                    }
                    else {
                        alt.m_result = value( inputs, 8 );
                        alt.m_memory = memory( inputs );
                    }

                    fm.m_alts.push_back( std::move( alt ) );
                }

                return fm;
            }

        private:
            symbolic::c_arena& m_a;
            std::mt19937_64    m_r;

            id_t constant( const std::uint8_t width ) {
                constexpr std::array< std::uint64_t, 6 > k_edges{ 0, 1, 2, 7, ~0ULL, 1ULL << 63 };
                return m_a.constant( m_r( ) % 2 != 0 ? k_edges[ m_r( ) % k_edges.size( ) ] : m_r( ), width );
            }

            /// @brief a random expression over @p leaves, @p depth operations deep
            id_t any( const std::vector< id_t >& leaves, const int depth ) {
                constexpr std::array< std::uint8_t, 4 > k_widths{ 1, 2, 4, 8 };
                const auto                              width{ k_widths[ m_r( ) % k_widths.size( ) ] };

                if ( depth == 0 || m_r( ) % 8 == 0 )
                    return m_r( ) % 4 == 0 ? constant( width ) : leaves[ m_r( ) % leaves.size( ) ];

                const auto below{ [ & ] { return any( leaves, depth - 1 ); } };

                switch ( m_r( ) % 12 ) {
                    case 0: return m_a.select( below( ), below( ), below( ) );
                    case 1: return m_a.extract( below( ), width );
                    case 2: {
                        // constant data, or a little past it
                        const auto offset{ m_a.binary( e_kind::bit_and, below( ), m_a.constant( 0x43, 8 ) ) };
                        return m_a.load( m_a.binary( e_kind::add, m_a.constant( k_data.value( ), 8 ), offset ), width );
                    }
                    case 3: {
                        constexpr std::array k_divisions{ e_kind::udiv, e_kind::umod, e_kind::sdiv, e_kind::smod };

                        if ( m_r( ) % 3 == 0 ) // the least number by minus one, sometimes
                            return m_a.binary(
                                k_divisions[ m_r( ) % k_divisions.size( ) ],
                                m_a.constant( 1ULL << ( 8 * width - 1 ), width ),
                                m_a.select( below( ), m_a.constant( ~0ULL, width ), m_a.extract( below( ), width ) ) );

                        return m_a.binary(
                            k_divisions[ m_r( ) % k_divisions.size( ) ], m_a.extract( below( ), width ),
                            m_a.extract( below( ), width ) );
                    }
                    case 4:
                    case 5: {
                        constexpr std::array k_comparisons{ e_kind::cmp_eq, e_kind::cmp_ne, e_kind::cmp_slt,
                                                            e_kind::cmp_ule, e_kind::cmp_ugt };
                        return m_a.compare(
                            k_comparisons[ m_r( ) % k_comparisons.size( ) ], m_a.extract( below( ), width ),
                            m_a.extract( below( ), width ) );
                    }
                    case 6:  return m_r( ) % 4 == 0 ? m_a.symbol( "nothing gives this", width ) : below( );
                    default: {
                        constexpr std::array k_plain{ e_kind::add,     e_kind::sub,    e_kind::mul,
                                                      e_kind::bit_and, e_kind::bit_or, e_kind::bit_xor,
                                                      e_kind::nor,     e_kind::shl,    e_kind::shr };
                        return m_a.binary(
                            k_plain[ m_r( ) % k_plain.size( ) ], m_a.extract( below( ), width ),
                            m_a.extract( below( ), width ) );
                    }
                }
            }

            id_t value( const std::vector< id_t >& leaves, const std::uint8_t width ) {
                return m_a.extract( any( leaves, 3 ), width );
            }

            id_t condition( const std::vector< id_t >& leaves ) {
                if ( m_r( ) % 3 == 0 )
                    return m_a.constant( 1, 1 );

                return m_a.extract( any( leaves, 2 ), 1 );
            }

            std::vector< id_t > memory( const std::vector< id_t >& leaves ) {
                return { m_r( ) % 2 == 0 ? leaves[ 2 ] : value( leaves, 8 ),
                         m_r( ) % 2 == 0 ? leaves[ 3 ] : value( leaves, 4 ) };
            }

            /// @brief the state: n (the counter), x, y and z, each with its start over @p inputs (z's may be missing)
            std::vector< devirt::model::state_var_t > state(
                const std::string& prefix, const std::vector< id_t >& inputs ) {
                std::vector< devirt::model::state_var_t > out{ };
                const auto add{ [ & ]( const char* name, const std::uint8_t size, const id_t initial ) {
                    devirt::model::state_var_t v{ };

                    v.m_is_register = true;
                    v.m_size        = size;
                    v.m_name        = prefix + name;
                    v.m_live        = true;
                    v.m_initial     = initial;
                    out.push_back( std::move( v ) );
                } };
                add( "n", 8, m_a.binary( e_kind::bit_and, m_a.symbol( "r8", 8 ), m_a.constant( k_max_rounds, 8 ) ) );
                add( "x", 8, value( inputs, 8 ) );
                add( "y", 8, value( inputs, 8 ) );
                add( "z", 4, m_r( ) % 3 == 0 ? m_a.symbol( "undefined z", 4 ) : value( inputs, 4 ) );
                return out;
            }

            std::vector< id_t > symbols( const std::vector< devirt::model::state_var_t >& vars ) {
                std::vector< id_t > out{ };

                out.reserve( vars.size( ) );

                for ( const auto& v : vars )
                    out.push_back( m_a.symbol( v.m_name, v.m_size ) );

                return out;
            }

            /// @brief one step on: the counter down by one, the others anything, nothing, or another one's value
            std::vector< id_t > step( const std::vector< id_t >& from ) {
                const auto past{ m_a.select(
                    m_a.compare( e_kind::cmp_ult, from[ 1 ], m_a.constant( 1ULL << 62, 8 ) ),
                    m_a.symbol( std::string{ symbolic::k_past_buffer }, 4 ), m_a.constant( 5, 4 ) ) };
                return { m_a.binary( e_kind::sub, from[ 0 ], m_a.constant( 1, 8 ) ),
                         m_r( ) % 3 == 0 ? from[ 1 + m_r( ) % 2 ] : value( from, 8 ),
                         m_r( ) % 2 == 0 ? from[ m_r( ) % 4 == 0 ? 1 : 2 ] : value( from, 8 ),
                         m_r( ) % 4 == 0   ? symbolic::k_none
                         : m_r( ) % 4 == 0 ? past
                                           : value( from, 4 ) };
            }

            devirt::model::exit_t exit( const std::size_t from, const std::vector< id_t >& s ) {
                return { from, condition( s ), value( s, 8 ), memory( s ) };
            }

            /// @brief @p c, and the counter not yet out
            id_t on( const id_t counter, const id_t c ) {
                return m_a.binary(
                    e_kind::bit_and, m_a.extract( m_a.compare( e_kind::cmp_ne, counter, m_a.constant( 0, 8 ) ), 1 ),
                    c );
            }

            devirt::model::loop_model_t loop( const std::vector< id_t >& inputs ) {
                devirt::model::loop_model_t l{ };

                l.m_vars       = state( "S.", inputs );
                l.m_entry_path = condition( inputs );

                const auto s{ symbols( l.m_vars ) };
                const auto paths{ 1 + m_r( ) % 2 };

                for ( std::uint64_t p{ }; p < paths; ++p ) {
                    devirt::model::loop_path_t path{ };

                    path.m_continue = on( s[ 0 ], condition( s ) );
                    // two that may hold at once: sometimes the same step, sometimes not
                    path.m_next = p == 1 && m_r( ) % 2 == 0 ? l.m_paths[ 0 ].m_next : step( s );

                    if ( p == 1 && m_r( ) % 2 == 0 ) {
                        // the same step except for z. no value and zero are different, two ways to have no value are
                        // not
                        path.m_next = l.m_paths[ 0 ].m_next;

                        const auto       missing{ [ & ]( const id_t x ) {
                            return m_a.binary(
                                e_kind::add, m_a.symbol( "nothing gives this", 4 ), m_a.extract( x, 4 ) );
                        } };
                        const std::array ways{ symbolic::k_none, m_a.constant( 0, 4 ), missing( s[ 1 ] ),
                                               missing( s[ 2 ] ) };

                        l.m_paths[ 0 ].m_next[ 3 ] = ways[ m_r( ) % ways.size( ) ];
                        path.m_next[ 3 ]           = ways[ m_r( ) % ways.size( ) ];
                    }

                    l.m_paths.push_back( std::move( path ) );
                }

                l.m_exits.push_back( exit( 0, s ) );

                if ( m_r( ) % 2 == 0 ) {
                    auto other{ exit( 0, s ) };

                    if ( m_r( ) % 2 == 0 ) {
                        other.m_result = l.m_exits.front( ).m_result;

                        if ( m_r( ) % 4 != 0 )
                            other.m_memory = l.m_exits.front( ).m_memory;
                    }

                    l.m_exits.push_back( std::move( other ) );
                }

                return l;
            }

            devirt::model::machine_model_t machine( const std::vector< id_t >& inputs ) {
                devirt::model::machine_model_t m{ };

                m.m_entry_path = condition( inputs );
                m.m_entry      = m_r( ) % 2;

                for ( const auto* const prefix : { "h0.", "h1." } ) {
                    devirt::model::cut_point_t c{ };

                    c.m_vars = state( prefix, inputs );
                    m.m_cuts.push_back( std::move( c ) );
                }

                for ( std::size_t from{ }; from < 2; ++from ) {
                    const auto s{ symbols( m.m_cuts[ from ].m_vars ) };

                    for ( std::size_t to{ }; to < 2; ++to )
                        if ( m_r( ) % 4 != 0 ) {
                            devirt::model::transition_t t{ };

                            t.m_from      = from;
                            t.m_to        = to;
                            t.m_condition = on( s[ 0 ], condition( s ) );
                            t.m_next      = step( s );
                            m.m_transitions.push_back( std::move( t ) );
                        }

                    for ( std::uint64_t e{ }; e < 1 + m_r( ) % 2; ++e )
                        m.m_exits.push_back( exit( from, s ) );
                }

                return m;
            }
        };

        std::uint64_t address_of( const void* const p ) {
            return reinterpret_cast< std::uint64_t >( p );
        }

        void random_models( ) {
            using enum c_random_model::e_shape;
            std::vector< std::uint8_t > data( k_data_size );

            for ( std::size_t i{ }; i < data.size( ); ++i )
                data[ i ] = static_cast< std::uint8_t >( 37 * i + 11 );

            const std::vector< devirt::codegen::c_constant_t >      constants{ { k_data, data } };
            const std::vector< devirt::codegen::buffer_argument_t > buffers{ { "rcx", k_buffer } };

            for ( const auto& [ shape, what ] :
                  { std::pair{ straight, "straight" }, std::pair{ loop, "loop" }, std::pair{ machine, "machine" } } ) {
                constexpr int k_models{ 150 };
                constexpr int k_inputs{ 200 };
                int           same{ };
                int           answered{ };
                int           refused{ };

                for ( int i{ }; i < k_models; ++i ) {
                    symbolic::c_arena a{ };

                    a.set_constant_memory(
                        [ &data ]( const std::uint64_t address, const std::uint8_t size )
                            -> std::optional< std::uint64_t > {
                            const auto at{ address - k_data.value( ) };

                            if ( address < k_data.value( ) || at + size > data.size( ) )
                                return std::nullopt;

                            std::uint64_t v{ };

                            for ( std::uint8_t b{ }; b < size; ++b )
                                v |= std::uint64_t{ data[ at + b ] } << ( 8 * b );

                            return v;
                        } );

                    const auto seed{ static_cast< std::uint64_t >( 1000 * static_cast< int >( shape ) + i ) };
                    const auto fm{ c_random_model{ a, seed }.make( shape ) };
                    auto       ir{ devirt::codegen::write_model_ir( a, fm, buffers, constants, "f", k_refused ) };
                    expect_true(
                        std::format( "{} {}: written {}", what, i, ir ? std::string{ } : ir.error( ) ),
                        ir.has_value( ) );

                    if ( !ir )
                        continue;

                    const auto code{ devirt::judge::c_live_code::make( std::move( *ir ), "f" ) };
                    expect_true(
                        std::format( "{} {}: compiled {}", what, i, code ? std::string{ } : code.error( ) ),
                        code.has_value( ) );

                    if ( !code )
                        continue;

                    std::mt19937_64                  r{ seed };
                    devirt::model::c_function_runner runner{
                        a, fm }; // one for all inputs: nothing of a run may stay in it
                    const auto number{ [ & ] { return r( ) % 2 == 0 ? r( ) % 9 - 1 : r( ); } };

                    for ( int k{ }; k < k_inputs; ++k ) {
                        const words_t before{ number( ), static_cast< std::uint32_t >( number( ) ) };
                        const auto    rdx{ number( ) };
                        const auto    r8{ number( ) };
                        const auto    m{ runner.run(
                            { { "rdx", rdx },
                              { "r8", r8 },
                              { "buf_100", before.m_wide },
                              { "buf_108", before.m_narrow } },
                            1000 ) };
                        auto          after{ before };
                        const auto    rax{ ( *code )( { address_of( &after ), rdx, r8, 0 } ) };

                        if ( m.m_status == devirt::model::loop_eval_t::e_status::ok ) {
                            ++answered;
                            same += rax == m.m_value
                                 && after.m_wide == m.m_memory[ 0 ]
                                 && after.m_narrow == m.m_memory[ 1 ];
                        }
                        else {
                            ++refused;
                            same += rax == k_refused
                                 && after.m_wide == before.m_wide
                                 && after.m_narrow == before.m_narrow;
                        }
                    }
                }

                std::cout << std::format(
                    "{}: {} models on {} inputs each: {} answered, {} refused, {} as the model\n", what, k_models,
                    k_inputs, answered, refused, same );

                expect_true(
                    std::format( "{}: the code does what the model does", what ), same == k_models * k_inputs );
                expect_true(
                    std::format( "{}: both answers and refusals are seen", what ), answered > 1000 && refused > 1000 );
            }
        }

        /// @brief two nested loops that exchange x and y in each round. k never changes, and c counts the rounds of the
        ///        outer loop. one runner answers all inputs, so nothing of one run may be left for the next
        void values_handed_on( ) {
            symbolic::c_arena a{ };
            const auto        k8{ [ & ]( const std::uint64_t v ) { return a.constant( v, 8 ); } };
            const auto        add{ [ & ]( const id_t x, const id_t y ) { return a.binary( e_kind::add, x, y ); } };
            const auto        vars{ [ & ]( const std::string& prefix, const bool initial ) {
                std::vector< devirt::model::state_var_t > out{ };

                for ( const auto* const name : { "n", "j", "x", "y", "k", "c", "sum" } ) {
                    const std::string s{ name };
                    const auto        given{ s == "n" || s == "x" || s == "y" || s == "k" };

                    auto start{ symbolic::k_none };

                    if ( initial )
                        start = given ? a.symbol( s, 8 ) : k8( 0 );

                    out.push_back( { .m_size = 8, .m_name = prefix + s, .m_live = true, .m_initial = start } );
                }

                // four bytes wide, handed on from eight: cut on the way
                out.push_back( { .m_size = 4, .m_name = prefix + "low", .m_live = true, .m_initial = k8( 0 ) } );

                return out;
            } };
            const auto        at{
                [ & ]( const std::string& prefix, const char* const name ) { return a.symbol( prefix + name, 8 ); } };
            const auto low{ [ & ]( const std::string& prefix ) { return a.symbol( prefix + "low", 4 ); } };

            devirt::model::function_model_t fm{ };
            auto&                           m{ fm.m_machines.emplace_back( ) };

            fm.m_alts.push_back( { .m_path = a.constant( 1, 1 ), .m_machine = 0 } );
            m.m_entry_path = a.constant( 1, 1 );
            m.m_cuts.push_back( { .m_vars = vars( "h0.", true ) } );
            m.m_cuts.push_back( { .m_vars = vars( "h1.", false ) } );

            const std::string o{ "h0." };
            const std::string i{ "h1." };

            // h0: while n: go in with j = 3
            m.m_transitions.push_back(
                { .m_from      = 0,
                  .m_to        = 1,
                  .m_condition = a.compare( e_kind::cmp_ne, at( o, "n" ), k8( 0 ) ),
                  .m_next      = { at( o, "n" ), k8( 3 ), at( o, "x" ), at( o, "y" ), at( o, "k" ),
                                   add( at( o, "c" ), k8( 1 ) ), at( o, "sum" ), low( o ) } } );

            // h1: while j: sum = sum * 5 + 2 * x + y + k * c + low
            const auto product{ a.binary( e_kind::mul, at( i, "k" ), at( i, "c" ) ) };
            const auto more{ add( add( add( at( i, "x" ), at( i, "x" ) ), at( i, "y" ) ), add( product, low( i ) ) ) };

            m.m_transitions.push_back(
                { .m_from      = 1,
                  .m_to        = 1,
                  .m_condition = a.compare( e_kind::cmp_ne, at( i, "j" ), k8( 0 ) ),
                  .m_next = { at( i, "n" ), a.binary( e_kind::sub, at( i, "j" ), k8( 1 ) ), at( i, "x" ), at( i, "y" ),
                              at( i, "k" ), at( i, "c" ), add( a.binary( e_kind::mul, at( i, "sum" ), k8( 5 ) ), more ),
                              at( i, "sum" ) } } );
            m.m_transitions.push_back(
                { .m_from      = 1,
                  .m_to        = 0,
                  .m_condition = a.compare( e_kind::cmp_eq, at( i, "j" ), k8( 0 ) ),
                  .m_next = { a.binary( e_kind::sub, at( i, "n" ), k8( 1 ) ), at( i, "j" ), at( i, "y" ), at( i, "x" ),
                              at( i, "k" ), at( i, "c" ), at( i, "sum" ), low( i ) } } );
            m.m_exits.push_back(
                { .m_from      = 0,
                  .m_condition = a.compare( e_kind::cmp_eq, at( o, "n" ), k8( 0 ) ),
                  .m_result    = add( at( o, "sum" ), at( o, "x" ) ) } );

            const auto expected{ []( std::uint64_t n, std::uint64_t x, std::uint64_t y, const std::uint64_t k ) {
                std::uint64_t sum{ };
                std::uint32_t cut{ };

                for ( std::uint64_t c{ 1 }; n != 0; --n, ++c ) {
                    for ( int j{ }; j < 3; ++j ) {
                        const auto next{ sum * 5 + 2 * x + y + k * c + cut };

                        cut = static_cast< std::uint32_t >( sum );
                        sum = next;
                    }

                    std::swap( x, y );
                }

                return sum + x;
            } };

            devirt::model::c_function_runner runner{ a, fm };
            std::mt19937_64                  r{ 11 };
            int                              wrong{ };

            for ( int t{ }; t < 200; ++t ) {
                const auto n{ r( ) % 9 };
                const auto x{ r( ) };
                const auto y{ r( ) };
                const auto k{ r( ) };
                const auto got{ runner.run( { { "n", n }, { "x", x }, { "y", y }, { "k", k } }, 1000 ) };

                wrong += got.m_status != devirt::model::loop_eval_t::e_status::ok
                      || got.m_value != expected( n, x, y, k );
            }

            expect_true( std::format( "values handed on: {} of 200 wrong", wrong ), wrong == 0 );
        }

        id_t bit_of( symbolic::c_arena& a, const std::uint64_t k ) {
            return a.binary(
                e_kind::bit_and, a.binary( e_kind::shr, a.symbol( "rdx", 8 ), a.constant( k, 8 ) ),
                a.constant( 1, 8 ) );
        }

        void one_arm_read( ) {
            // rcx == 0 ? 7 : *rcx
            symbolic::c_arena                a{ };
            const auto                       p{ a.symbol( "rcx", 8 ) };
            devirt::model::native_function_t f{ };

            f.m_blocks.emplace_back( ).m_branches.emplace_back( ).m_result =
                a.select( a.compare( e_kind::cmp_eq, p, a.constant( 0, 8 ) ), a.constant( 7, 8 ), a.load( p, 8 ) );

            auto ir{ devirt::codegen::write_native_ir( a, f, "f", std::nullopt ) };
            expect_true( "a read on one arm: written", ir.has_value( ) );

            if ( !ir )
                return;

            const auto text{ ir->text( ) };

            expect_true(
                "a read on one arm: the choice is made before the read", text.find( "br i1" ) < text.find( "load" ) );
            const auto code{ devirt::judge::c_live_code::make( std::move( *ir ), "f" ) };
            expect_true( "a read on one arm: compiled", code.has_value( ) );

            if ( !code )
                return;

            const std::uint64_t word{ 42 };
            expect_true( "a read on one arm: a null pointer is not read", ( *code )( { 0, 0, 0, 0 } ) == 7 );
            expect_true( "a read on one arm: another is", ( *code )( { address_of( &word ), 0, 0, 0 } ) == 42 );

            // one read on an arm of each of two choices: neither is made where the other's is used
            const auto bit{ [ & ]( const std::uint64_t k ) { return bit_of( a, k ); } };
            const auto read{ a.load( p, 8 ) };

            f.m_blocks[ 0 ].m_branches[ 0 ].m_result = a.binary(
                symbolic::e_kind::add,
                a.select(
                    bit( 0 ), a.select( bit( 1 ), read, a.constant( 1, 8 ) ),
                    a.select( bit( 2 ), read, a.constant( 2, 8 ) ) ),
                a.select( bit( 3 ), read, a.constant( 3, 8 ) ) );
            f.m_blocks[ 0 ].m_branches[ 0 ].m_terms = { bit( 4 ) };

            auto       two{ devirt::codegen::write_native_ir( a, f, "f", k_refused ) };
            const auto both{
                two ? devirt::judge::c_live_code::make( std::move( *two ), "f" )
                    : std::expected< devirt::judge::c_live_code, std::string >{ std::unexpected( two.error( ) ) } };
            expect_true(
                "reads on arms of choices: compiled " + ( both ? std::string{ } : both.error( ) ), both.has_value( ) );

            if ( !both )
                return;

            int same{ };

            // 42 where bit @p bit of k is set, @p otherwise where not
            const auto pick{
                []( const std::uint64_t bit, const unsigned otherwise ) { return bit != 0 ? 42U : otherwise; } };

            for ( std::uint64_t k{ }; k < 32; ++k ) {
                const auto first{ ( k & 1 ) != 0 ? pick( k & 2, 1U ) : pick( k & 4, 2U ) };
                const auto want{ ( k & 16 ) != 0 ? first + pick( k & 8, 3U ) : k_refused };

                same += ( *both )( { address_of( &word ), k, 0, 0 } ) == want;
            }

            expect_true(
                std::format( "reads on arms of choices, and a state no branch covers refused: {} of 32", same ),
                same == 32 );
        }

        /// @brief a function that decides by a register nobody has set. it may, if it answers the same both ways
        void decides_by_nothing( ) {
            symbolic::c_arena a{ };
            const auto        rcx{ a.symbol( "rcx", 8 ) };
            const auto        plus{
                [ & ]( const std::uint64_t n ) { return a.binary( e_kind::add, rcx, a.constant( n, 8 ) ); } };
            const auto by{ a.compare( e_kind::cmp_eq, a.symbol( "entry_rbp", 8 ), a.constant( 0, 8 ) ) };

            const auto compiled{ [ & ]( const symbolic::id_t one, const symbolic::id_t other ) {
                devirt::model::native_function_t f{ };
                auto&                            branches{ f.m_blocks.emplace_back( ).m_branches };

                branches.push_back( { .m_terms = { by }, .m_result = one } );
                branches.push_back( { .m_result = other } );

                auto ir{ devirt::codegen::write_native_ir( a, f, "f", std::nullopt ) };

                return ir ? devirt::judge::c_live_code::make( std::move( *ir ), "f" )
                          : std::expected< devirt::judge::c_live_code, std::string >{ std::unexpected( ir.error( ) ) };
            } };

            const auto same{ compiled( plus( 1 ), a.binary( e_kind::sub, rcx, a.constant( ~0ULL, 8 ) ) ) };
            const auto two{ compiled( plus( 1 ), plus( 2 ) ) };

            expect_true( "both sides give the same: compiled", same.has_value( ) );
            expect_true( "both sides give the same: the answer", same && ( *same )( { 41, 0, 0, 0 } ) == 42 );
            expect_equal(
                "they give different answers", two ? "compiled" : two.error( ),
                "it reads entry_rbp, which has no value" );
        }

        /// @brief two body paths that always hold at once, each with its own next z: the same one, or a refusal
        void steps_at_once( ) {
            symbolic::c_arena a{ };
            const auto        n{ a.symbol( "S.n", 8 ) };
            const auto        missing{ [ & ]( const std::uint64_t x ) {
                return a.binary( e_kind::add, a.symbol( "nothing gives this", 4 ), a.constant( x, 4 ) );
            } };
            const auto        zero{ a.constant( 0, 4 ) };

            for ( const auto& [ what, first, second, agree ] :
                  { std::tuple{ "zero twice", zero, zero, true },
                    std::tuple{ "zero and one", zero, a.constant( 1, 4 ), false },
                    std::tuple{ "no value and zero", missing( 0 ), zero, false },
                    std::tuple{ "zero and no value", zero, missing( 0 ), false },
                    std::tuple{ "no value on two paths", missing( 1 ), missing( 2 ), true },
                    std::tuple{ "none and zero", symbolic::k_none, zero, false },
                    std::tuple{ "zero and none", zero, symbolic::k_none, false },
                    std::tuple{ "none twice", symbolic::k_none, symbolic::k_none, true },
                    std::tuple{ "kept and what it is", a.symbol( "S.z", 4 ), zero, true },
                    std::tuple{ "kept and another", a.symbol( "S.z", 4 ), a.constant( 1, 4 ), false },
                    std::tuple{ "another and kept", a.constant( 1, 4 ), a.symbol( "S.z", 4 ), false } } ) {
                devirt::model::loop_model_t l{ };

                for ( const auto& [ name, size, initial ] :
                      { std::tuple{ "S.n", std::uint8_t{ 8 }, a.constant( 3, 8 ) },
                        std::tuple{ "S.z", std::uint8_t{ 4 }, zero } } ) {
                    auto& v{ l.m_vars.emplace_back( ) };

                    v.m_size    = size;
                    v.m_name    = name;
                    v.m_live    = true;
                    v.m_initial = initial;
                }

                l.m_entry_path = a.constant( 1, 1 );

                const auto goes_on{ a.compare( e_kind::cmp_ne, n, a.constant( 0, 8 ) ) };

                for ( const auto z : { first, second } )
                    l.m_paths.push_back( { goes_on, { a.binary( e_kind::sub, n, a.constant( 1, 8 ) ), z } } );

                l.m_exits = { { .m_condition = a.constant( 1, 1 ), .m_result = a.constant( 9, 8 ) } };

                devirt::model::function_model_t fm{ };

                fm.m_loops                       = { l };
                fm.m_alts.emplace_back( ).m_path = l.m_entry_path;
                fm.m_alts.front( ).m_loop        = 0;

                const auto want{ agree ? 9 : k_refused };
                const auto m{ devirt::model::run_function_model( a, fm, { }, 10 ) };
                expect_true(
                    std::format( "steps at once, {}: the model", what ),
                    ( m.m_status == devirt::model::loop_eval_t::e_status::ok ) == agree );
                auto       ir{ devirt::codegen::write_model_ir( a, fm, { }, { }, "f", k_refused ) };
                const auto code{
                    ir ? devirt::judge::c_live_code::make( std::move( *ir ), "f" )
                       : std::expected< devirt::judge::c_live_code, std::string >{ std::unexpected( ir.error( ) ) } };
                expect_true( std::format( "steps at once, {}: the code", what ), code && ( *code )( { } ) == want );
            }
        }

        /// @brief one path gives z a value and the path of the next round does not. the old value must not stay
        void value_left_behind( ) {
            symbolic::c_arena a{ };
            const auto        n{ a.symbol( "S.n", 8 ) };
            const auto        z{ a.symbol( "S.z", 4 ) };
            const auto        is{
                [ & ]( const std::uint64_t k ) { return a.compare( e_kind::cmp_eq, n, a.constant( k, 8 ) ); } };

            devirt::model::loop_model_t l{ };

            for ( const auto& [ name, size, initial ] :
                  { std::tuple{ "S.n", std::uint8_t{ 8 }, a.symbol( "rdx", 8 ) },
                    std::tuple{ "S.z", std::uint8_t{ 4 }, a.constant( 3, 4 ) } } ) {
                auto& v{ l.m_vars.emplace_back( ) };

                v.m_size    = size;
                v.m_name    = name;
                v.m_live    = true;
                v.m_initial = initial;
            }

            l.m_entry_path = a.constant( 1, 1 );
            l.m_paths      = { { is( 2 ), { a.constant( 1, 8 ), a.constant( 5, 4 ) } },
                               { is( 1 ), { a.constant( 0, 8 ), symbolic::k_none } },
                               { is( 3 ), { a.constant( 4, 8 ), a.constant( 6, 4 ) } } };
            l.m_exits      = { { .m_condition = a.constant( 1, 1 ), .m_result = a.extract( z, 8 ) } };

            devirt::model::function_model_t fm{ };

            fm.m_loops                       = { l };
            fm.m_alts.emplace_back( ).m_path = l.m_entry_path;
            fm.m_alts.front( ).m_loop        = 0;

            auto       ir{ devirt::codegen::write_model_ir( a, fm, { }, { }, "f", k_refused ) };
            const auto code{
                ir ? devirt::judge::c_live_code::make( std::move( *ir ), "f" )
                   : std::expected< devirt::judge::c_live_code, std::string >{ std::unexpected( ir.error( ) ) } };

            for ( const auto& [ from, want ] : { std::pair{ 0ULL, 3ULL }, std::pair{ 1ULL, k_refused },
                                                 std::pair{ 2ULL, k_refused }, std::pair{ 3ULL, 6ULL } } ) {
                const auto m{ devirt::model::run_function_model( a, fm, { { "rdx", from } }, 10 ) };
                const auto known{ m.m_status == devirt::model::loop_eval_t::e_status::ok };

                expect_true(
                    std::format( "left behind from {}: the model", from ),
                    known ? m.m_value == want : want == k_refused );
                expect_true(
                    std::format( "left behind from {}: the code", from ), code && ( *code )( { 0, from } ) == want );
            }
        }

        /// @brief the buffer code runs on: always at one address, its bytes there and back, a write beside it seen
        void live_page( ) {
            const auto page{ devirt::judge::c_live_page::take( ) };
            expect_true( "the live page", page.has_value( ) );

            if ( !page )
                return;

            expect_true( "the live page: its address", page->address( ) == binary::c_address{ 0x3A5C'0010'0000 } );

            auto* const at{ reinterpret_cast< std::uint8_t* >( page->address( ).value( ) ) };

            std::vector< std::uint8_t > bytes( 0x1000, 7 );

            const auto inside{
                page->with( bytes, [ at ] { at[ 0xFFF ] = static_cast< std::uint8_t >( at[ 0 ] + 1 ); } ) };

            expect_true( "the live page: written inside", inside && bytes.front( ) == 7 && bytes.back( ) == 8 );
            expect_true( "the live page: written past it", !page->with( bytes, [ at ] { at[ 0x1000 ] = 1; } ) );
            expect_true( "the live page: written before it", !page->with( bytes, [ at ] { at[ -1 ] = 1; } ) );
            expect_true( "the live page: clean again", page->with( bytes, [] {} ) );
        }

        /// @brief the bytes made for an image, run outside it: they read the image's constant data and nothing else of
        ///        it, and a call of the fallback is a refusal
        void placed_code( ) {
            const std::vector< devirt::codegen::c_constant_t > constants{
                { k_data + 0x1010, { 0x11, 0x22, 0x33, 0x44 } } };
            const devirt::judge::c_live_code::surroundings_t around{ constants, k_data, 0x2000, k_refused };
            const auto                                       run{ [ & ]( binary::pe::object::block_t code ) {
                code.m_functions = { { "f", 0 } };

                const auto live{ devirt::judge::c_live_code::place( code, "f", around ) };
                return live ? std::format( "{:#x}", ( *live )( { } ) ) : live.error( );
            } };
            const auto                                       read{ [ & ]( const std::uint8_t low ) {
                // mov eax, [ rip + the image's byte 0x1000 + low ]; ret
                return run(
                    { .m_bytes      = { 0x8B, 0x05, low, 0x10, 0x00, 0x00, 0xC3 },
                      .m_references = { { devirt::codegen::k_image, 2 } } } );
            } };

            expect_equal( "placed: a constant", read( 0x10 ), "0x44332211" );
            expect_equal( "placed: past the constants", read( 0x20 ), "0xcccccccc" );
            // jmp fallback
            expect_equal(
                "placed: the fallback",
                run( { .m_bytes = { 0xE9, 0, 0, 0, 0 }, .m_references = { { devirt::codegen::k_fallback, 1 } } } ),
                std::format( "{:#x}", k_refused ) );

            const std::vector< devirt::codegen::c_constant_t > outside{ { k_data + 0x1FFE, { 1, 2, 3, 4 } } };
            const binary::pe::object::block_t code{ .m_bytes      = { 0x8B, 0x05, 0, 0, 0, 0, 0xC3 },
                                                    .m_functions  = { { "f", 0 } },
                                                    .m_references = { { devirt::codegen::k_image, 2 } } };

            expect_true(
                "placed: data outside the image is refused",
                !devirt::judge::c_live_code::place( code, "f", { outside, k_data, 0x2000, k_refused } ) );
        }

        /// @brief a byte read into the register that holds its address: the rest of the register stays
        void byte_over_its_address( ) {
            const auto code{ devirt::judge::c_live_code::make(
                "define i64 @f(ptr %p) {\n"
                "  %at = load i64, ptr %p\n"
                "  %from = inttoptr i64 %at to ptr\n"
                "  %place = getelementptr i8, ptr %from, i64 8\n"
                "  %byte = load i8, ptr %place\n"
                "  %low = zext i8 %byte to i64\n"
                "  %rest = and i64 %at, -256\n"
                "  %both = or i64 %rest, %low\n"
                "  ret i64 %both\n"
                "}\n",
                "f" ) };

            expect_true( "a byte over its address: compiled", code.has_value( ) );

            if ( !code )
                return;

            const std::array< std::uint64_t, 2 > words{ 0, 0x5A };
            const auto                           at{ address_of( words.data( ) ) };

            expect_true(
                "a byte over its address: the rest of it stays",
                ( *code )( { address_of( &at ), 0, 0, 0 } ) == ( ( at & ~std::uint64_t{ 0xFF } ) | 0x5A ) );
        }

        /// @brief where the analysis had a buffer the caller has another address: in the code no number holds the
        ///        first. the buffer is touched only where the function follows its pointer
        void buffer_addresses( ) {
            symbolic::c_arena               a{ };
            devirt::model::function_model_t fm{ };
            devirt::model::path_alt_t       alt{ };
            const auto                      rcx{ a.symbol( "rcx", 8 ) };
            const auto                      rdx{ a.symbol( "rdx", 8 ) };
            const auto                      is{ [ & ]( const std::uint64_t n ) {
                return a.extract( a.compare( symbolic::e_kind::cmp_eq, rdx, a.constant( n, 8 ) ), 1 );
            } };

            // rcx + 1 - the address, folded; rcx ^ the address, which is 0; and the word there
            const auto one{ a.binary( symbolic::e_kind::add, rcx, a.constant( 1 - k_buffer.value( ), 8 ) ) };
            const auto none{ a.binary( symbolic::e_kind::bit_xor, rcx, a.constant( k_buffer.value( ), 8 ) ) };

            alt.m_path   = a.constant( 1, 1 );
            alt.m_memory = { a.symbol( "word", 8 ) };
            alt.m_result =
                a.binary( symbolic::e_kind::add, a.binary( symbolic::e_kind::add, one, none ), alt.m_memory.front( ) );
            fm.m_alts    = { alt };
            fm.m_outputs = { { k_buffer, 8, "word" } };

            const auto                     make{ [ & ]( const devirt::codegen::buffer_argument_t& buffer ) {
                return devirt::codegen::write_model_ir( a, fm, std::array{ buffer }, { }, "f", k_refused )
                    .and_then( []( symbolic::llvm::c_module&& ir ) {
                        return devirt::judge::c_live_code::make( std::move( ir ), "f" );
                    } );
            } };
            std::array< std::uint64_t, 2 > words{ 5, 6 };
            const auto                     at{ reinterpret_cast< std::uint64_t >( words.data( ) ) };

            devirt::codegen::buffer_argument_t buffer{ "rcx", k_buffer };
            const auto                         always{ make( buffer ) };

            expect_true( "an address is the caller's", always && ( *always )( { at, 0, 0, 0 } ) == 6 );

            buffer.m_followed = { is( 1 ) };
            buffer.m_ignored  = { is( 2 ) };

            const auto                           sometimes{ make( buffer ) };
            constexpr std::uint64_t              k_nowhere{ 8 };
            const std::optional< std::uint64_t > refused{ k_refused };

            if ( expect_true( "a pointer followed on one path: made", sometimes.has_value( ) ); !sometimes )
                return;

            expect_true( "followed: read", sometimes->guarded( { at, 1, 0, 0 } ) == 6U );
            expect_true( "followed, to nowhere: faults", !sometimes->guarded( { k_nowhere, 1, 0, 0 } ) );
            expect_true( "not followed: not read", sometimes->guarded( { k_nowhere, 2, 0, 0 } ) == 1U );
            expect_true( "neither: refused", sometimes->guarded( { at, 3, 0, 0 } ) == refused );

            // the word is in a second buffer, which the first one points to
            constexpr auto                     k_behind{ k_buffer + 0x1000 };
            devirt::codegen::buffer_argument_t behind{ "", k_behind };

            behind.m_cell  = k_buffer;
            fm.m_outputs   = { { k_behind, 8, "word" } };
            words.front( ) = 9;

            const auto held{ devirt::codegen::write_model_ir(
                                 a, fm, std::array{ devirt::codegen::buffer_argument_t{ "rcx", k_buffer }, behind },
                                 { }, "f", k_refused )
                                 .and_then( []( symbolic::llvm::c_module&& ir ) {
                                     return devirt::judge::c_live_code::make( std::move( ir ), "f" );
                                 } ) };
            const std::array pointer{ at };

            expect_true(
                "a pointer in a word is followed",
                held && held->guarded( { reinterpret_cast< std::uint64_t >( pointer.data( ) ), 0, 0, 0 } ) == 10U );
        }

        /// @brief a word read early where the page it is in may not be there
        void page_ends( ) {
            using judge_page_t = devirt::judge::c_live_page;

            constexpr std::uint8_t k_reached{ 0x28 };
            constexpr std::size_t  k_last{ judge_page_t::k_hole - 8 }; ///< only the first word is in the first page

            symbolic::c_arena               a{ };
            devirt::model::function_model_t fm{ };
            devirt::model::path_alt_t       alt{ };

            const std::vector< id_t > words{ a.symbol( "first", 8 ), a.symbol( "last", 8 ) };

            alt.m_path   = a.constant( 1, 1 );
            alt.m_memory = words;
            alt.m_result = a.select( a.symbol( "rdx", 8 ), words.back( ), words.front( ) );
            fm.m_alts    = { alt };
            fm.m_outputs = { { k_buffer, 8, "first" }, { k_buffer + k_reached - 8, 8, "last" } };

            const auto memory{ judge_page_t::take( ) };

            if ( expect_true( "memory for a buffer", memory.has_value( ) ); !memory )
                return;

            struct case_t {
                const char*                             m_what{ };
                std::pair< std::int64_t, std::int64_t > m_always{ };
                std::size_t                             m_shift{ };
                bool                                    m_answers{ };
            };

            for ( const auto& c : { case_t{ "none always read, in one page", { 0, 0 }, 0, true },
                                    case_t{ "none always read, over an edge", { 0, 0 }, k_last, false },
                                    case_t{ "the first always read, in one page", { 0, 8 }, 0, true },
                                    case_t{ "the first always read, over an edge", { 0, 8 }, k_last, false },
                                    case_t{ "the last always read, over an edge", { 0x20, k_reached }, k_last, false },
                                    case_t{ "both always read, over an edge", { 0, k_reached }, k_last, true } } ) {
                devirt::codegen::buffer_argument_t buffer{ "rcx", k_buffer };

                buffer.m_size   = k_reached;
                buffer.m_always = c.m_always;

                const auto code{ devirt::codegen::write_model_ir( a, fm, std::array{ buffer }, { }, "f", k_refused )
                                     .and_then( []( symbolic::llvm::c_module&& ir ) {
                                         return devirt::judge::c_live_code::make( std::move( ir ), "f" );
                                     } ) };

                if ( expect_true( std::format( "{}: made", c.m_what ), code.has_value( ) ); !code )
                    continue;

                std::vector< std::uint8_t >    page( k_reached, 0x11 );
                std::optional< std::uint64_t > rax{ };

                std::ignore = memory->with(
                    page, [ & ] { rax = code->guarded( { ( memory->address( ) + c.m_shift ).value( ), 0, 0, 0 } ); },
                    c.m_shift );

                expect_true(
                    std::format( "{}: {}", c.m_what, c.m_answers ? "answers" : "refused" ),
                    rax == ( c.m_answers ? 0x1111'1111'1111'1111 : k_refused ) );
            }
        }

        void refusals( ) {
            symbolic::c_arena               a{ };
            devirt::model::function_model_t fm{ };
            devirt::model::path_alt_t       alt{ };

            alt.m_path   = a.constant( 1, 1 );
            alt.m_result = a.symbol( "global", 8 );
            alt.m_memory = { alt.m_result };
            fm.m_alts    = { alt };
            fm.m_outputs = { { k_data + 0x3000, 8, "global" } };

            const std::vector< devirt::codegen::buffer_argument_t > buffers{ { "rcx", k_buffer } };
            expect_true(
                "a global is refused", !devirt::codegen::write_model_ir( a, fm, buffers, { }, "f", k_refused ) );

            fm.m_outputs.front( ).m_address = k_buffer;

            expect_true(
                "a buffer word is not",
                devirt::codegen::write_model_ir( a, fm, buffers, { }, "f", k_refused ).has_value( ) );
            auto other{ fm };

            other.m_unmodelled_writes = { binary::c_address{ 0x1000 } };

            expect_true(
                "a write the model lacks is refused",
                !devirt::codegen::write_model_ir( a, other, buffers, { }, "f", k_refused ) );
            expect_true( "IR that is none is an error", !devirt::codegen::compile( "define nothing" ) );

            // LLVM finds this one while it writes the code
            const auto no_register{ devirt::codegen::compile(
                "define i64 @f( ) {\n"
                "  %r = call i64 asm \"\", \"={nothing}\"( )\n"
                "  ret i64 %r\n"
                "}\n" ) };

            expect_equal(
                "an error of LLVM's back end is one of compile",
                no_register ? "" : no_register.error( ).substr( 0, 24 ), "LLVM does not compile it" );

            const auto needs{ devirt::codegen::compile(
                "declare i64 @elsewhere( )\n"
                "define i64 @f( ) {\n"
                "  %r = call i64 @elsewhere( )\n"
                "  %s = add i64 %r, 1\n"
                "  ret i64 %s\n"
                "}\n" ) };
            const auto refused{ needs ? binary::pe::object::lay_out( *needs, arch::x64::k_int3 )
                                      : std::expected< binary::pe::object::block_t, std::string >{ } };
            expect_true(
                "an object that needs a symbol is refused", !refused && refused.error( ).contains( "elsewhere" ) );
            const auto keeps{ devirt::codegen::compile(
                "@n = global i64 5\ndefine i64 @f( ) {\n  %r = load i64, ptr @n\n  ret i64 %r\n}\n" ) };
            expect_true(
                "an object with a variable is refused",
                keeps && !binary::pe::object::lay_out( *keeps, arch::x64::k_int3 ) );

            // an immediate after the address: the distance is from the end of the instruction
            const auto after{ devirt::judge::c_live_code::make(
                "@d = externally_initialized constant [2 x i32] [ i32 900, i32 77 ], align 16\n"
                "define i64 @f( i64 %a ) {\n"
                "  %p = getelementptr i32, ptr @d, i64 1\n"
                "  %v = load i32, ptr %p\n"
                "  %c = icmp eq i32 %v, 77\n"
                "  %r = select i1 %c, i64 %a, i64 0\n"
                "  ret i64 %r\n"
                "}\n",
                "f" ) };
            expect_true(
                "a compare with data: " + ( after ? std::string{ } : after.error( ) ),
                after && ( *after )( { 5, 0, 0, 0 } ) == 5 );

            const auto whole{ devirt::codegen::compile(
                "@d = private constant [4 x i64] [ i64 5, i64 6, i64 70, i64 8 ]\n"
                "define i64 @f( i64 %i ) {\n"
                "  %p = getelementptr i64, ptr @d, i64 %i\n"
                "  %v = load i64, ptr %p\n"
                "  ret i64 %v\n"
                "}\n" ) };
            expect_true(
                "code with data: laid out", whole && binary::pe::object::lay_out( *whole, arch::x64::k_int3 ) );

            if ( !whole )
                return;

            int laid_out{ };

            for ( std::size_t size{ }; size < whole->size( ); ++size )
                laid_out +=
                    binary::pe::object::lay_out( std::span{ *whole }.first( size ), arch::x64::k_int3 ).has_value( );

            expect_true( std::format( "a file cut short is refused ({} were not)", laid_out ), laid_out == 0 );
        }

        /// @brief what came in xmm0
        std::uint64_t shown( const double value ) {
            return std::bit_cast< std::uint64_t >( value );
        }

        /// @brief a call finds in xmm0 what is put there for it, whatever is stored for a handler of exceptions before
        void passed_beside_a_handler( ) {
            // the second handler reads one of two values the first one reads too: both are in memory by then
            const auto code{ devirt::judge::c_live_code::make(
                "define i32 @__CxxFrameHandler3( ... ) { ret i32 0 }\n"
                "define i64 @f( i64 %x, i64 %y, i64 %which, i64 %callee ) personality ptr @__CxxFrameHandler3 {\n"
                "  %to = inttoptr i64 %callee to ptr\n"
                "  %a = bitcast i64 %x to double\n"
                "  %b = bitcast i64 %y to double\n"
                "  %s = fadd double %a, %b\n"
                "  %m = fmul double %a, %b\n"
                "  %c = icmp eq i64 %which, 0\n"
                "  call void asm sideeffect \"\", \"{xmm0}\"( double %a ) \"devmp-passes\"\n"
                "  %r0 = invoke i64 %to( ) to label %next unwind label %first\n"
                "next:\n"
                "  br i1 %c, label %one, label %two\n"
                "one:\n"
                "  call void asm sideeffect \"\", \"{xmm0}\"( double %a ) \"devmp-passes\"\n"
                "  %r1 = invoke i64 %to( ) to label %done unwind label %second\n"
                "two:\n"
                "  call void asm sideeffect \"\", \"{xmm0}\"( double %b ) \"devmp-passes\"\n"
                "  %r2 = invoke i64 %to( ) to label %done unwind label %second\n"
                "first:\n"
                "  %p = cleanuppad within none [ ]\n"
                "  store volatile double %s, ptr inttoptr ( i64 4096 to ptr )\n"
                "  store volatile double %m, ptr inttoptr ( i64 4096 to ptr )\n"
                "  cleanupret from %p unwind to caller\n"
                "second:\n"
                "  %v = phi double [ %s, %one ], [ %m, %two ]\n"
                "  %q = cleanuppad within none [ ]\n"
                "  store volatile double %v, ptr inttoptr ( i64 4096 to ptr )\n"
                "  cleanupret from %q unwind to caller\n"
                "done:\n"
                "  %r = phi i64 [ %r1, %one ], [ %r2, %two ]\n"
                "  ret i64 %r\n"
                "}\n",
                "f" ) };

            expect_true( "beside a handler: " + ( code ? std::string{ "made" } : code.error( ) ), code.has_value( ) );

            if ( !code )
                return;

            const auto callee{ std::bit_cast< std::uint64_t >( &shown ) };
            const auto x{ shown( 1.5 ) };
            const auto y{ shown( 2.5 ) };

            expect_true( "beside a handler: the first is given", ( *code )( { x, y, 0, callee } ) == x );
            expect_true( "beside a handler: the second", ( *code )( { x, y, 1, callee } ) == y );
        }

        using cells_of_exit_t = std::vector< symbolic::id_t >;

        /// @brief which cells a model changes, those some way out of it leaves with more than their own symbol: @p
        ///        leave puts a way into a model that leaves two cells with what it is given
        void check_changed( const std::string& what, const auto& leave ) {
            symbolic::c_arena a{ };

            const auto            first{ a.symbol( "m0", 4 ) };
            const auto            second{ a.symbol( "m1", 4 ) };
            const auto            more{ a.binary( symbolic::e_kind::add, first, a.constant( 1, 4 ) ) };
            const cells_of_exit_t own{ first, second };
            const cells_of_exit_t other{ more, second };

            devirt::model::function_model_t same{ };

            same.m_outputs = { { k_buffer, 4, "m0" }, { k_buffer + 4, 4, "m1" } };

            auto changed{ same };

            leave( same, own, own );
            leave( changed, own, other );

            expect_true( what + ": left alone", !same.changes( a, 0 ) );
            expect_true( what + ": changed", changed.changes( a, 0 ) );
            expect_true( what + ": the other cell is not", !changed.changes( a, 1 ) );
        }

        void changed_cells( ) {
            using devirt::model::function_model_t;
            using left_t = const cells_of_exit_t&;

            check_changed( "an alternative", []( function_model_t& fm, left_t own, left_t left ) {
                fm.m_alts.resize( 2 );
                fm.m_alts[ 0 ].m_memory = own;
                fm.m_alts[ 1 ].m_memory = left;
            } );
            check_changed( "a loop's end", []( function_model_t& fm, left_t, left_t left ) {
                fm.m_loops.emplace_back( ).m_exits.emplace_back( ).m_memory = left;
            } );
            check_changed( "another end of a loop", []( function_model_t& fm, left_t own, left_t left ) {
                fm.m_loops.emplace_back( ).m_exits = { { .m_memory = own }, { .m_memory = left } };
            } );
            check_changed( "a machine's end", []( function_model_t& fm, left_t, left_t left ) {
                fm.m_machines.emplace_back( ).m_exits.emplace_back( ).m_memory = left;
            } );
        }

        int run( ) {
            changed_cells( );
            passed_beside_a_handler( );
            random_models( );
            values_handed_on( );
            one_arm_read( );
            decides_by_nothing( );
            steps_at_once( );
            value_left_behind( );
            live_page( );
            byte_over_its_address( );
            placed_code( );
            buffer_addresses( );
            page_ends( );
            refusals( );

            return summary( );
        }

    } // namespace

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
