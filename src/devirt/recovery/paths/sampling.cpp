#include "sampling.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <exception>
#include <format>
#include <initializer_list>
#include <memory>
#include <random>
#include <ranges>
#include <set>
#include <span>
#include <thread>
#include <unordered_set>
#include <utility>

#include "arch/calling_convention.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/measure.hpp"
#include "diagnostics/failure.hpp"
#include "diagnostics/profile.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::function_model_t;
        using model::loop_eval_t;
        using model::path_alt_t;

        using enum loop_eval_t::e_status;

        constexpr std::array< std::uint64_t, 28 > k_edges{ 0,
                                                           1,
                                                           2,
                                                           3,
                                                           4,
                                                           5,
                                                           7,
                                                           8,
                                                           0xF,
                                                           0x10,
                                                           0x1F,
                                                           0x20,
                                                           0x3F,
                                                           0x40,
                                                           0x7F,
                                                           0x80,
                                                           0xFF,
                                                           0x100,
                                                           0x1FF,
                                                           0x3FF,
                                                           0xFFFF,
                                                           0x7FFF'FFFF,
                                                           0x8000'0000,
                                                           0xFFFF'FFFE,
                                                           0xFFFF'FFFF,
                                                           0x7FFF'FFFF'FFFF'FFFF,
                                                           0x8000'0000'0000'0000,
                                                           0xFFFF'FFFF'FFFF'FFFF };

        std::vector< symbolic::id_t > conditions_of( const function_model_t& fm ) {
            std::vector< symbolic::id_t > roots{ };

            roots.reserve( fm.m_alts.size( ) );

            for ( const auto& alt : fm.m_alts )
                roots.push_back( alt.m_path );

            for ( const auto& loop : fm.m_loops ) {
                roots.insert( roots.end( ), { loop.m_entry_path, loop.m_exits.front( ).m_condition } );

                for ( const auto& path : loop.m_paths )
                    roots.push_back( path.m_continue );
            }

            for ( const auto& machine : fm.m_machines ) {
                roots.push_back( machine.m_entry_path );

                for ( const auto& tr : machine.m_transitions )
                    roots.push_back( tr.m_condition );

                for ( const auto& ex : machine.m_exits )
                    roots.push_back( ex.m_condition );
            }

            return roots;
        }

        /// @brief everything an answer of @p fm depends on
        std::vector< symbolic::id_t > answers_of( const function_model_t& fm ) {
            auto       out{ conditions_of( fm ) };
            const auto live{ [ &out ]( const std::vector< model::state_var_t >& vars, const auto& value_of ) {
                for ( std::size_t v{ }; v < vars.size( ); ++v )
                    if ( vars[ v ].m_live )
                        out.push_back( value_of( v ) );
            } };

            for ( const auto& alt : fm.m_alts ) {
                if ( alt.is_straight( ) )
                    out.push_back( alt.m_result );

                out.append_range( alt.m_memory );
            }

            for ( const auto& loop : fm.m_loops ) {
                live( loop.m_vars, [ & ]( const std::size_t v ) { return loop.m_vars[ v ].m_initial; } );

                for ( const auto& path : loop.m_paths )
                    live( loop.m_vars, [ & ]( const std::size_t v ) { return path.m_next[ v ]; } );

                for ( const auto& x : loop.m_exits ) {
                    out.insert( out.end( ), { x.m_condition, x.m_result } );
                    out.append_range( x.m_memory );
                }
            }

            for ( const auto& machine : fm.m_machines ) {
                for ( const auto& cut : machine.m_cuts )
                    live( cut.m_vars, [ & ]( const std::size_t v ) { return cut.m_vars[ v ].m_initial; } );

                for ( const auto& tr : machine.m_transitions )
                    live( machine.m_cuts[ tr.m_to ].m_vars, [ & ]( const std::size_t v ) { return tr.m_next[ v ]; } );

                for ( const auto& x : machine.m_exits ) {
                    out.push_back( x.m_result );
                    out.append_range( x.m_memory );
                }
            }

            return out;
        }

        /// @brief the inputs that some answer of a model depends on. samples that differ only in others would be the
        ///        same sample
        class c_read_inputs {
        public:
            c_read_inputs(
                const symbolic::c_arena&                               arena,
                const std::initializer_list< const function_model_t* > models,
                const std::vector< std::string >&                      names ) {
                std::unordered_set< std::string > symbols{ };
                symbolic::c_walk                  walk{ };

                for ( const auto* const fm : models )
                    walk.add_range( answers_of( *fm ) );

                while ( const auto id{ walk.next( ) } ) {
                    const auto& n{ arena.at( *id ) };

                    if ( n.m_kind == symbolic::e_kind::symbol )
                        symbols.insert( n.m_symbol );

                    walk.add_range( symbolic::operands( n ) );
                }

                for ( std::size_t i{ }; i < names.size( ); ++i )
                    if ( symbols.contains( names[ i ] ) ) {
                        m_places.push_back( i );
                        m_names.push_back( names[ i ] );
                    }
            }

            [[nodiscard]] const std::vector< std::string >& names( ) const noexcept { return m_names; }

            /// @brief their values in @p all
            [[nodiscard]] inputs_t of( const inputs_t& all ) const {
                inputs_t out{ };

                for ( const auto i : m_places )
                    if ( i < all.size( ) )
                        out.push_back( all[ i ] );

                return out;
            }

            [[nodiscard]] std::vector< inputs_t > of( const std::vector< inputs_t >& all ) const {
                std::vector< inputs_t > out{ };

                for ( const auto& one : all )
                    if ( auto values{ of( one ) }; !std::ranges::contains( out, values ) )
                        out.push_back( std::move( values ) );

                return out;
            }

            /// @brief @p all, but with @p values for these inputs
            [[nodiscard]] inputs_t with( inputs_t all, const inputs_t& values ) const {
                for ( const auto& [ i, value ] : std::views::zip( m_places, values ) )
                    all[ i ] = value;

                return all;
            }

        private:
            std::vector< std::size_t > m_places{ };
            std::vector< std::string > m_names{ };
        };

        /// @brief constants in the conditions of @p fm. not all of a large model, that would take too long to try
        std::vector< std::uint64_t > model_constants( const symbolic::c_arena& arena, const function_model_t& fm ) {
            constexpr std::size_t     k_max_constants{ 256 };
            constexpr std::size_t     k_max_visits{ 1U << 16 };
            std::set< std::uint64_t > found{ };
            symbolic::c_walk          walk{ };

            walk.add_range( conditions_of( fm ) );

            while ( walk.seen( ) < k_max_visits && found.size( ) < k_max_constants ) {
                const auto id{ walk.next( ) };

                if ( !id )
                    break;

                const auto& n{ arena.at( *id ) };

                if ( n.m_kind == symbolic::e_kind::constant )
                    found.insert( n.m_value );

                walk.add_range( symbolic::operands( n ) );
            }

            return { found.begin( ), found.end( ) };
        }

        /// @brief traced inputs whose memory ends in many equal words, from some word on. that is how a loop over a
        ///        buffer gets to the end of it, which no trace shows that has found the end of a string before
        /// @param pool the values of these words
        /// @param masks for each input, the bits it may have
        std::vector< inputs_t > uniform_tails(
            const std::vector< std::string >& names,
            const std::vector< inputs_t >&    traced,
            std::span< const std::uint64_t >  pool,
            std::span< const std::uint64_t >  masks,
            const std::size_t                 most ) {
            std::vector< std::size_t > words{ };

            for ( std::size_t i{ }; i < names.size( ); ++i )
                if ( !arch::k_win64.argument_in( names[ i ] ) )
                    words.push_back( i );

            const std::set< std::uint64_t > values( pool.begin( ), pool.end( ) );
            std::set< inputs_t >            seen{ };
            std::vector< inputs_t >         out{ };

            for ( std::size_t from{ }; from < words.size( ) && out.size( ) < most; ++from )
                for ( const auto& base : traced )
                    for ( const auto v : values ) {
                        auto a{ base };

                        for ( std::size_t w{ from }; w < words.size( ); ++w )
                            a[ words[ w ] ] = v & masks[ words[ w ] ];

                        if ( out.size( ) < most && seen.insert( a ).second )
                            out.push_back( std::move( a ) );
                    }

            return out;
        }

        /// @brief traced inputs with one value replaced by one of @p values, in every possible way up to @p most. at
        ///        random it would take too long to meet the right input with the right value
        std::vector< inputs_t > single_changes(
            const std::vector< inputs_t >&   traced,
            const std::set< std::uint64_t >& values,
            std::span< const std::uint64_t > masks,
            const std::size_t                most ) {
            std::set< inputs_t >    seen( traced.begin( ), traced.end( ) );
            std::vector< inputs_t > out{ };

            for ( const auto& base : traced )
                for ( std::size_t i{ }; i < base.size( ); ++i )
                    for ( const auto v : values ) {
                        if ( out.size( ) >= most )
                            return out;

                        auto a{ base };
                        a[ i ] = v & masks[ i ];

                        if ( seen.insert( a ).second )
                            out.push_back( std::move( a ) );
                    }

            return out;
        }

        /// @brief runs a model with many inputs, on several threads
        class c_sampler {
        public:
            c_sampler(
                const symbolic::c_arena&          arena,
                const function_model_t&           fm,
                const std::vector< std::string >& names,
                const std::uint64_t               max_iterations )
                : m_names{ names },
                  m_max_iterations{ max_iterations } {
                while ( m_runners.size( ) < std::clamp( std::thread::hardware_concurrency( ), 1U, k_max_threads ) )
                    m_runners.push_back( std::make_unique< model::c_function_runner >( arena, fm ) );
            }

            [[nodiscard]] loop_eval_t::e_status run( const inputs_t& input ) {
                return run_on( *m_runners.front( ), input );
            }

            /// @return one for each input
            [[nodiscard]] std::vector< loop_eval_t::e_status > run( const std::vector< inputs_t >& inputs ) {
                std::vector< loop_eval_t::e_status > out( inputs.size( ) );
                std::vector< measured_t >            measured_there( m_runners.size( ) );
                std::vector< std::exception_ptr >    failed( m_runners.size( ) );
                std::atomic< std::size_t >           next{ };
                const std::string                    name{ diagnostics::current_task( ) };

                {
                    std::vector< std::jthread > threads{ };

                    for ( std::size_t t{ }; t < m_runners.size( ); ++t )
                        threads.emplace_back( [ &, t ] {
                            const diagnostics::c_task task{ name };

                            try {
                                for ( auto i{ next++ }; i < inputs.size( ); i = next++ )
                                    out[ i ] = run_on( *m_runners[ t ], inputs[ i ] );
                            }
                            catch ( ... ) {
                                failed[ t ] = std::current_exception( );
                            }

                            measured_there[ t ] = measured( );
                        } );
                }

                // it counts for this thread, so that a budget does not depend on the number of threads
                for ( const auto& m : measured_there )
                    absorb( m );

                for ( const auto& f : failed )
                    if ( f )
                        std::rethrow_exception( f );

                return out;
            }

        private:
            static constexpr unsigned k_max_threads{ 8 };

            [[nodiscard]] loop_eval_t::e_status run_on(
                model::c_function_runner& runner, const inputs_t& input ) const {
                const auto r{ runner.run( named( m_names, input ), m_max_iterations ) };

                diagnostics::profile::add( diagnostics::profile::e_counter::sampling_runs );
                diagnostics::profile::add( diagnostics::profile::e_counter::sampling_iterations, r.m_iterations );

                return r.m_status;
            }

            const std::vector< std::string >&                          m_names;
            std::uint64_t                                              m_max_iterations{ };
            std::vector< std::unique_ptr< model::c_function_runner > > m_runners{ }; ///< one per thread
        };

        /// @brief see find_off_path. it tries one kind of input after the other, the best ones first, until one of them
        ///        leads off the path
        class c_off_path {
        public:
            c_off_path(
                const symbolic::c_arena&          arena,
                const function_model_t&           fm,
                const std::vector< std::string >& names,
                const sampling_t&                 how,
                const std::size_t                 round )
                : m_arena{ arena },
                  m_fm{ fm },
                  m_names{ names },
                  m_samples{ how.m_samples },
                  m_random{ 0x0FF9A7ULL + round },
                  m_sampler{ arena, fm, names, how.m_max_iterations } {}

            std::optional< inputs_t > find(
                const std::vector< inputs_t >& traced, const std::vector< inputs_t >& merged ) {
                // the merged ones last. they only lead a step further on a known path, and there are a lot of them
                if ( try_small_values( ) || try_all( drawn( ) ) || try_all( merged ) )
                    return m_best;

                // random bytes almost never make a string of digits. one that was traced, with another digit or a zero
                // somewhere, does
                gather( traced );

                if ( m_traced.empty( ) || m_names.empty( ) )
                    return std::nullopt;

                std::set< std::uint64_t > near{ 0 };

                for ( const auto c : model_constants( m_arena, m_fm ) ) {
                    m_pool.insert( m_pool.end( ), { c - 1, c, c + 1 } );
                    near.insert( { c - 1, c, c + 1 } );
                }

                if ( !try_all( uniform_tails( m_names, m_traced, m_pool, m_masks, 8 * m_samples ) )
                     && !try_all( single_changes( m_traced, near, m_masks, 16 * m_samples ) )
                     && !try_all( changed( ) ) )
                    try_all( recombined( ) );

                return m_best;
            }

        private:
            /// @brief tries all small numbers in each register, because the cases of a switch are such numbers and
            ///        random ones easily miss one
            /// @note also takes an input without an answer that was not traced yet: if no trace has read some entry of
            ///       a jump table, the condition of its case has no value
            bool try_small_values( ) {
                constexpr std::uint64_t k_small{ 64 };
                const auto              base{ std::ranges::find_if( m_fm.m_alts, [ & ]( const path_alt_t& alt ) {
                    return alt.m_args.size( ) == m_names.size( );
                } ) };

                if ( base == m_fm.m_alts.end( ) )
                    return false;

                for ( std::size_t i{ }; i < m_names.size( ); ++i ) {
                    if ( !arch::k_win64.argument_in( m_names[ i ] ) )
                        continue;

                    for ( std::uint64_t v{ }; v < k_small; ++v ) {
                        auto a{ base->m_args };

                        a[ i ] = v;

                        const auto status{ m_sampler.run( a ) };

                        if ( status == off_path
                             || ( status == unmodeled
                                  && !std::ranges::contains( m_fm.m_alts, a, &path_alt_t::m_args ) ) ) {
                            m_best = std::move( a );
                            return true;
                        }
                    }
                }

                return false;
            }

            /// @brief keeps the smallest one that leads off the path. small numbers make short traces
            /// @return whether there is one
            bool try_all( const std::vector< inputs_t >& candidates ) {
                const auto  statuses{ m_sampler.run( candidates ) };
                std::size_t best_size{ };

                for ( std::size_t i{ }; i < candidates.size( ); ++i ) {
                    if ( statuses[ i ] != off_path )
                        continue;

                    std::size_t size{ };

                    for ( const std::uint64_t v : candidates[ i ] )
                        size += static_cast< std::size_t >( std::bit_width( v ) );

                    if ( !m_best || size < best_size ) {
                        m_best    = candidates[ i ];
                        best_size = size;
                    }
                }

                return m_best.has_value( );
            }

            [[nodiscard]] std::vector< inputs_t > drawn( ) {
                std::vector< inputs_t > out{ };

                for ( std::size_t s{ }; s < m_samples; ++s ) {
                    inputs_t a( m_names.size( ) );

                    for ( auto& x : a ) {
                        const std::uint64_t r{ m_random( ) };

                        switch ( s % 4 ) {
                            case 0:  x = k_edges[ r % k_edges.size( ) ]; break;
                            case 1:  x = r & 0xFF; break;
                            case 2:  x = r & 0xFFFF'FFFF; break;
                            default: x = r; break;
                        }
                    }

                    out.push_back( std::move( a ) );
                }

                return out;
            }

            /// @brief prepares what the inputs near traced ones are made of. a memory input is as wide as the widest
            ///        value it had, so that a byte stays a byte
            void gather( const std::vector< inputs_t >& traced ) {
                const auto n_inputs{ m_names.size( ) };

                for ( const auto& alt : m_fm.m_alts )
                    if ( alt.m_args.size( ) == n_inputs )
                        m_traced.push_back( alt.m_args );

                for ( const auto& args : traced )
                    if ( args.size( ) == n_inputs && !std::ranges::contains( m_traced, args ) )
                        m_traced.push_back( args );

                m_pool.assign( k_edges.begin( ), k_edges.end( ) );

                for ( const auto& args : m_traced )
                    m_pool.insert( m_pool.end( ), args.begin( ), args.end( ) );

                m_masks.assign( n_inputs, 0xFF );

                for ( std::size_t i{ }; i < n_inputs; ++i )
                    if ( arch::k_win64.argument_in( m_names[ i ] ) )
                        m_masks[ i ] = ~0ULL;

                for ( const auto& args : m_traced )
                    for ( std::size_t i{ }; i < n_inputs; ++i )
                        while ( ( args[ i ] & ~m_masks[ i ] ) != 0 )
                            m_masks[ i ] = symbolic::width_mask(
                                static_cast< std::uint8_t >( std::bit_width( m_masks[ i ] ) / 8 * 2 ) );
            }

            [[nodiscard]] const inputs_t& any_traced( ) { return m_traced[ m_random( ) % m_traced.size( ) ]; }

            [[nodiscard]] std::uint64_t any_value( ) { return m_pool[ m_random( ) % m_pool.size( ) ]; }

            /// @brief traced inputs with up to three other values
            [[nodiscard]] std::vector< inputs_t > changed( ) {
                std::vector< inputs_t > out{ };

                for ( std::size_t s{ }; s < m_samples; ++s ) {
                    auto       a{ any_traced( ) };
                    const auto changes{ 1 + m_random( ) % 3 };

                    for ( std::uint64_t c{ }; c < changes; ++c ) {
                        const auto i{ m_random( ) % a.size( ) };

                        a[ i ] = any_value( ) & m_masks[ i ];
                    }

                    out.push_back( std::move( a ) );
                }

                return out;
            }

            /// @brief takes the value of each input from any trace. that gives strings of other lengths than all traces
            ///        had
            [[nodiscard]] std::vector< inputs_t > recombined( ) {
                std::vector< inputs_t > out{ };

                for ( std::size_t s{ }; s < m_samples; ++s ) {
                    inputs_t a( m_names.size( ) );

                    for ( std::size_t i{ }; i < a.size( ); ++i )
                        a[ i ] = ( m_random( ) % 8 != 0 ? any_traced( )[ i ] : any_value( ) ) & m_masks[ i ];

                    out.push_back( std::move( a ) );
                }

                return out;
            }

            const symbolic::c_arena&          m_arena;
            const function_model_t&           m_fm;
            const std::vector< std::string >& m_names;
            std::size_t                       m_samples{ };
            std::mt19937_64                   m_random;
            c_sampler                         m_sampler;

            std::vector< inputs_t >      m_traced{ };
            std::vector< std::uint64_t > m_pool{ };
            std::vector< std::uint64_t > m_masks{ }; ///< for each input, the bits it may have

            std::optional< inputs_t > m_best{ };
        };

        /// @brief the inputs that two models are compared with: traced ones, random ones, and some that are put
        ///        together from traced ones
        class c_compared {
        public:
            c_compared( const std::vector< inputs_t >& traced, const std::size_t inputs, const std::size_t samples )
                : m_traced{ traced },
                  m_inputs{ inputs },
                  m_near{ traced.size( ) + samples },
                  m_size{ m_near + ( traced.empty( ) ? 0 : 4 * samples ) } {}

            [[nodiscard]] std::size_t size( ) const noexcept { return m_size; }

            /// @param s counts up from 0
            [[nodiscard]] inputs_t next( const std::size_t s ) {
                if ( s < m_traced.size( ) )
                    return m_traced[ s ];

                return s < m_near ? drawn( s ) : near_traced( );
            }

        private:
            [[nodiscard]] inputs_t drawn( const std::size_t s ) {
                inputs_t out( m_inputs );

                for ( auto& x : out ) {
                    const std::uint64_t r{ m_random( ) };

                    switch ( s % 4 ) {
                        case 0:  x = r % 64; break;
                        case 1:  x = r & 0xFF; break;
                        case 2:  x = r & 0xFFFF'FFFF; break;
                        default: x = r; break;
                    }
                }

                return out;
            }

            [[nodiscard]] inputs_t near_traced( ) {
                auto out{ any_traced( ) };

                for ( auto changes{ 1 + m_random( ) % 3 }; !out.empty( ) && changes != 0; --changes )
                    if ( const auto& other{ any_traced( ) }; !other.empty( ) )
                        out[ m_random( ) % out.size( ) ] = other[ m_random( ) % other.size( ) ];

                return out;
            }

            [[nodiscard]] const inputs_t& any_traced( ) { return m_traced[ m_random( ) % m_traced.size( ) ]; }

            const std::vector< inputs_t >& m_traced;
            std::size_t                    m_inputs{ };
            std::size_t                    m_near{ }; ///< index of the first one made of traced ones
            std::size_t                    m_size{ };
            std::mt19937_64                m_random{ 0x5A3E1ULL };
        };

    } // namespace

    symbolic::bindings_t named( const std::vector< std::string >& names, const inputs_t& values ) {
        symbolic::bindings_t out{ };

        for ( std::size_t i{ }; i < names.size( ); ++i )
            out[ names[ i ] ] = values[ i ];

        return out;
    }

    std::string text_of( const inputs_t& values ) {
        std::string out{ };

        for ( const std::uint64_t v : values )
            out += std::format( "{}{:#x}", out.empty( ) ? "" : ", ", v );

        return out;
    }

    std::optional< inputs_t > find_off_path(
        const symbolic::c_arena&          arena,
        const function_model_t&           fm,
        const std::vector< inputs_t >&    traced,
        const std::vector< inputs_t >&    merged,
        const std::vector< std::string >& names,
        const sampling_t&                 how,
        const std::size_t                 round ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::sampling };

        if ( traced.empty( ) )
            return c_off_path{ arena, fm, names, how, round }.find( traced, merged );

        const c_read_inputs read{ arena, { &fm }, names };
        auto                over_read{ fm };

        for ( auto& alt : over_read.m_alts )
            alt.m_args = read.of( alt.m_args );

        return c_off_path{ arena, over_read, read.names( ), how, round }
            .find( read.of( traced ), read.of( merged ) )
            .transform( [ & ]( const inputs_t& found ) { return read.with( traced.front( ), found ); } );
    }

    std::string difference(
        const symbolic::c_arena&          arena,
        const function_model_t&           a,
        const function_model_t&           b,
        const std::vector< std::string >& names,
        const std::vector< inputs_t >&    traced,
        const sampling_t&                 how ) {
        model::c_function_runner run_a{ arena, a };
        model::c_function_runner run_b{ arena, b };
        const c_read_inputs      read{ arena, { &a, &b }, names };
        const auto               near{ read.of( traced ) };
        c_compared               inputs{ near, read.names( ).size( ), how.m_samples };

        for ( std::size_t s{ }; s < inputs.size( ); ++s ) {
            const auto v{ inputs.next( s ) };

            if ( v.size( ) != read.names( ).size( ) )
                continue;

            const auto in{ named( read.names( ), v ) };
            const auto x{ run_a.run( in, how.m_max_iterations ) };
            const auto y{ run_b.run( in, how.m_max_iterations ) };

            if ( x.m_status == y.m_status
                 && ( x.m_status != ok || ( x.m_value == y.m_value && x.m_memory == y.m_memory ) ) )
                continue;

            return std::format(
                "input ({}): the alternatives give status {} value {:#x}, the transition system status {} value {:#x}",
                text_of( v ), static_cast< int >( x.m_status ), x.m_value, static_cast< int >( y.m_status ),
                y.m_value );
        }

        return { };
    }

} // namespace devmp::devirt::recovery
