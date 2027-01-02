#include "explore_calls.hpp"

#include <algorithm>
#include <format>
#include <functional>
#include <ranges>
#include <set>
#include <span>
#include <unordered_set>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "devirt/recovery/loops/loop.hpp"
#include "devirt/recovery/paths/call_conditions.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/recovery/paths/call_pieces.hpp"
#include "devirt/recovery/paths/call_values.hpp"
#include "devirt/recovery/paths/input_variation.hpp"
#include "devirt/recovery/paths/leftovers.hpp"
#include "devirt/recovery/paths/lent_memory.hpp"
#include "devirt/recovery/paths/read_run.hpp"
#include "devirt/recovery/paths/run_end.hpp"
#include "devirt/replay/effects.hpp"
#include "devirt/replay/heads.hpp"
#include "devirt/replay/replay.hpp"
#include "devirt/vmprotect/handlers.hpp"
#include "devirt/vmprotect/registers.hpp"
#include "symbolic/solver/synthesis.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using emulation::c_emulator;
        using model::c_effect_tree;
        using index_t = c_effect_tree::index_t;
        using node_t  = c_effect_tree::node_t;

        using arch::k_word;
        constexpr std::uint64_t k_max_steps{ 5'000'000 }; ///< of one run
        constexpr std::uint64_t k_max_steps_in_all{ 100'000'000 };
        constexpr std::uint64_t k_min_steps{ 20'000 }; ///< that a varied run may take in any case
        constexpr std::uint64_t k_times_longest{ 2 };

        enum class e_search : std::uint8_t {
            pieces,   ///< every path, with a loop kept as a loop
            by_round, ///< every path, with each number of rounds as a path of its own
            sample,   ///< the same with a small budget: the code is known already, only inputs are wanted
        };

        struct budget_t {
            std::uint64_t m_steps{ };
            std::uint64_t m_steps_of_first{ }; ///< of one run, until some run has ended
            std::size_t   m_runs{ };           ///< that show a new path
            std::size_t   m_varied{ };         ///< these and the varied ones together

            c_call_conditions::limits_t m_solver{ };
        };

        [[nodiscard]] constexpr budget_t budget_of( const e_search search ) noexcept {
            switch ( search ) {
                case e_search::pieces:   return { k_max_steps_in_all, k_max_steps, 400, 400, { 1'000'000, 200'000'000 } };
                case e_search::by_round: return { 20'000'000, k_max_steps, 100, 400, { 1'000'000, 200'000'000 } };
                case e_search::sample:   return { 2'500'000, 1'000'000, 40, 60, { 100'000, 20'000'000 } };
            }

            return { };
        }

        /// @brief follows a function that calls others. an input here is whatever the function did not make itself: its
        ///        arguments, the memory it reads, what called functions return and write
        /// @note for each side of a branch that no run took, the solver gives an input that goes there or proves that
        ///       there is none. a pointer that is followed gets memory of its own
        class c_call_explorer {
        public:
            c_call_explorer(
                const emulation::c_program&         image,
                c_emulator&                         emulator,
                const c_emulator::own_calls_t&      own,
                const std::set< std::string >&      never_return,
                const binary::c_rva                 rva,
                const e_left                        left,
                const e_search                      search,
                diagnostics::c_journal&             log,
                const std::span< const scenario_t > first      = { },
                std::set< binary::c_address >       comes_back = { } )
                : m_image{ image },
                  m_first{ first },
                  m_comes_back{ std::move( comes_back ) },
                  m_emulator{ emulator },
                  m_own{ own },
                  m_never_return{ never_return },
                  m_rva{ rva },
                  m_left{ left },
                  m_search{ search },
                  m_log{ log },
                  m_leftovers{ arena( ), m_heads, left } {}

            [[nodiscard]] std::expected< std::unique_ptr< calling_function_t >, refusal_t > explore( ) {
                if ( const auto done{ search( ) }; !done )
                    return std::unexpected( done.error( ) );

                model::drop_unused_state( arena( ), tree( ) );
                shorten( );

                return std::move( m_out );
            }

            /// @brief whatever the search found, complete or not. the explorer cannot be used after this
            [[nodiscard]] std::unique_ptr< calling_function_t > sample( ) {
                if ( const auto done{ search( ) }; !done )
                    m_log.debug( "calls: sampled only: {}", done.error( ).m_why );

                if ( const auto length{ m_out->m_runs.empty( ) && m_long ? length_of( *m_long ) : std::nullopt } ) {
                    m_out->m_runs.push_back( { .m_given = *m_long } );

                    m_longest = *length / k_times_varied;
                }

                // a run the walk could not follow still shows what the function does
                if ( m_out->m_runs.empty( ) && !m_first.empty( ) )
                    m_out->m_runs = std::move( m_not_followed );
                else if ( m_out->m_runs.empty( ) && m_last )
                    m_out->m_runs.push_back( *m_last );

                if ( !m_out->m_runs.empty( ) )
                    add_varied( );

                m_out->m_longest = m_longest;

                return std::move( m_out );
            }

            /// @brief whether it failed because a branch depends on a register nobody set
            [[nodiscard]] bool decides_on_left( ) const noexcept { return m_leftovers.decided( ); }

            /// @brief whether a run came back to some place
            [[nodiscard]] bool comes_back( ) const noexcept { return !m_cuts.empty( ); }

        private:
            /// @brief inputs near those of the runs, which are not run here
            void add_varied( ) {
                constexpr std::size_t k_magnitudes{ 3 };

                for ( std::size_t i{ }; i < worth_varying( ); ++i ) {
                    const auto& run{ m_out->m_runs[ i % m_out->m_runs.size( ) ] };
                    auto& given{ m_out->m_varied.emplace_back( m_variation.varied( run, ~i, magnitude_of( i ) ) ) };

                    if ( i / k_magnitudes % 2 != 0 )
                        m_variation.fill_unfollowed( run, ~i, magnitude_of( i ), given );
                }

                m_out->m_varied.append_range( with_extremes( m_out->m_runs.front( ).m_given ) );
            }

            /// @brief how many varied inputs are worth the time their runs may take
            [[nodiscard]] std::uint64_t worth_varying( ) const noexcept {
                constexpr std::uint64_t k_steps_in_all{ 2'000'000'000 };
                constexpr std::uint64_t k_min{ 6 };
                constexpr std::uint64_t k_max{ 400 };

                const auto of_one{ k_times_varied * std::max< std::uint64_t >( m_longest, 1 ) };

                return std::clamp( k_steps_in_all / of_one, k_min, k_max );
            }

            /// @brief a number of steps that is enough for a run too long to be recorded
            [[nodiscard]] std::optional< std::uint64_t > length_of( const scenario_t& given ) const {
                for ( const std::uint64_t steps : { 50'000'000, 400'000'000 } )
                    if ( came_to_its_end( run_unrecorded( given, steps ) ) )
                        return steps;

                return std::nullopt;
            }

            using added_t = std::expected< bool, refusal_t >; ///< whether the run ended

            /// @brief runs the inputs the caller gave
            [[nodiscard]] added_t begin_with_first( ) {
                added_t done{ false };
                auto    any{ false };

                for ( const auto& given : m_first ) {
                    m_steps = 0;

                    done = add( given, true );

                    if ( done && *done )
                        any = true;
                    else if ( m_last )
                        m_not_followed.push_back( *m_last );
                }

                return any ? added_t{ true } : done;
            }

            /// @brief a first run, on one of a few inputs that most functions return on
            [[nodiscard]] added_t begin( ) {
                struct first_t {
                    std::uint64_t m_argument{ };
                    std::uint64_t m_more{ }; ///< by how much the next argument is greater
                    std::uint8_t  m_in_memory{ };
                    bool          m_by_page{ }; ///< each page has a greater number than the one before
                    std::uint64_t m_floating{ };
                };

                // about 1, as a double and, by its lower half, as a float
                constexpr std::uint64_t k_about_one{ 0x3FF0'0000'3F80'0000 };

                added_t done{ false };

                // why several: a loop that doubles a number from memory never ends on 0. a recursive function may run
                // for ages unless its arguments are small. comparing two equal strings may go past their end. a search
                // for the first digit of a floating-point number never finds one in 0
                for ( const auto [ argument, more, one, by_page, floating ] :
                      { first_t{ 3, 2, 0 }, first_t{ 3, 2, 1, true }, first_t{ 3, 2, 1 }, first_t{ 1, 0, 1 },
                        first_t{ 3, 2, 1, false, k_about_one } } ) {
                    scenario_t first{ };

                    first.m_xmms.fill( floating );

                    for ( std::size_t k{ }; k < c_emulator::k_max_arguments; ++k )
                        first.m_arguments.push_back( argument + more * k );

                    first.m_scratch.assign( c_emulator::k_max_scratch, std::uint8_t{ } );

                    for ( std::size_t at{ }; at < first.m_scratch.size( ); at += sizeof( std::uint32_t ) )
                        first.m_scratch[ at ] = static_cast< std::uint8_t >(
                            one + ( by_page ? at / c_emulator::k_scratch_stride : 0 ) );

                    m_steps = 0; // a run that did not end says nothing about how long the others take

                    done = add( first, true );

                    // a loop from the first argument to the second may never get there unless they are equal
                    if ( done ? *done : done.error( ).m_kind == refusal_t::e_kind::usual )
                        break;
                }

                return done;
            }

            /// @brief finds every path through the function, or says why it cannot
            [[nodiscard]] std::expected< void, refusal_t > search( ) {
                const auto begun{ m_first.empty( ) ? begin( ) : begin_with_first( ) };

                if ( !begun )
                    return std::unexpected( begun.error( ) );

                if ( !*begun )
                    return refused( "a run of it does not end" );

                m_steps = 0;

                do {
                    if ( const auto closed{ close( ) }; !closed )
                        return std::unexpected( closed.error( ) );
                } while ( vary( ) );

                if ( m_failed )
                    return std::unexpected( *m_failed );

                if ( !m_returns )
                    return not_callable( "no run of it comes back" );

                if ( const auto known{ all_known( ) }; !known )
                    return std::unexpected( known.error( ) );

                if ( const auto back{ comes_back_elsewhere( ) } )
                    return refused( *back + " comes back on one input and does not on another" );

                m_log.debug(
                    "calls: {} run(s) of {} steps in all, {} step(s) in the tree, {} place(s) come back to, {} "
                    "decision(s) "
                    "left open",
                    m_out->m_runs.size( ), m_steps, tree( ).nodes( ).size( ), tree( ).heads( ).size( ), m_out->m_open );

                return { };
            }

            [[nodiscard]] symbolic::c_arena& arena( ) const { return m_out->m_arena; }

            [[nodiscard]] c_effect_tree& tree( ) const { return m_out->m_tree; }

            /// @brief runs @p given and adds what it does to the tree. if the run loops forever because of what called
            ///        functions return, they return other values
            /// @param follow give memory to whatever the run takes for a pointer, until it ends
            /// @param may_fail a run that ends at a null pointer counts as well
            /// @return false if the run did not end, an error if its effects cannot be described
            [[nodiscard]] added_t add( const scenario_t& given, const bool follow, const bool may_fail = false ) {
                m_endless  = false;
                m_may_fail = may_fail;

                auto done{ add_as_given( given, follow ) };

                // 0 for "no more", -1 for the end of a file, 1 for success
                for ( const std::uint64_t rest : { std::uint64_t{ }, ~std::uint64_t{ }, std::uint64_t{ 1 } } )
                    if ( std::exchange( m_endless, false ) ) {
                        auto other{ given };

                        other.m_rest = rest;

                        done = add_as_given( std::move( other ), follow );
                    }

                // a loop without an end: it is stopped after a few rounds by a call that does not come back
                if ( std::exchange( m_endless, false ) && m_rounds != 0 ) {
                    auto other{ given };

                    other.m_last_call = m_rounds;

                    done = add_as_given( std::move( other ), follow );
                }

                return done;
            }

            using failed_at_t = std::pair< binary::c_address, std::size_t >; ///< an address, after so many steps

            [[nodiscard]] added_t add_as_given( scenario_t given, const bool follow ) {
                failed_at_t failed_at{ };

                while ( true ) {
                    if ( out_of_budget( ) )
                        return refused(
                            "it has too many paths: a loop whose length only a run shows",
                            refusal_t::e_kind::too_many_paths );

                    given.m_no_return = m_no_return;

                    const auto run{ run_recorded( given, m_max_steps ) };

                    const auto learned{ learn_no_return( run ) };

                    if ( !learned && run.m_fault.m_kind == emulation::e_fault::step_limit ) {
                        keep_long( given, run );
                        return false;
                    }

                    // not one instruction of it could be fetched
                    if ( run.m_result.m_steps.empty( ) )
                        return failed( run );

                    auto recorded{ learned ? refused( { } ) : describe( run, given ) };

                    if ( learned || m_heads.take_changed( ) ) {
                        if ( auto done{ retrace_all( ) }; !done ) {
                            m_broken = done.error( );
                            return std::unexpected( std::move( done.error( ) ) );
                        }

                        continue;
                    }

                    if ( came_to_its_end( run ) )
                        return recorded ? put( std::move( *recorded ), run )
                                        : std::unexpected( std::move( recorded.error( ) ) );

                    if ( !follow )
                        return false;

                    if ( auto done{ follow_pointer( run, given, failed_at ) }; !done )
                        return std::unexpected( std::move( done.error( ) ) );
                }
            }

            /// @brief remembers that @p run did not end
            void keep_long( const scenario_t& given, const c_emulator::partial_t& run ) {
                m_endless = true;
                m_rounds  = few_rounds( run.m_result.m_outside );

                if ( !m_long )
                    m_long = given;
            }

            /// @brief whether @p run goes along a list that has no end because a called function always returns a next
            ///        entry. @p why is the reason its pointer could not be followed
            [[nodiscard]] static bool has_no_end( const std::string_view why, const c_emulator::partial_t& run ) {
                return why == k_no_more_memory && !run.m_result.m_outside.empty( );
            }

            /// @brief whether @p run shows that one of its calls does not come back. from now on that call never does
            [[nodiscard]] bool learn_no_return( const c_emulator::partial_t& run ) {
                auto call{ never_came_back( m_image, m_rva, run ) };

                if ( !call || m_comes_back.contains( call->m_returns_to ) )
                    return false;

                m_log.debug( "calls: {} does not come back to {:#x}", call->m_name, call->m_returns_to );
                m_no_return.m_sites.insert( std::move( *call ) );

                return true;
            }

            /// @brief the name of a function that was said not to come back although some run returns normally when the
            ///        call does. what one input showed is then not true for all
            [[nodiscard]] std::optional< std::string > comes_back_elsewhere( ) const {
                for ( const auto& recorded : m_out->m_runs ) {
                    if ( recorded.m_calls.empty( ) )
                        continue;

                    const auto call{ emulation::site_of( recorded.m_calls.back( ) ) };
                    auto       given{ recorded.m_given };

                    given.m_no_return = m_no_return;

                    if ( given.m_no_return.m_sites.erase( call ) != 0
                         && run_unrecorded( given, m_max_steps ).m_error.empty( ) )
                        return call.m_name;
                }

                return std::nullopt;
            }

            [[nodiscard]] bool came_to_its_end( const c_emulator::partial_t& run ) const {
                const auto trap{ trap_of( run ) };

                return run.m_error.empty( ) || ( trap != arch::e_trap::none && ( m_may_fail || !is_access( trap ) ) );
            }

            /// @brief a run that only shows how it ends, several times faster than a recorded one
            [[nodiscard]] c_emulator::partial_t run_unrecorded(
                const scenario_t& given, const std::uint64_t max_steps ) const {
                m_emulator.set_recording( false );

                return run_with( m_emulator, m_own, m_rva, given, max_steps );
            }

            /// @brief a run with every step and access, for the walk
            [[nodiscard]] c_emulator::partial_t run_recorded( const scenario_t& given, const std::uint64_t max_steps ) {
                m_emulator.set_recording( true );

                auto out{ run_with( m_emulator, m_own, m_rva, given, max_steps ) };

                m_steps += out.m_result.m_steps.size( );

                return out;
            }

            /// @brief changes @p given so that the pointer @p run failed at leads somewhere. an error if the run failed
            ///        for another reason, or at the same place as the one @p before
            [[nodiscard]] std::expected< void, refusal_t > follow_pointer(
                const c_emulator::partial_t& run, scenario_t& given, failed_at_t& before ) {
                const failed_at_t now{ run.m_fault.m_address, run.m_result.m_steps.size( ) };

                // the last change did not help
                if ( std::exchange( before, now ) == now )
                    return failed( run );

                const auto again{
                    [ this ]( const scenario_t& other ) { return run_unrecorded( other, k_max_steps ); } };

                auto other{ follow( arena( ), m_conditions, m_image, *m_last, run.m_fault, m_failed_at, again ) };

                if ( !other ) {
                    m_endless = has_no_end( other.error( ), run );
                    return other.error( ).empty( ) ? failed( run ) : refused( std::move( other.error( ) ) );
                }

                given = *std::move( other );

                return { };
            }

            /// @brief walks every run once more with what is known now about its loops, and builds the tree anew
            [[nodiscard]] std::expected< void, refusal_t > retrace_all( ) {
                const auto givens{ m_out->m_runs
                                   | std::views::transform( &recorded_run_t::m_given )
                                   | std::ranges::to< std::vector >( ) };

                ++m_generation;

                do {
                    if ( ++m_retraced > k_max_retraces || m_steps > k_max_steps_in_all )
                        return refused( "what its loops change does not settle" );

                    m_out->m_tree = { };
                    m_out->m_runs.clear( );
                    m_seen.clear( );
                    m_given_up.clear( );
                    m_values.forget( );
                    m_leftovers.forget_state( );

                    m_varied = 0;

                    for ( auto given : givens ) {
                        given.m_no_return = m_no_return;

                        const auto run{ run_recorded( given, k_max_steps ) };

                        auto recorded{ describe( run, given ) };

                        if ( m_heads.changed( ) )
                            break;

                        if ( !recorded )
                            return std::unexpected( std::move( recorded.error( ) ) );

                        if ( auto done{ put( std::move( *recorded ), run ) }; !done )
                            return std::unexpected( std::move( done.error( ) ) );
                    }
                } while ( m_heads.take_changed( ) );

                return { };
            }

            /// @brief where @p run arrives at a place that runs are cut at. a loop without such a place gets a new one
            [[nodiscard]] std::vector< replay::arrival_t > arrivals_of( const emulation::call_result_t& run ) {
                if ( m_search != e_search::pieces )
                    return { };

                const auto handlers{ vmprotect::join( run.m_steps, vmprotect::split( run.m_steps ) ) };

                // each VM instance has its position in a register of its own. what was found once stays, because every
                // run has to see the same places
                m_vips.merge( vmprotect::vip_by_entry( run, handlers, m_image ) );

                auto positions{ trace_positions( m_image, run.m_steps, handlers, { .m_by_entry = m_vips } ) };

                // in code the VM calls the register of its position holds something else
                std::erase_if( positions, [ this ]( const auto& p ) {
                    const auto& [ at, vip_there ]{ p.m_position };

                    return !m_image.rva_of( at )
                        || ( vip_there != k_native_vip && !m_image.rva_of( binary::c_address{ vip_there } ) );
                } );

                while ( const auto place{ uncut_repeat( positions, m_cuts ) } ) {
                    m_cuts.insert( *place );

                    if ( !m_out->m_runs.empty( ) )
                        m_heads.change( );
                }

                std::vector< replay::arrival_t > out{ };

                for ( const auto& p : positions )
                    if ( m_cuts.contains( p.m_position ) && ( out.empty( ) || out.back( ).m_step != p.m_step ) )
                        out.push_back( { .m_step = p.m_step, .m_position = p.m_position } );

                return out;
            }

            /// @brief why @p run did not end. if no run did, there is probably no function here
            [[nodiscard]] std::unexpected< refusal_t > failed( const c_emulator::partial_t& run ) const {
                return m_out->m_runs.empty( ) ? not_callable( run.m_error )
                                              : refused( std::format( "a run of it fails: {}", run.m_error ) );
            }

            struct walked_t {
                model::effect_run_t m_run{ };
                recorded_run_t      m_last{ };
            };

            /// @brief the effects of @p run. m_last has them even if the run did not end
            [[nodiscard]] std::expected< walked_t, refusal_t > describe(
                const c_emulator::partial_t& run, const scenario_t& given ) {
                walked_t out{ };

                out.m_last.m_given = given;
                out.m_last.m_calls = run.m_result.m_outside;

                m_last = std::nullopt;

                auto read{
                    m_reader.read( run, given, m_heads, arrivals_of( run.m_result ), failed_access( run.m_fault ) ) };

                if ( read.m_run.m_trap == arch::e_trap::none && m_own.gives_second( m_image.address_of( m_rva ) ) )
                    read.m_run.m_second = read.m_walk.m_result.m_gpr[ arch::k_win64.second_result( ) ];

                m_failed_at = read.m_end;

                out.m_last.m_values = std::move( read.m_values );
                out.m_run           = std::move( read.m_run );

                if ( m_left == e_left::fixed && !run.m_result.m_steps.empty( ) )
                    m_leftovers.fix( run.m_result.m_steps.front( ).m_gpr, read.m_left );

                keep_followed( out.m_last.m_given, out.m_last );

                auto cleaned{ m_leftovers.take_out( out.m_run, out.m_last ) };

                out.m_last.m_effects = out.m_run.m_effects;

                if ( m_search == e_search::sample )
                    out.m_last.m_unfollowed_reads =
                        unfollowed_variables( m_image, run.m_result.m_accesses, out.m_last.m_effects );

                m_last = out.m_last;

                if ( !read.m_error.empty( ) )
                    return refused( std::move( read.m_error ) );

                // for a sample it is enough that the inputs were understood
                if ( const auto& walk{ read.m_walk };
                     m_search == e_search::sample ? !walk.faithful_as_sample( ) : !walk.faithful( ) ) {
                    const auto& check{ walk.verification( ) };

                    return refused(
                        std::format(
                            "a run of it is not understood: {}",
                            check.m_first.empty( ) ? "the walk ended early" : check.m_first.front( ) ) );
                }

                if ( !cleaned )
                    return refused( std::move( cleaned.error( ) ) );

                return out;
            }

            [[nodiscard]] added_t put( walked_t walked, const c_emulator::partial_t& run_of ) {
                // a function the unwind table lists is one, whether it comes back or not
                m_returns = m_returns
                         || walked.m_run.m_trap == arch::e_trap::none
                         || ( ( walked.m_run.m_trap == arch::e_trap::cut
                                || walked.m_run.m_trap == arch::e_trap::no_return )
                              && m_image.function_begin( m_rva ) == m_rva );

                auto pieces{ in_pieces( arena( ), std::move( walked.m_run ), walked.m_last ) };

                if ( !pieces )
                    return refused( std::move( pieces.error( ) ) );

                auto path{ tree( ).add( arena( ), *pieces, [ this ]( const symbolic::id_t a, const symbolic::id_t b ) {
                    return m_conditions.never_both( a, b );
                } ) };

                if ( !path )
                    return refused( std::move( path.error( ) ) );

                const auto run{ m_out->m_runs.size( ) };

                std::unordered_map< index_t, std::size_t > last{ };

                for ( std::size_t k{ }; k < path->size( ); ++k )
                    if ( const auto n{ ( *path )[ k ] }; tree( ).nodes( )[ n ].m_kind == node_t::e_kind::decision ) {
                        if ( !last.contains( n ) && m_seen[ n ].size( ) < k_max_seen )
                            m_seen[ n ].emplace_back( run, k );

                        last[ n ] = k;
                    }

                for ( const auto& [ n, k ] : last )
                    if ( auto& seen{ m_seen[ n ] }; seen.size( ) < k_max_seen && seen.back( ) != std::pair{ run, k } )
                        seen.emplace_back( run, k );

                walked.m_last.m_nodes = std::move( *path );

                m_longest   = std::max( m_longest, run_of.m_result.m_steps.size( ) );
                m_max_steps = std::clamp( 4 * k_times_longest * m_longest, k_max_steps / 10, k_max_steps );

                fix_frame_reads( arena( ), m_image, walked.m_last, e_kept_words::not_left_over );

                m_out->m_runs.push_back( std::move( walked.m_last ) );

                return true;
            }

            /// @brief looks for an input for every side that no run took. an error if there are too many
            [[nodiscard]] std::expected< void, refusal_t > close( ) {
                for ( index_t n{ }; n < tree( ).nodes( ).size( ); ++n ) {
                    if ( !is_open( n ) || m_given_up.contains( n ) )
                        continue;

                    const auto known{ m_generation };

                    if ( auto done{ reach( n ) }; !done )
                        return done;

                    if ( m_generation != known )
                        n = ~index_t{ }; // the tree was built anew
                }

                return { };
            }

            [[nodiscard]] bool is_open( const index_t n ) const {
                const auto& node{ tree( ).nodes( )[ n ] };

                return node.m_kind == node_t::e_kind::decision
                    && node.m_other == c_effect_tree::k_nowhere
                    && !node.m_never;
            }

            /// @brief the conditions for going along run @p run up to node @p to of its path, and to the other side
            ///        there. only those that are connected to the last one
            [[nodiscard]] std::vector< symbolic::id_t > conditions_to( const std::size_t run, const std::size_t to ) {
                const auto&                   path{ m_out->m_runs[ run ].m_nodes };
                std::vector< symbolic::id_t > decided{ };
                std::size_t                   piece{ };

                for ( std::size_t k{ }; k <= to; ++k ) {
                    const auto& n{ tree( ).nodes( )[ path[ k ] ] };

                    if ( n.m_kind == node_t::e_kind::jump )
                        ++piece;

                    if ( n.m_kind != node_t::e_kind::decision || n.m_never )
                        continue;

                    const auto held{ k != to && n.m_next == path[ k + 1 ] };
                    const auto c{ m_values.expanded( run, piece, m_conditions.plain( n.m_condition ) ) };

                    decided.push_back( held ? c : m_conditions.negation( c ) );
                }

                return m_conditions.related_to_last( decided );
            }

            using reached_t = std::expected< void, refusal_t >;

            /// @brief finds an input that takes the other side of decision @p n, or proves that there is none
            [[nodiscard]] reached_t reach( const index_t n ) {
                const auto of_side{ [ this ]( const symbolic::id_t condition, const bool held ) {
                    const auto c{ m_conditions.plain( condition ) };

                    return held ? c : m_conditions.negation( c );
                } };

                // a sample needs no proofs
                const auto                    prove{ m_search != e_search::sample };
                std::vector< symbolic::id_t > here{ };

                if ( prove ) {
                    here.push_back( of_side( tree( ).nodes( )[ n ].m_condition, false ) );

                    for ( const auto& [ condition, held ] : tree( ).path_to( n ) )
                        here.push_back( of_side( condition, held ) );
                }

                if ( prove && m_conditions.impossible( here ).value_or( false ) ) {
                    tree( ).nodes( )[ n ].m_never = true;
                    return { };
                }

                std::string               why{ "no input that goes there was found" };
                std::vector< scenario_t > tried{ };

                for ( const auto& [ from, k ] : std::vector{ m_seen.at( n ) } )
                    if ( auto out{ reach_from( n, from, k, why, tried ) } )
                        return *out;

                // if every run fails there, then failing is what the function does
                for ( const auto& given : tried ) {
                    const auto known{ m_generation };

                    const auto done{ add( given, false, true ) };

                    if ( auto out{ settled( n, known, done ) } )
                        return *out;

                    if ( m_generation != known || !m_last )
                        continue;

                    // lent memory may lead it elsewhere, a null pointer will not
                    if ( const auto none{ without_pointers( arena( ), m_image, *m_last, m_failed_at ) } )
                        if ( auto out{ settled( n, known, add( *none, false, true ) ) } )
                            return *out;
                }

                if ( prove && fails_before( n, here ) ) {
                    tree( ).nodes( )[ n ].m_never = true;
                    return { };
                }

                give_up( n, why );

                // a loop that is cut into pieces may leave a few open, which are closed when its runs are walked again
                if ( tree( ).acted_before( n ) && ++m_unknown == k_max_unknown )
                    return refused( unknown_after_call( why ) );

                return { };
            }

            /// @brief whether every input that goes to the other side of decision @p n ends at a null pointer before it
            ///        gets there. the accesses that prove it are marked as failing
            /// @param way the conditions of the path there, that side first
            [[nodiscard]] bool fails_before( const index_t n, const std::vector< symbolic::id_t >& path ) {
                const auto accesses{ tree( ).accesses_before( n ) };

                if ( accesses.empty( ) )
                    return false;

                std::vector< symbolic::id_t > all{ };

                all.reserve( accesses.size( ) + path.size( ) );

                for ( const auto a : accesses )
                    all.push_back(
                        arena( ).compare(
                            symbolic::e_kind::cmp_uge, tree( ).nodes( )[ a ].m_effect.m_address,
                            arena( ).constant( arch::k_lowest_mapped, k_word ) ) );

                all.append_range( path | std::views::reverse );

                const auto related{ m_conditions.related_to_last( all ) };

                if ( !m_conditions.impossible( related ).value_or( false ) )
                    return false;

                for ( std::size_t i{ }; i < accesses.size( ); ++i )
                    if ( std::ranges::contains( related, all[ i ] ) )
                        tree( ).nodes( )[ accesses[ i ] ].m_effect.m_fails = true;

                return true;
            }

            /// @brief looks for an input near those of run @p from, which came to decision @p n at node @p k of its
            ///        path. none if the side is still open: @p why has the reason, @p tried the inputs that did not get
            ///        there
            [[nodiscard]] std::optional< reached_t > reach_from(
                const index_t              n,
                const std::size_t          from,
                const std::size_t          k,
                std::string&               why,
                std::vector< scenario_t >& tried ) {
                const auto& seen{ m_out->m_runs[ from ] };
                const auto  inputs{
                    m_conditions.solve_near( conditions_to( from, k ), seen.m_values, seen.m_given.m_pointers ) };

                if ( !inputs ) {
                    why = inputs.error( );
                    return std::nullopt;
                }

                for ( const auto& found : *inputs ) {
                    const auto given{ with_values( arena( ), m_image, m_out->m_runs[ from ], found ) };

                    tried.push_back( given );

                    const auto known{ m_generation };
                    const auto done{ add( given, true ) };

                    if ( auto out{ settled( n, known, done ) } )
                        return out;

                    if ( !done ) {
                        why = done.error( ).m_why;
                        break;
                    }
                }

                return std::nullopt;
            }

            /// @brief the result of reach( @p n ) after a run with result @p done, or none if the side is still open
            /// @param known the generation of the tree before that run
            [[nodiscard]] std::optional< reached_t > settled(
                const index_t n, const std::size_t known, const added_t& done ) const {
                if ( m_broken )
                    return std::unexpected( *m_broken );

                if ( m_generation != known )
                    return done || !out_of_budget( ) ? reached_t{ } : std::unexpected( done.error( ) );

                if ( !done && ( out_of_budget( ) || !is_open( n ) ) )
                    return std::unexpected( done.error( ) );

                return is_open( n ) ? std::nullopt : std::optional{ reached_t{ } };
            }

            [[nodiscard]] bool out_of_budget( ) const {
                constexpr std::uint64_t k_times_to_find_one{ 4 };

                const auto most{ budget_of( m_search ) };

                const auto to_find_one{ std::min( k_times_to_find_one * most.m_steps, k_max_steps_in_all ) };

                return m_steps > ( m_out->m_runs.empty( ) ? to_find_one : most.m_steps )
                    || m_out->m_runs.size( ) >= most.m_runs
                    || m_retraced > k_max_retraces;
            }

            [[nodiscard]] static std::string unknown_after_call( const std::string_view why ) {
                return std::format( "it is not known where it goes on after a call: {}", why );
            }

            /// @brief leaves a side open. if the function did nothing before it, the new code can still refuse there
            void give_up( const index_t n, const std::string& why ) {
                m_given_up.emplace( n, why );
                m_log.debug(
                    "calls: a side of {} is not known: {}",
                    arena( ).print( m_conditions.plain( tree( ).nodes( )[ n ].m_condition ), 200 ), why );
            }

            /// @brief runs inputs with other values where no branch asked for one. true if that made the tree grow
            [[nodiscard]] bool vary( ) {
                constexpr std::size_t k_in_all{ 48 }; // at least, for a function with few paths
                const auto            known{ tree( ).nodes( ).size( ) };
                const auto            generation{ m_generation };
                const auto            count{ m_out->m_runs.size( ) };
                const auto            each{ std::max( 3UZ, k_in_all / count ) };

                for ( ; m_varied < count && tree( ).nodes( ).size( ) == known; ++m_varied )
                    for ( std::size_t i{ }, ended{ }; ended < each && i < 3 * each && !m_failed; ++i ) {
                        const auto number{ m_varied * each + i };

                        // with many paths there are enough runs already
                        if ( m_out->m_runs.size( ) + m_varied * each > budget_of( m_search ).m_varied )
                            return false;

                        // a much longer run would only make more rounds of a loop
                        m_max_steps = std::clamp( k_times_longest * m_longest, k_min_steps, k_max_steps );

                        const auto done{ add_as_given(
                            m_variation.varied( m_out->m_runs[ m_varied ], number, magnitude_of( i ) ), i == 0 ) };

                        m_endless = false;

                        if ( !done )
                            m_failed = done.error( );
                        else if ( *done )
                            ++ended;

                        if ( m_generation != generation )
                            return !m_failed;
                    }

                return !m_failed && tree( ).nodes( ).size( ) != known;
            }

            /// @brief whether every side is known, or nothing was done yet where one is not
            [[nodiscard]] std::expected< void, refusal_t > all_known( ) const {
                for ( index_t n{ }; n < tree( ).nodes( ).size( ); ++n )
                    if ( is_open( n ) ) {
                        if ( tree( ).acted_before( n ) ) {
                            const auto why{ m_given_up.find( n ) };

                            return refused(
                                unknown_after_call( why != m_given_up.end( ) ? why->second : "no run went there" ) );
                        }

                        ++m_out->m_open;
                    }

                if ( std::ranges::contains( tree( ).nodes( ), arch::e_trap::cut, &c_effect_tree::node_t::m_trap ) )
                    return refused( "it does not end, and what it does over and over is not one loop" );

                return { };
            }

            /// @brief replaces every expression of the tree by the shortest form proven equal
            void shorten( ) {
                std::set< std::string > names{ };

                model::for_each_expression( tree( ), [ & ]( const symbolic::id_t& e ) {
                    arena( ).collect_symbols( e, names );
                } );

                symbolic::symbols_t symbols{ };

                for ( const auto& name : names )
                    if ( const auto width{ width_of_input( name ) } )
                        symbols.emplace_back( name, *width );

                for ( auto& n : tree( ).nodes( ) )
                    if ( n.m_kind == node_t::e_kind::decision )
                        n.m_condition = m_conditions.plain( n.m_condition );

                symbolic::solver::c_synthesizer shorter{ arena( ), std::move( symbols ) };

                model::for_each_expression( tree( ), [ & ]( symbolic::id_t& e ) { e = shorter.simplify( e ); } );
            }

            static constexpr std::size_t k_max_seen{ 6 };
            static constexpr std::size_t k_max_retraces{ 200 };
            static constexpr std::size_t k_max_unknown{ 8 };

            const emulation::c_program&           m_image;
            const std::span< const scenario_t >   m_first;      ///< see sample_calls
            const std::set< binary::c_address >   m_comes_back; ///< see sample_calls
            c_emulator&                           m_emulator;
            const c_emulator::own_calls_t&        m_own; ///< the program's functions that are called, not looked into
            const std::set< std::string >&        m_never_return; ///< as the program's code tells
            binary::c_rva                         m_rva{ };
            e_left                                m_left{ };
            e_search                              m_search{ };
            diagnostics::c_journal&               m_log;
            std::unique_ptr< calling_function_t > m_out{ std::make_unique< calling_function_t >( ) };

            c_run_reader   m_reader{ arena( ), m_image };
            symbolic::id_t m_failed_at{ symbolic::k_none };    ///< the address the last run failed at, as an expression
            std::optional< recorded_run_t > m_last{ };         ///< whether it ended or not
            std::vector< recorded_run_t >   m_not_followed{ }; ///< runs on the caller's inputs that say little
            emulation::no_return_t          m_no_return{ .m_names = m_never_return }; ///< and what runs show

            /// for each decision the runs that came to it, and the node of their paths
            std::map< index_t, std::vector< std::pair< std::size_t, std::size_t > > > m_seen{ };

            bool                                                 m_returns{ }; ///< some run came back
            std::unordered_map< binary::c_address, std::size_t > m_vips{ };    ///< by a handler's entry
            std::set< position_t >                               m_cuts{ };    ///< where a run is cut into pieces
            replay::c_heads                                      m_heads{ };
            std::size_t                      m_generation{ }; ///< of the tree. building it anew makes a new one
            std::size_t                      m_retraced{ };
            std::size_t                      m_unknown{ }; ///< sides left open after a call
            std::map< index_t, std::string > m_given_up{ };
            c_leftovers                      m_leftovers;
            c_call_conditions                m_conditions{ arena( ), budget_of( m_search ).m_solver };
            c_call_values                    m_values{ arena( ), m_image, m_out->m_runs };
            c_input_variation                m_variation{ arena( ),
                                                          m_image,
                                                          m_rva,
                                                          { .m_keeps_half  = !m_first.empty( ),
                                                            .m_varies_junk = m_left == e_left::zero } };
            std::uint64_t                    m_steps{ };
            std::uint64_t                    m_max_steps{ budget_of( m_search ).m_steps_of_first }; ///< of the next run
            std::size_t                      m_longest{ }; ///< steps of the longest run in the tree
            std::size_t                      m_varied{ };
            bool                             m_endless{ }; ///< the last run had to be stopped
            std::optional< scenario_t >      m_long{ };    ///< the first input of such a run
            std::size_t m_rounds{ }; ///< how many of its calls to let through before it is stopped. 0 if it makes none
            bool        m_may_fail{ };              ///< see add
            std::optional< refusal_t > m_broken{ }; ///< why the tree could not be built anew. it is not complete then
            std::optional< refusal_t > m_failed{ }; ///< what a varied run revealed
        };

    } // namespace

    std::expected< std::unique_ptr< calling_function_t >, refusal_t > explore_calls(
        const emulation::c_program& image,
        c_emulator&                 emulator,
        const binary::c_rva         rva,
        diagnostics::c_journal&     log ) {
        std::expected< std::unique_ptr< calling_function_t >, refusal_t > out{ };
        std::optional< refusal_t >                                        first{ };

        vmprotect::c_callees callees{ image };
        const auto           own{ own_calls_of( callees ) };

        // loops as loops first. if that fails, every number of rounds as a path of its own
        for ( const auto search : { e_search::pieces, e_search::by_round } ) {
            c_call_explorer explorer{ image, emulator, own, callees.never_return( ), rva, e_left::zero, search, log };
            auto            comes_back{ false };

            out        = explorer.explore( );
            comes_back = explorer.comes_back( );

            if ( !out && explorer.decides_on_left( ) ) {
                log.debug( "calls: a decision depends on what a register happened to hold: explored with fixed ones" );

                out = c_call_explorer{ image, emulator, own, callees.never_return( ), rva, e_left::fixed, search, log }
                          .explore( );
            }

            if ( out || !comes_back )
                break;

            log.debug(
                "calls: {}: {}", search == e_search::pieces ? "its loops as such" : "every round by itself",
                out.error( ).m_why );

            if ( search == e_search::pieces )
                first = out.error( );
        }

        // the first reason is the better one: by rounds there are nearly always too many paths
        if ( !out && first )
            out = std::unexpected( *std::move( first ) );

        emulator.set_recording( true );

        return out;
    }

    std::unique_ptr< calling_function_t > sample_calls(
        const emulation::c_program&          image,
        c_emulator&                          emulator,
        const binary::c_rva                  rva,
        diagnostics::c_journal&              log,
        const std::span< const scenario_t >  first,
        const std::set< binary::c_address >& comes_back ) {
        vmprotect::c_callees                  callees{ image };
        const auto                            own{ own_calls_of( callees ) };
        std::unique_ptr< calling_function_t > out{ };

        for ( const auto left : { e_left::zero, e_left::fixed } ) {
            c_call_explorer explorer{ image, emulator, own,       callees.never_return( ), rva, left, e_search::sample,
                                      log,   first,    comes_back };

            if ( auto found{ explorer.sample( ) }; out == nullptr || found->m_runs.size( ) > out->m_runs.size( ) )
                out = std::move( found );

            if ( !explorer.decides_on_left( ) )
                break;
        }

        emulator.set_recording( true );

        return out;
    }

} // namespace devmp::devirt::recovery
