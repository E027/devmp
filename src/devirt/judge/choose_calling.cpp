#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/judge/calling_code.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/judge/failing.hpp"
#include "devirt/judge/moved_image.hpp"
#include "devirt/judge/results.hpp"
#include "devirt/judge/throws.hpp"
#include "devirt/judge/varied_inputs.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/blocks/left_over.hpp"
#include "devirt/recovery/paths/explore_calls.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;
        using model::c_effect_tree;
        using model::effect_t;

        constexpr auto k_result{ arch::c_register_set::of( static_cast< arch::e_gpr >( arch::k_win64.result( ) ) ) };

        /// @brief makes the code preserve the registers @p kept, which a function normally may change. LLVM then saves
        ///        the ones it uses
        /// @param gives_back it returns a value on some path, even if no run has taken that one
        void keep( codegen::calling_t& calling, const arch::c_register_set kept, const bool gives_back ) {
            calling.m_returns   = gives_back || !kept.meets( k_result );
            calling.m_preserved = { };

            calling.m_preserved.add( kept );
        }

        /// @brief the volatile registers that no path of @p tree changes. a caller cannot count on any other, even if
        ///        every run has kept it
        [[nodiscard]] arch::c_register_set may_be_kept( const c_effect_tree& tree, const bool gives_back ) {
            auto out{ model::may_be_kept( tree ) };

            if ( model::computes_in_vectors( tree ) )
                out &= arch::c_register_set::every_gpr( );

            return gives_back ? out - k_result : out;
        }

        /// @brief the effects of @p run before access @p fails, none if it does not make that access
        [[nodiscard]] std::optional< std::span< const effect_t > > effects_before(
            const recovery::recorded_run_t& run, const emulation::outside_access_t& fails ) {
            std::size_t calls{ };
            std::size_t same{ };

            for ( std::size_t i{ }; i < run.m_effects.size( ) && calls <= fails.m_calls; ++i ) {
                const auto& e{ run.m_effects[ i ] };

                if ( e.m_kind == effect_t::e_kind::call )
                    ++calls;
                else if ( calls == fails.m_calls
                          && e.m_kind == ( fails.m_write ? effect_t::e_kind::store : effect_t::e_kind::load )
                          && e.m_at == fails.m_address
                          && same++ == fails.m_same )
                    return std::span{ run.m_effects }.first( i );
            }

            return std::nullopt;
        }

        /// @brief for every call among @p effects the parts of the stack to compare there. the last entry has the words
        ///        of the frame written after the last call
        /// @param in_place codegen::calling_t::m_arguments_in_place. the function's own arguments are compared as well
        ///        then
        [[nodiscard]] std::vector< calling_input_t::call_t > calls_in(
            const symbolic::c_arena& arena, const std::span< const effect_t > effects, const bool in_place ) {
            std::vector< calling_input_t::call_t > out{ };
            std::vector< frame_word_t >            written{ };

            const auto take_written{ [ & ] {
                std::erase_if( written, [ c = out.size( ) ]( const frame_word_t& w ) { return !w.is_there_at( c ); } );

                return std::exchange( written, { } );
            } };

            for ( auto k{ arch::c_calling_convention::k_registers }; in_place && k < c_emulator::k_max_arguments; ++k )
                written.push_back(
                    { .m_at    = c_emulator::stack_argument_address( k ),
                      .m_size  = sizeof( std::uint64_t ),
                      .m_fixed = true } );

            for ( const auto& e : effects )
                if ( e.m_kind == effect_t::e_kind::call ) {
                    out.push_back(
                        { e.m_arguments | std::views::transform( [ & ]( const auto a ) {
                              return a != symbolic::k_none ? arena.at( a ).m_width : std::uint8_t{ };
                          } ) | std::ranges::to< std::vector >( ),
                          take_written( ) } );
                }
                else if ( e.m_kind == effect_t::e_kind::store
                          && e.m_in_frame
                          && ( e.m_value != symbolic::k_none || e.m_unfollowed ) ) {
                    written.push_back(
                        { .m_at          = e.m_at,
                          .m_size        = e.m_size,
                          .m_left_over   = e.m_left_over,
                          .m_fixed       = arena.at( e.m_address ).m_kind == symbolic::e_kind::constant,
                          .m_lasts_until = e.m_lasts_until } );
                }

            out.push_back( { .m_written = take_written( ) } );

            return out;
        }

        /// @brief makes an input of @p run, which has the index @p number among those found
        /// @param in_place see calls_in
        [[nodiscard]] calling_input_t input_of(
            const symbolic::c_arena&        arena,
            const recovery::recorded_run_t& run,
            const std::size_t               number,
            const bool                      in_place ) {
            calling_input_t out{ .m_given = run.m_given,
                                 .m_calls = calls_in( arena, run.m_effects, in_place ),
                                 .m_of    = number };

            // no function is called after the last call, so nobody sees those words
            out.m_calls.pop_back( );

            return out;
        }

        /// @brief the limit for a run with a varied input of @p f. a much longer run only repeats a loop more often
        [[nodiscard]] std::uint64_t max_steps_of( const recovery::calling_function_t& f ) noexcept {
            constexpr std::uint64_t k_min{ 200'000 };

            return std::max( k_min, recovery::k_times_varied * f.m_longest );
        }

        [[nodiscard]] bool fails_at_a_pointer( const std::span< const known_run_t > runs ) {
            return std::ranges::any_of( runs, []( const known_run_t& r ) { return is_access( r.m_seen.m_trap ); } );
        }

        /// @brief runs a function that reserves @p memory again, without the writes of called functions past the end of
        ///        that memory
        void drop_writes_past_reserved(
            const emulation::c_program&     image,
            emulation::c_emulator_pool&     oracles,
            const binary::c_rva             rva,
            const calling_input_t::taken_t& memory,
            std::vector< known_run_t >&     runs ) {
            for ( auto& run : runs )
                run.m_input.m_taken = memory;

            watch_without( image, oracles, rva, runs, drop_writes_past_taken );
        }

        [[nodiscard]] std::vector< recovery::scenario_t > given_of( const std::span< const known_run_t > runs ) {
            return runs
                 | std::views::transform( []( const known_run_t& run ) { return run.m_input.m_given; } )
                 | std::ranges::to< std::vector >( );
        }

        /// @brief an input with only the parts that hold for every run: what all of @p runs share, and what any of them
        ///        has learned
        [[nodiscard]] calling_input_t common_input( const std::span< const known_run_t > runs ) {
            calling_input_t out{ };

            for ( const auto& run : runs ) {
                const auto& given{ run.m_input.m_given };

                out.m_taken = run.m_input.m_taken;

                out.m_given.m_no_return.m_names.insert_range( given.m_no_return.m_names );
                out.m_given.m_no_return.m_sites.insert_range( given.m_no_return.m_sites );
                out.m_given.m_inner_entries = given.m_inner_entries;
                out.m_given.m_taken_frames  = given.m_taken_frames;
            }

            return out;
        }

        /// @brief tells the runs on @p inputs and @p varied where nothing in the frame carries anything
        void describe_frames(
            const recovery::blocks::lifted_function_t& lifted,
            std::vector< calling_input_t >&            inputs,
            std::vector< recovery::scenario_t >&       varied ) {
            const auto describe{ [ &lifted ]( recovery::scenario_t& given ) {
                given.m_inner_entries = lifted.m_inner_entries;
                given.m_taken_frames  = lifted.m_taken_frames;
            } };

            std::ranges::for_each( inputs, describe, &calling_input_t::m_given );
            std::ranges::for_each( varied, describe );
        }

        /// @brief writes the code for a function that calls others, and compares it with the protected function
        class c_calling_judge {
        public:
            c_calling_judge(
                const binary::pe::c_file&                  file,
                const emulation::c_program&                image,
                c_emulator&                                explorer,
                emulation::c_emulator_pool&                oracles,
                const binary::c_rva                        rva,
                recovery::blocks::lifted_function_t* const lifted,
                recovery::calling_function_t&              found,
                diagnostics::c_journal&                    log )
                : m_file{ file },
                  m_image{ image },
                  m_explorer{ explorer },
                  m_oracles{ oracles },
                  m_rva{ rva },
                  m_lifted{ lifted },
                  m_found{ found },
                  m_arena{ lifted != nullptr ? lifted->m_arena : found.m_arena },
                  m_tree{ lifted != nullptr ? recovery::blocks::with_left_over( *lifted, 0, false )
                                            : std::move( found.m_tree ) },
                  m_open{ lifted != nullptr ? 0 : found.m_open },
                  m_log{ log } {
                if ( lifted != nullptr )
                    m_shown = [ this ] {
                        return programs_showing_left_over( m_file, m_image, m_rva, *m_lifted, m_log );
                    };
            }

            /// @brief runs the protected function on every input that was found. an error if its results depend on
            ///        anything but the input
            [[nodiscard]] std::expected< void, std::string > watch( ) {
                std::vector< calling_input_t > inputs{ };

                inputs.reserve( m_found.m_runs.size( ) );

                m_in_place = codegen::calling_of( m_arena, m_tree ).m_arguments_in_place;

                for ( const auto& run : m_found.m_runs )
                    inputs.push_back( input_of( m_found.m_arena, run, inputs.size( ), m_in_place ) );

                if ( m_lifted != nullptr )
                    describe_frames( *m_lifted, inputs, m_found.m_varied );

                m_out.m_runs = watch_calls( m_image, m_oracles, m_rva, inputs );

                // code made from blocks does not need every run, the usable ones are enough to judge it
                if ( const auto usable{ m_out.m_runs.size( ) }; usable != inputs.size( ) && m_lifted == nullptr )
                    return std::unexpected(
                        std::format(
                            "chance decides what it does on {} of {} inputs", inputs.size( ) - usable,
                            inputs.size( ) ) );

                // varied inputs on which it does not return are dropped without a word
                const auto varying{ m_found.m_varied
                                    | std::views::transform( [ most = max_steps_of( m_found ) ]( auto& given ) {
                                          return calling_input_t{ .m_given = std::move( given ), .m_max_steps = most };
                                      } )
                                    | std::ranges::to< std::vector >( ) };

                auto varied{ watch_calls( m_image, m_oracles, m_rva, varying ) };

                drop_impossible_writes( m_out.m_runs );
                drop_impossible_writes( varied );

                m_recorded    = m_out.m_runs.size( );
                m_only_varied = varied.size( );

                m_out.m_runs.append_range( std::move( varied ) );

                if ( const auto place{ undescribed_passage( m_image, m_out.m_runs, passes_exceptions( ) ) } )
                    return std::unexpected(
                        std::format( "it is not known what an exception does that comes to {:#x}", *place ) );

                // blocks that were joined have been looked at already, and what they call keeps its handlers
                if ( m_lifted == nullptr )
                    if ( const auto place{ handling_part( m_image, m_out.m_runs ) } )
                        return std::unexpected( std::format( "a part of it, with {:#x}, handles exceptions", *place ) );

                if ( m_lifted != nullptr && m_lifted->m_unwinder )
                    add_throws( );

                if ( m_out.m_runs.empty( ) )
                    return std::unexpected(
                        std::format( "on none of {} inputs does it do the same twice, and end", inputs.size( ) ) );

                if ( auto why{ undetermined_result( m_image, m_rva, m_out.m_runs ) }; !why.empty( ) )
                    return std::unexpected( std::move( why ) );

                if ( std::ranges::any_of( m_out.m_runs, []( const known_run_t& r ) { return r.m_seen.m_by_vector; } ) )
                    return std::unexpected(
                        "it takes something in an xmm register that the convention passes nothing in" );

                emulation::c_emulator_pool there{ m_image, m_workers, emulation::e_call_mode::elsewhere };

                const auto why{ leave_out_dependent_runs(
                    differences_elsewhere( m_image, there, m_explorer, m_rva, m_out.m_runs, m_shown ) ) };

                if ( !why.empty( ) )
                    return std::unexpected( "what it does depends on its stack, caller or thread: " + why );

                return { };
            }

            /// @brief removes the runs in which the function depends on the position of the stack. @p differs has the
            ///        difference for every run
            /// @note the made-up answer of a called function can cause this, for example if it equals half of an
            ///       address of the frame. code made from the runs themselves needs all of them, so there it is an
            ///       error
            /// @return the reason if no run can be removed or none would be left, otherwise empty
            [[nodiscard]] std::string leave_out_dependent_runs(
                std::expected< std::vector< std::string >, std::string > differs ) {
                if ( !differs )
                    return std::move( differs.error( ) );

                const auto first{ std::ranges::find_if_not( *differs, &std::string::empty ) };

                if ( first == differs->end( ) )
                    return { };

                const auto count{
                    differs->size( )
                    - static_cast< std::size_t >( std::ranges::count_if( *differs, &std::string::empty ) ) };

                if ( m_lifted == nullptr || count == differs->size( ) )
                    return std::move( *first );

                m_log.debug(
                    "calls: {} of {} run(s) depend on where the stack is: {}", count, differs->size( ), *first );

                std::size_t i{ };
                std::size_t recorded{ };

                std::erase_if( m_out.m_runs, [ & ]( const known_run_t& ) {
                    const auto is_out{ !( *differs )[ i ].empty( ) };

                    if ( !is_out && i < m_recorded )
                        ++recorded;

                    ++i;

                    return is_out;
                } );

                m_recorded    = recorded;
                m_only_varied = m_out.m_runs.size( ) - recorded;

                return { };
            }

            /// @brief looks for inputs with the help of the new code, if the function has not returned on any so far.
            ///        the conditions on the paths of that code show what to try
            [[nodiscard]] std::vector< recovery::scenario_t > inputs_by_the_code( ) {
                if ( m_lifted == nullptr || !m_out.m_runs.empty( ) )
                    return { };

                const auto made{
                    build_calling_code( m_file, m_image, m_rva, m_arena, m_tree, calling_options( ), m_open != 0 ) };

                if ( !made || made->m_replacement.m_can_refuse )
                    return { };

                for ( const auto& run : m_found.m_runs )
                    m_out.m_runs.push_back( { .m_input = { .m_given = run.m_given } } );

                const auto out{ given_of( runs_that_reach_more(
                    placed( made->m_program, m_rva, made->m_replacement.m_code.m_code_size ) ) ) };

                m_out.m_runs.clear( );

                return out;
            }

            /// @brief the code that behaves like the protected function on every input, or the reason why there is none
            [[nodiscard]] std::expected< chosen_code_t, std::string > choose( ) {
                // for code made from blocks this was done earlier, when it was still known which values are undefined
                if ( m_lifted == nullptr )
                    model::drop_passed_on_vectors( m_arena, m_tree, []( const std::string_view ) { return false; } );

                auto calling{ calling_options( ) };

                // the runs do not follow what other functions do with them
                if ( m_lifted == nullptr && calling.m_arguments_in_place )
                    return std::unexpected( "it gives the address of its arguments away" );

                if ( m_open != 0 )
                    m_out.m_left_out = std::format( "nothing is known of a side of {} decision(s)", m_open );

                std::string differs{ };

                // the compiler may reorder reads, which shows if one of them fails. the second attempt forbids that
                for ( const auto in_order : { false, true } ) {
                    calling.m_in_order = in_order;

                    auto differs_now{ compile_and_compare( calling ) };

                    if ( !differs_now )
                        return std::unexpected( std::move( differs_now.error( ) ) );

                    differs = std::move( *differs_now );

                    if ( differs.empty( ) || !( fails_at_a_pointer( m_out.m_runs ) || acts_on_faults( ) ) )
                        break;

                    m_log.debug(
                        "calls: its code differs{}: {}", in_order ? " in the order it was in too" : "", differs );
                }

                if ( !differs.empty( ) )
                    return std::unexpected( "its code differs: " + differs );

                if ( const auto r{ unshown_xmm_result( m_image, m_explorer, m_rva, m_out.m_runs ) } )
                    return std::unexpected(
                        std::format(
                            "it leaves something in xmm{}, and no caller shows whether that is a result", *r ) );

                m_out.m_judged = m_out.m_runs.size( );

                return std::move( m_out );
            }

            [[nodiscard]] std::size_t only_varied( ) const noexcept { return m_only_varied; }

        private:
            [[nodiscard]] bool passes_exceptions( ) const noexcept {
                return m_lifted == nullptr || ( !m_lifted->m_unwinder && !m_lifted->m_ends_exceptions );
            }

            /// @brief whether the function reacts to exceptions that its own instructions raise
            [[nodiscard]] bool acts_on_faults( ) const noexcept {
                return m_lifted != nullptr && m_lifted->m_unwinder && m_lifted->m_unwinder->m_asynchronous;
            }

            [[nodiscard]] codegen::calling_t calling_options( ) {
                auto out{ codegen::calling_of( m_arena, m_tree ) };

                if ( m_lifted != nullptr ) {
                    out.m_stays = m_lifted->m_ends_exceptions;

                    set_exception_handling( out, *m_lifted );
                }

                return out;
            }

            /// @brief adds runs in which a called function throws
            void add_throws( ) {
                auto thrown{ watch_calls( m_image, m_oracles, m_rva, with_throws( m_image, m_out.m_runs ) ) };

                drop_impossible_writes( thrown );

                m_log.debug( "calls: {} run(s) with an exception out of a call", thrown.size( ) );

                m_only_varied += thrown.size( );

                m_out.m_runs.append_range( std::move( thrown ) );
            }

            /// @brief removes writes that no real function would make, and runs those inputs again: writes past the end
            ///        of reserved stack memory, or over a stack cookie
            void drop_impossible_writes( std::vector< known_run_t >& runs ) {
                if ( const auto memory{ reserved_memory( m_tree ) } )
                    drop_writes_past_reserved( m_image, m_oracles, m_rva, *memory, runs );

                watch_without(
                    m_image, m_oracles, m_rva, runs,
                    [ reads = c_frame_reads{ m_arena, m_tree } ]( calling_input_t& input, const seen_run_t& seen ) {
                        return keep_guards( input, seen, reads );
                    } );
            }

            /// @brief compiles the code and returns the first difference, empty if there is none. an error if it does
            ///        not compile
            [[nodiscard]] std::expected< std::string, std::string > compile_and_compare( codegen::calling_t& calling ) {
                const auto gives_back{ m_lifted != nullptr && recovery::blocks::gives_back( *m_lifted ) };

                const auto counted_on{ may_be_kept( m_tree, gives_back ) };

                while ( true ) {
                    for ( auto& run : m_out.m_runs )
                        run.m_seen.m_kept &= counted_on;

                    const auto kept{ kept_in( m_out.m_runs ) };

                    keep( calling, kept, gives_back );

                    auto made{ build_calling_code( m_file, m_image, m_rva, m_arena, m_tree, calling, m_open != 0 ) };

                    if ( !made )
                        return std::unexpected( std::move( made.error( ) ) );

                    m_out.m_replacement = std::move( made->m_replacement );

                    auto differs{ difference_of( made->m_program ) };

                    // the comparison may have added runs in which the function changes more registers
                    if ( kept_in( m_out.m_runs ) == kept )
                        return differs;
                }
            }

            /// @brief the first difference between the protected function and the code in @p program, empty if there is
            ///        none. adds inputs that reach more of the new code
            [[nodiscard]] std::string difference_of( const emulation::c_program& program ) {
                emulation::c_emulator_pool new_code{ program, m_workers, emulation::e_call_mode::elsewhere };

                const auto differs_on{ [ & ]( const std::span< known_run_t > runs ) {
                    return difference_in_what_is_read( m_image, m_explorer, program, new_code, m_rva, runs, m_shown );
                } };

                auto differs{ differs_on( m_out.m_runs ) };

                if ( !differs.empty( ) && m_lifted != nullptr ) {
                    const auto varied{ std::span{ m_out.m_runs }.subspan( m_recorded ) };
                    const auto each{
                        differences_in_what_is_read( m_image, m_explorer, program, new_code, m_rva, varied ) };

                    if ( repair_varied_runs(
                             m_image, m_explorer, m_oracles, m_rva, m_shown, each, differs_on, varied ) )
                        differs = differs_on( m_out.m_runs );
                }

                if ( !differs.empty( ) )
                    return differs;

                const auto code{ placed( program, m_rva, m_out.m_replacement.m_code.m_code_size ) };

                // code that can go back to the VM has paths that are not worth reaching
                if ( !m_out.m_replacement.m_can_refuse )
                    if ( auto others{ runs_that_reach_more( code ) }; !others.empty( ) ) {
                        m_out.m_runs.append_range( std::move( others ) );

                        // the old ones too, because the registers that have to be kept depend on all runs
                        differs = differs_on( m_out.m_runs );
                    }

                if ( differs.empty( ) && acts_on_faults( ) )
                    differs = difference_where_it_fails( program );

                if ( !differs.empty( ) )
                    return differs;

                const auto [ reach, by ]{ reach_of( code, given_of( m_out.m_runs ), m_log ) };

                m_out.m_reach = reach;

                return difference_where_it_is_moved( program, by );
            }

            /// @brief the same with the program loaded at another address
            /// @param runs indices of known runs that together reach everything all of them reach
            [[nodiscard]] std::string difference_where_it_is_moved(
                const emulation::c_program& program, const std::span< const std::size_t > runs ) const {
                return difference_in_moved_image(
                    m_image, program, m_rva, m_out.m_runs, runs, m_shown, m_workers, m_log );
            }

            /// @brief the same with inputs on which one access to memory fails
            [[nodiscard]] std::string difference_where_it_fails( const emulation::c_program& program ) {
                const auto begun{ std::chrono::steady_clock::now( ) };

                // only a recording emulator knows which instruction makes an access
                emulation::c_emulator_pool old_code{ m_image, m_workers, emulation::e_call_mode::record };
                emulation::c_emulator_pool new_code{ program, m_workers, emulation::e_call_mode::record_elsewhere };

                std::vector< calling_input_t > inputs{ };

                for ( const auto& [ run, access ] : accesses_to_fail( program, new_code, m_rva, m_out.m_runs ) )
                    inputs.push_back( input_that_fails( run, access ) );

                auto       known{ runs_that_fail( old_code, inputs ) };
                const auto kept{ kept_in( m_out.m_runs ) };

                for ( auto& [ input, seen ] : known ) {
                    // up to the failing access the run equals the one without it, and that one has been compared with
                    // other junk already
                    if ( const auto& fails{ input.m_given.m_fails }; fails && input.m_of )
                        for ( auto&& [ call, is ] : std::views::zip(
                                  seen.m_calls | std::views::take( fails->m_calls ),
                                  m_out.m_runs[ *input.m_of ].m_seen.m_calls ) )
                            call = is;

                    // a caller cannot count on registers that some other run changes
                    seen.m_kept &= kept;
                }

                auto differs{
                    difference_in_what_is_read( m_image, m_explorer, program, new_code, m_rva, known, m_shown ) };

                m_log.debug(
                    "calls: {} run(s) with an access that fails, something is done for {} of them, {:.1f} s",
                    known.size( ),
                    std::ranges::count_if( known, []( const known_run_t& r ) { return r.m_seen.m_handled; } ),
                    diagnostics::profile::ms_since( begun ) / 1000.0 );

                m_out.m_failing = std::move( known );

                return differs;
            }

            /// @brief runs the protected function on @p inputs, each with one failing access. if it asks filters
            ///        whether to catch the exception, every answer gets a run
            [[nodiscard]] std::vector< known_run_t > runs_that_fail(
                emulation::c_emulator_pool& old_code, std::vector< calling_input_t > inputs ) const {
                std::vector< known_run_t > out{ };

                while ( !inputs.empty( ) ) {
                    auto known{ watch_calls( m_image, old_code, m_rva, inputs ) };

                    // the protected function does not make this access, or makes it as part of a wider one
                    std::erase_if( known, []( const known_run_t& r ) {
                        return !r.m_seen.m_handled && !is_access( r.m_seen.m_trap );
                    } );

                    inputs.clear( );

                    // the last filter that was asked has caught it. try again with that one refusing
                    for ( const auto& [ input, seen ] : known )
                        if ( auto other{ input };
                             other.m_given.m_fails && seen.m_asked.size( ) > other.m_given.m_fails->m_handler ) {
                            ++other.m_given.m_fails->m_handler;
                            inputs.push_back( std::move( other ) );
                        }

                    out.append_range( std::move( known ) );
                }

                return out;
            }

            /// @brief the input of known run @p run with @p access failing
            [[nodiscard]] calling_input_t input_that_fails(
                const std::size_t run, const emulation::outside_access_t& access ) const {
                auto        out{ m_out.m_runs[ run ].m_input };
                const auto  of{ std::exchange( out.m_of, run ) };
                const auto* recorded{ of ? &m_found.m_runs[ *of ] : nullptr };

                // behind the last known call the run may differ from the recorded one
                if ( const auto known{ out.m_calls.size( ) };
                     recorded != nullptr && known <= access.m_calls && known != recorded->m_calls.size( ) )
                    recorded = nullptr;

                out.m_calls.resize( std::min( out.m_calls.size( ), access.m_calls ) );

                out.m_given.m_fails = access;
                out.m_given.forget_numbered_calls( );

                if ( const auto before{ recorded != nullptr ? effects_before( *recorded, access ) : std::nullopt } )
                    out.m_calls.push_back(
                        { .m_written = calls_in( m_found.m_arena, *before, m_in_place ).back( ).m_written } );

                return out;
            }

            [[nodiscard]] std::vector< known_run_t > runs_that_reach_more( const placed_code_t& code ) {
                c_frame_reads reads{ m_arena, m_tree };

                reads.find_in( code, m_out.m_runs );

                return runs_of_uncovered_code(
                    m_image, m_explorer, m_oracles, code, given_of( m_out.m_runs ), common_input( m_out.m_runs ),
                    std::move( reads ), m_shown, m_log );
            }

            const binary::pe::c_file&                  m_file;
            const emulation::c_program&                m_image;
            c_emulator&                                m_explorer;
            emulation::c_emulator_pool&                m_oracles;
            const binary::c_rva                        m_rva;
            recovery::blocks::lifted_function_t* const m_lifted; ///< null if the code is made from runs
            recovery::calling_function_t&              m_found;
            symbolic::c_arena&                         m_arena;
            c_effect_tree                              m_tree;
            const std::size_t                          m_open; ///< number of branches with a side that no run has taken
            bool                                       m_in_place{ }; ///< calling_t::m_arguments_in_place
            diagnostics::c_journal&                    m_log;

            const unsigned    m_workers{ emulation::side_pool_size( ) };
            left_over_shown_t m_shown{ };
            chosen_code_t     m_out{ };
            std::size_t m_recorded{ }; ///< the first m_recorded runs come from recorded inputs, the varied ones follow
            std::size_t m_only_varied{ };
        };

        struct refused_t {
            recovery::refusal_t                 m_refusal{ };
            std::vector< recovery::scenario_t > m_inputs{ }; ///< better inputs to start with, if it returned on none
        };

        /// @brief finds runs of the function, starting with the inputs @p first if there are any, writes the code and
        ///        judges it
        [[nodiscard]] std::expected< chosen_code_t, refused_t > code_judged_from(
            const std::span< const recovery::scenario_t > first,
            const binary::pe::c_file&                     file,
            const emulation::c_program&                   image,
            c_emulator&                                   explorer,
            emulation::c_emulator_pool&                   oracles,
            const binary::c_rva                           rva,
            recovery::blocks::lifted_function_t* const    lifted,
            diagnostics::c_journal&                       log ) {
            const auto begun{ std::chrono::steady_clock::now( ) };
            auto       found{ lifted != nullptr
                                  ? recovery::sample_calls( image, explorer, rva, log, first, lifted->m_comes_back )
                                  : recovery::explore_calls( image, explorer, rva, log ) };

            if ( !found )
                return std::unexpected( refused_t{ std::move( found.error( ) ) } );

            auto& f{ **found };

            if ( f.m_runs.empty( ) )
                return std::unexpected( refused_t{ { "no run of it shows what it does" } } );

            const auto explored_ms{ diagnostics::profile::ms_since( begun ) };

            c_calling_judge judge{ file, image, explorer, oracles, rva, lifted, f, log };

            if ( auto known{ judge.watch( ) }; !known )
                return std::unexpected( refused_t{ { std::move( known.error( ) ) }, judge.inputs_by_the_code( ) } );

            auto out{ judge.choose( ) };

            if ( !out )
                return std::unexpected( refused_t{ { std::move( out.error( ) ) } } );

            log.info(
                "judge, calls: {} path(s) found in {:.1f} s, {} byte(s) of code, the same on {} run(s), {} of them "
                "only varied, {:.1f} s in all",
                f.m_runs.size( ), explored_ms / 1000.0, out->m_replacement.m_code.m_bytes.size( ), out->m_runs.size( ),
                judge.only_varied( ), diagnostics::profile::ms_since( begun ) / 1000.0 );

            return *std::move( out );
        }

    } // namespace

    std::expected< chosen_code_t, recovery::refusal_t > choose_calling_code(
        const binary::pe::c_file&                  file,
        const emulation::c_program&                image,
        c_emulator&                                explorer,
        emulation::c_emulator_pool&                oracles,
        const binary::c_rva                        rva,
        recovery::blocks::lifted_function_t* const lifted,
        diagnostics::c_journal&                    log ) {
        auto out{ code_judged_from( { }, file, image, explorer, oracles, rva, lifted, log ) };

        if ( const auto first{ out ? std::vector< recovery::scenario_t >{ } : std::move( out.error( ).m_inputs ) };
             !first.empty( ) ) {
            log.debug(
                "calls: {}: begun again with {} input(s) by its code", out.error( ).m_refusal.m_why, first.size( ) );

            out = code_judged_from( first, file, image, explorer, oracles, rva, lifted, log );
        }

        return std::move( out ).transform_error( []( refused_t refused ) { return std::move( refused.m_refusal ); } );
    }

} // namespace devmp::devirt::judge
