#include "explore.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "devirt/recovery/measure.hpp"
#include "devirt/recovery/paths/coverage.hpp"
#include "devirt/recovery/paths/growing_model.hpp"
#include "devirt/recovery/simplify.hpp"
#include "devirt/replay/walk.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::recovery {

    namespace {

        struct failure_t {
            std::string m_why{ };
            bool        m_page_written{ }; ///< a trace writes to the page that was taken for constant
        };

        class c_explorer {
        public:
            /// @param is_page_constant the scratch page is read as constant memory. it has to stay as it is then
            /// @param log the journal begins with it
            c_explorer(
                symbolic::c_arena&            arena,
                const emulation::c_program&   image,
                emulation::c_emulator&        emulator,
                const emulation::call_spec_t& spec,
                const explore_options_t&      options,
                const explored_inputs_t&      inputs,
                const bool                    is_page_constant,
                diagnostics::c_journal        log = { } )
                : m_arena{ arena },
                  m_image{ image },
                  m_emulator{ emulator },
                  m_spec{ spec },
                  m_options{ options },
                  m_inputs{ inputs },
                  m_is_page_constant{ is_page_constant },
                  m_search{ .m_log = std::move( log ) },
                  m_model{ arena, image, emulator, spec, options, inputs, m_search },
                  m_coverage{ arena, inputs.m_symbols } {}

            [[nodiscard]] std::expected< exploration_t, failure_t > run( inputs_t first ) {
                m_pending.push_back( { .m_args = std::move( first ) } );

                for ( std::size_t traces{ }; !m_pending.empty( ) && traces < m_options.m_max_traces + m_extra;
                      ++traces ) {
                    const auto next{ trace( take_pending( ) ) };

                    if ( !next )
                        return std::unexpected( next.error( ) );

                    if ( ends_for_caller( ) ) {
                        m_search.m_work = spent( );

                        return exploration_t{ .m_search = std::move( m_search ) };
                    }

                    // only after a trace, so there always is a first one
                    if ( *next == e_next::finish || is_out_of_work( ) )
                        break;
                }

                if ( is_out_of_work( ) && !m_pending.empty( ) )
                    m_search.m_log.warning(
                        "tracing stopped: the work budget is spent; the model is the one built so far" );

                m_search.m_work = spent( );

                auto model{ m_model.finish( m_is_complete ) };

                m_search.m_ms = diagnostics::profile::ms_since( m_started );

                return exploration_t{ .m_model = std::move( model ), .m_search = std::move( m_search ) };
            }

        private:
            enum class e_next : std::uint8_t {
                trace,
                finish ///< even if inputs are waiting
            };

            struct pending_t {
                inputs_t m_args{ };
                bool     m_again{ };    ///< see explored_trace_t
                bool     m_is_extra{ }; ///< not counted in explore_options_t::m_max_traces
            };

            [[nodiscard]] std::uint64_t spent( ) const { return work( ) - m_work_before; }

            /// @note the explorer runs on one thread, so what this thread has done since is its own work
            [[nodiscard]] bool is_out_of_work( ) const { return spent( ) > m_options.m_work_budget; }

            /// @brief whether the caller has to do something first, and then explore again
            [[nodiscard]] bool ends_for_caller( ) const {
                return m_options.m_restart_on
                    && ( m_search.m_followed
                         || std::ranges::any_of( m_search.m_missing.m_reads, m_options.m_restart_on ) );
            }

            /// @brief makes @p next the input that is traced next, even if it was waiting behind others already. once
            ///        the model has an answer for it, it may well cover them too
            void queue( pending_t next ) {
                const auto waiting{ std::ranges::find( m_pending, next.m_args, &pending_t::m_args ) };

                if ( waiting == m_pending.end( ) )
                    m_pending.push_back( std::move( next ) );
                else
                    std::rotate( waiting, waiting + 1, m_pending.end( ) );
            }

            [[nodiscard]] pending_t take_pending( ) {
                auto out{ std::move( m_pending.back( ) ) };

                m_pending.pop_back( );
                m_extra += out.m_is_extra ? 1 : 0;

                return out;
            }

            [[nodiscard]] std::expected< e_next, failure_t > trace( const pending_t& next ) {
                const auto& args{ next.m_args };

                m_search.m_traced.push_back( args );

                const auto run{ emulation::call( m_emulator, m_spec, args ) };

                if ( !run.m_error.empty( ) ) {
                    if ( emulation::unmapped( run.m_fault ) )
                        note_followed( args, run );

                    return leave_out( args, run.m_error );
                }

                note_what_is_read( run.m_result );

                if ( m_is_page_constant && writes_page( run.m_result, m_inputs.m_cells, m_options.m_scratch.size( ) ) )
                    return std::unexpected{ failure_t{ .m_page_written = true } };

                const auto has_new_loop{
                    m_model.add( { .m_args = args, .m_run = &run.m_result, .m_again = next.m_again } ) };

                if ( !has_new_loop )
                    return std::unexpected{ failure_t{ .m_why = has_new_loop.error( ) } };

                if ( *has_new_loop && trace_straight_paths_again( ) )
                    return e_next::trace;

                return look_for_uncovered( args );
            }

            void note_what_is_read( const emulation::call_result_t& run ) {
                note_reads( m_search.m_missing, m_image, run, m_inputs.m_cells, m_options.m_scratch.size( ) );
            }

            /// @brief notes which input @p run has used as a pointer to nowhere, if that is why it has stopped
            void note_followed( const inputs_t& args, const emulation::c_emulator::partial_t& run ) {
                if ( m_options.m_follow ) {
                    note_what_is_read( run.m_result );

                    m_search.m_followed = followed_input( args, run.m_fault, false );
                }

                if ( m_search.m_followed_variable.empty( ) )
                    if ( const auto i{ followed_input( args, run.m_fault, true ) } )
                        m_search.m_followed_variable = m_inputs.m_names[ *i ];
            }

            /// @brief the input that a call has used as a pointer when it stopped at @p fault: the fault is at most a
            ///        page behind it, and moves with it
            /// @param in_variables looks at the variables of the program, otherwise at everything else
            [[nodiscard]] std::optional< std::size_t > followed_input(
                const inputs_t& args, const emulation::fault_t& fault, const bool in_variables ) {
                constexpr std::uint64_t k_moved_by{ 0x10 };

                const auto distance{ []( const emulation::fault_t& f, const std::uint64_t pointer ) {
                    return emulation::past( f, binary::c_address{ pointer } );
                } };

                for ( std::size_t i{ }; i < args.size( ); ++i ) {
                    if ( distance( fault, args[ i ] ) >= emulation::c_emulator::k_scratch_size )
                        continue;

                    const auto  registers{ m_inputs.m_registers.size( ) };
                    const auto* memory{ i < registers ? nullptr : &m_inputs.m_memory[ i - registers ] };

                    if ( memory != nullptr && memory->m_size != sizeof( std::uint64_t ) )
                        continue;

                    if ( in_variables != ( memory != nullptr && m_image.contains( memory->m_address ) ) )
                        continue;

                    auto moved{ args };

                    moved[ i ] += k_moved_by;

                    const auto again{ emulation::call( m_emulator, m_spec, moved ).m_fault };

                    if ( emulation::unmapped( again ) && distance( again, moved[ i ] ) == distance( fault, args[ i ] ) )
                        return i;
                }

                return std::nullopt;
            }

            /// @brief goes on without an input whose call does not come back, like one that counts to 2^31. the model
            ///        has no answer for it
            [[nodiscard]] std::expected< e_next, failure_t > leave_out(
                const inputs_t& args, const std::string& error ) {
                const auto why{ std::format( "trace ({}) did not complete", text_of( args ) ) };

                if ( m_search.m_traced.size( ) == 1 )
                    return std::unexpected{ failure_t{ .m_why = std::format( "{}: {}", why, error ) } };

                m_is_complete = false;

                m_left_out.push_back( args );
                m_search.m_log.debug( "{} ({}): input left out", why, error );

                if ( !m_pending.empty( ) )
                    return e_next::trace;

                if ( auto other{ sampled( ) } )
                    queue( { .m_args = *std::move( other ) } );
                else
                    m_search.m_log.debug(
                        "no other off_path input among {} sampled inputs (sampling, not a proof)",
                        k_sampling.m_samples );

                return e_next::trace;
            }

            [[nodiscard]] bool trace_straight_paths_again( ) {
                const auto paths{ m_model.take_straight_paths( ) };

                if ( paths.empty( ) )
                    return false;

                for ( const auto& args : paths )
                    queue( { .m_args = args, .m_again = true, .m_is_extra = true } );

                m_search.m_log.debug(
                    "  {} earlier straight-line trace(s) traced again: the loop may have run too few times there to be "
                    "seen",
                    paths.size( ) );

                return true;
            }

            /// @brief queues an input the model has no answer for
            /// @param near one that was just traced
            [[nodiscard]] e_next look_for_uncovered( const inputs_t& near ) {
                const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::explore_cover };
                const auto found{ m_coverage.look( m_model.so_far( ).m_alts, named( m_inputs.m_names, near ) ) };

                if ( !found.m_decided )
                    return sample_without_proof( );

                if ( !found.m_outside )
                    return sample_inside_loops( );

                inputs_t next{ };

                for ( const auto& name : m_inputs.m_names )
                    next.push_back( found.m_outside->at( name ) );

                return queue_uncovered( std::move( next ) );
            }

            [[nodiscard]] e_next sample_without_proof( ) {
                if ( auto found{ sampled( ) } ) {
                    m_search.m_log.debug(
                        "coverage: path conditions could not be bit-blasted; an input that leaves the model was found "
                        "by sampling -> traced next" );

                    queue( { .m_args = *std::move( found ) } );

                    return e_next::trace;
                }

                m_search.m_log.warning(
                    "coverage: path conditions could not be bit-blasted; completeness unknown (no off_path among {} "
                    "sampled inputs)",
                    k_sampling.m_samples );

                return e_next::finish;
            }

            /// @brief every input leads to some alternative. only in a loop there may still be a way that no trace took
            [[nodiscard]] e_next sample_inside_loops( ) {
                const auto& fm{ m_model.so_far( ) };

                if ( !m_is_complete )
                    m_search.m_log.debug(
                        "coverage: the {} entry path condition(s) are proven to cover every input", fm.m_alts.size( ) );

                m_is_complete = true;

                if ( fm.m_loops.empty( ) && fm.m_machines.empty( ) )
                    return e_next::finish;

                if ( auto found{ off_path( ) } ) {
                    m_search.m_log.debug(
                        "body: input ({}) leaves the model (off_path) -> traced next", text_of( *found ) );

                    queue( { .m_args = *std::move( found ) } );

                    return e_next::trace;
                }

                m_search.m_log.debug(
                    "body: no off_path among {} sampled inputs (sampling, not a proof)", k_sampling.m_samples );

                return e_next::finish;
            }

            /// @param next an input that no alternative covers
            [[nodiscard]] e_next queue_uncovered( inputs_t next ) {
                constexpr std::size_t k_max_extra{ 20 };

                const auto& fm{ m_model.so_far( ) };
                auto        is_extra{ false };

                // an unrolled loop has very many paths before the loop that follows it, and they would use up all
                // traces. so with a loop every other input comes from sampling, which also finds ways inside of it
                if ( ( !fm.m_loops.empty( ) || !fm.m_machines.empty( ) ) && ++m_uncovered % 2 == 0 )
                    if ( auto found{ sampled( ) } ) {
                        m_search.m_log.debug(
                            "coverage: not yet proven; an input that leaves the model by sampling is traced first" );

                        next     = *std::move( found );
                        is_extra = ++m_sampled <= k_max_extra;
                    }

                if ( was_left_out( next ) ) {
                    auto other{ sampled( ) };

                    if ( !other ) {
                        m_search.m_log.debug(
                            "coverage: the uncovered input found is one whose call does not finish; no other off_path "
                            "among {} sampled inputs (sampling, not a proof)",
                            k_sampling.m_samples );

                        return e_next::finish;
                    }

                    next = *std::move( other );
                }

                queue( { .m_args = std::move( next ), .m_is_extra = is_extra } );

                return e_next::trace;
            }

            [[nodiscard]] bool was_left_out( const inputs_t& args ) const {
                return std::ranges::contains( m_left_out, args );
            }

            /// @brief an input that leaves the model and whose call comes back, as far as that is known
            [[nodiscard]] std::optional< inputs_t > sampled( ) {
                auto out{ off_path( ) };

                return out && !was_left_out( *out ) ? std::move( out ) : std::nullopt;
            }

            /// @brief an input that leaves the model. finding none is no proof
            [[nodiscard]] std::optional< inputs_t > off_path( ) {
                // the short expressions of LLVM make thousands of runs a lot cheaper. the model itself keeps its own,
                // because the paths of later traces are compared with them
                auto copy{ m_model.so_far( ) };

                if ( m_options.m_llvm )
                    std::ignore = optimize( m_arena, copy, true );

                auto found{ find_off_path(
                    m_arena, copy, m_search.m_traced, m_search.m_merged, m_inputs.m_names, k_sampling,
                    m_search.m_traced.size( ) - 1 ) };

                if ( found )
                    diagnostics::profile::add( diagnostics::profile::e_counter::sampling_finds );

                return found;
            }

            symbolic::c_arena&            m_arena;
            const emulation::c_program&   m_image;
            emulation::c_emulator&        m_emulator;
            const emulation::call_spec_t& m_spec;
            const explore_options_t&      m_options;
            const explored_inputs_t&      m_inputs;
            bool                          m_is_page_constant;

            const std::chrono::steady_clock::time_point m_started{ std::chrono::steady_clock::now( ) };
            const std::uint64_t                         m_work_before{ work( ) };

            search_t        m_search;
            c_growing_model m_model;
            c_coverage      m_coverage;
            bool            m_is_complete{ }; ///< see function_model_t::m_complete

            std::vector< pending_t > m_pending{ };   ///< the last one is next
            std::vector< inputs_t >  m_left_out{ };  ///< their calls do not come back
            std::size_t              m_extra{ };     ///< traces so far that do not count
            std::size_t              m_uncovered{ }; ///< inputs that no alternative covered
            std::size_t              m_sampled{ };   ///< of those, replaced by sampling
        };

    } // namespace

    std::expected< emulation::call_spec_t, std::string > call_spec_of(
        const binary::c_rva rva, const explore_options_t& options ) {
        using emulation::c_emulator;

        emulation::call_spec_t spec{ .m_rva       = rva,
                                     .m_arguments = options.m_call_args,
                                     .m_scratch   = options.m_scratch,
                                     .m_max_steps = options.m_max_steps };

        for ( const auto& name : options.m_inputs ) {
            const auto argument{ arch::k_win64.argument_in( name ) };

            if ( !argument )
                return std::unexpected( std::format( "input register {} does not carry an argument", name ) );

            spec.m_inputs.emplace_back( emulation::argument_slot_t{ *argument } );
        }

        for ( const auto& m : options.m_memory_inputs ) {
            if ( !c_emulator::is_stack_argument( m.m_address ) ) {
                spec.m_inputs.emplace_back( emulation::memory_slot_t{ m.m_address, m.m_size } );
                continue;
            }

            const auto index{ c_emulator::stack_argument( m.m_address ) };

            if ( m.m_address != c_emulator::stack_argument_address( index ) || index >= c_emulator::k_max_arguments )
                return std::unexpected(
                    std::format( "{} on the caller's stack is no argument a call gives", m.m_name ) );

            spec.m_inputs.emplace_back( emulation::argument_slot_t{ index } );
        }

        return spec;
    }

    std::expected< exploration_t, std::string > explore_function(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        emulation::c_emulator&      emulator,
        const binary::c_rva         rva,
        inputs_t                    args,
        const explore_options_t&    options ) {
        if ( args.size( ) != options.m_inputs.size( ) + options.m_memory_inputs.size( ) )
            return std::unexpected( "one value per input register and per memory input is needed" );

        const auto spec{ call_spec_of( rva, options ) };

        if ( !spec )
            return std::unexpected( spec.error( ) );

        const explored_inputs_t inputs{ arena, options };
        const auto              why{ []( failure_t failure ) { return std::move( failure.m_why ); } };
        diagnostics::c_journal  log{ };

        // as constant memory, the page that a pointer argument leads to can be read at any index. that is only right
        // while nothing writes there. a trace that does starts everything again, with the page as each run has seen it
        if ( !options.m_scratch.empty( ) ) {
            replay::set_constant_memory( arena, image, emulation::c_emulator::k_scratch, options.m_scratch );

            auto found{ c_explorer{ arena, image, emulator, *spec, options, inputs, true }.run( args ) };

            if ( found || !found.error( ).m_page_written )
                return std::move( found ).transform_error( why );

            replay::set_constant_memory( arena, image );

            log.debug(
                "a trace writes the page the call sets up, past the input cells: explored again, that page pinned" );
        }

        return c_explorer{ arena, image, emulator, *spec, options, inputs, false, std::move( log ) }
            .run( std::move( args ) )
            .transform_error( why );
    }

} // namespace devmp::devirt::recovery
