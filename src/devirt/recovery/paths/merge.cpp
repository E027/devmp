#include "merge.hpp"

#include <algorithm>
#include <compare>
#include <format>
#include <limits>
#include <memory>
#include <ranges>
#include <set>
#include <span>
#include <string_view>
#include <utility>

#include "arch/calling_convention.hpp"
#include "devirt/recovery/paths/guarded_solver.hpp"
#include "devirt/recovery/paths/merge_state.hpp"
#include "devirt/recovery/paths/merge_trace.hpp"
#include "devirt/replay/walk.hpp"
#include "diagnostics/profile.hpp"
#include "symbolic/expr/value.hpp"
#include "symbolic/expr/value_set.hpp"
#include "symbolic/solver/conditions.hpp"

namespace devmp::devirt::recovery {

    using symbolic::id_t;
    using symbolic::k_none;

    namespace {

        /// values of one pointer. with more it is no jump table but an address made of data
        constexpr std::size_t k_max_targets{ 64 };

        constexpr std::size_t k_max_premises{ 64 };

        /// how often the arms of one decision may be made to meet later
        constexpr std::size_t k_max_delays{ 8 };

        struct trace_step_t {
            std::size_t m_trace{ }; ///< merge_trace_t::m_id
            std::size_t m_step{ };

            [[nodiscard]] auto operator<=>( const trace_step_t& ) const = default;
        };

        /// @brief what a replay takes for granted because its trace did that
        struct assumption_t {
            std::size_t m_step{ };
            id_t        m_condition{ };
        };

        /// @brief a part of a trace, replayed
        struct section_t {
            merge_state_t               m_after{ };
            std::vector< assumption_t > m_assumptions{ };
        };

        /// @brief an assumption that some inputs break
        struct decision_t {
            std::size_t m_step{ };
            id_t        m_taken{ };
            bool        m_undecided{ }; ///< there is no diagram of it, so nothing can be proven about it
        };

        /// @brief one side of a decision
        struct arm_t {
            merge_trace_t* m_trace{ }; ///< a call that takes it
            std::size_t    m_step{ };  ///< of the decision
            std::size_t    m_next{ };  ///< the first point after the decision
            std::size_t    m_meeting{ };
            id_t           m_condition{ };
            id_t           m_guard{ }; ///< the inputs that get to the decision and take this arm
        };

        /// @brief a decision whose arms are being walked
        struct split_t {
            bool  m_undecided{ };
            arm_t m_own{ }; ///< the one that the trace of the walk takes
            arm_t m_other{ };

            std::unique_ptr< merge_trace_t > m_other_trace{ };
            merge_state_t                    m_state{ }; ///< at the decision
            std::optional< machine_point_t > m_point{ }; ///< none if the decision comes before the first point
            std::size_t                      m_delays{ };
            std::set< trace_step_t >         m_settled{ }; ///< c_merger::m_settled when the walk of the arms begins
            std::optional< merge_state_t >   m_own_end{ }; ///< the state at the end of its own arm, once that is walked
        };

        /// @brief a part of a trace, followed for the inputs that a guard admits
        struct walk_t {
            merge_trace_t*           m_trace{ };
            std::size_t              m_at{ };
            std::size_t              m_to{ };
            merge_state_t            m_state{ }; ///< at m_at
            id_t                     m_guard{ };
            std::optional< split_t > m_split{ }; ///< the decision whose arms it waits for
        };

        struct refusal_t {
            std::string m_why{ };
            bool        m_loop{ };

            /// where the arms of a decision meet, if that is behind the end of the walk they are in. both decisions can
            /// be merged if the outer one lets its arms meet no earlier
            std::optional< trace_step_t > m_meets_at{ };
        };

        template < class... Args >
        [[nodiscard]] std::unexpected< refusal_t > refused( const std::format_string< Args... > text, Args&&... args ) {
            return std::unexpected{ refusal_t{ .m_why = std::format( text, std::forward< Args >( args )... ) } };
        }

        [[nodiscard]] std::unexpected< refusal_t > refused_as_loop( const machine_point_t& point ) {
            return std::unexpected{ refusal_t{
                .m_why = std::format(
                    "the decision's machine point ({:#x}, {:#x}, rsp {:#x}) repeats: a loop (not modelled here)",
                    point.m_position.first, point.m_position.second, point.m_rsp ),
                .m_loop = true } };
        }

        using walk_end_t = std::expected< merge_state_t, refusal_t >;

        /// what has to be walked before a walk can go on, if anything
        using next_walk_t = std::expected< std::optional< walk_t >, refusal_t >;

        [[nodiscard]] symbolic::symbols_t symbols_of( const std::vector< merge_input_t >& inputs ) {
            symbolic::symbols_t out{ };

            for ( const auto& in : inputs )
                out.emplace_back( in.m_name, in.m_size );

            return out;
        }

        [[nodiscard]] std::vector< replay::region_t > regions_of( const std::vector< merge_input_t >& inputs ) {
            std::vector< binary::cell_t > cells{ };

            for ( const auto& in : inputs )
                if ( !in.m_gpr )
                    cells.push_back( { in.m_address, in.m_size } );

            return replay::regions_of( std::move( cells ) );
        }

        [[nodiscard]] trace_step_t step_of( const arm_t& arm ) noexcept {
            return { .m_trace = arm.m_trace->m_id, .m_step = arm.m_step };
        }

        [[nodiscard]] walk_t walk_of( const split_t& split, const arm_t& arm ) {
            return { .m_trace = arm.m_trace,
                     .m_at    = arm.m_step,
                     .m_to    = arm.m_meeting,
                     .m_state = split.m_state,
                     .m_guard = arm.m_guard };
        }

        /// @brief the point of the decision if the arms may come by it again. only undecided ones are allowed to
        [[nodiscard]] std::optional< machine_point_t > repeated_point( const split_t& split ) noexcept {
            return split.m_undecided ? split.m_point : std::nullopt;
        }

        class c_merger {
        public:
            c_merger(
                symbolic::c_arena&                  arena,
                const emulation::c_program&         image,
                emulation::c_emulator&              emulator,
                const emulation::call_spec_t&       spec,
                const std::vector< merge_input_t >& inputs,
                const merge_options_t&              options )
                : m_arena{ arena },
                  m_image{ image },
                  m_inputs{ inputs },
                  m_options{ options },
                  m_recorder{ image, emulator, spec, inputs, options },
                  m_solver{ arena, symbols_of( inputs ) },
                  m_regions{ regions_of( inputs ) } {}

            [[nodiscard]] std::expected< merged_t, refusal_t > run( const std::vector< std::uint64_t >& first ) {
                const auto recorded{ record( first ) };

                if ( !recorded )
                    return std::unexpected( recorded.error( ) );

                auto& t{ **recorded };

                if ( m_options.m_head_step )
                    if ( const auto ends{ m_recorder.end_at_head( t, *m_options.m_head_step ) }; !ends )
                        return refused( "{}", ends.error( ) );

                // an arm that takes much longer than the first call runs a loop
                m_max_steps = 4 * t.m_call.m_steps.size( ) + 100'000;

                const auto end{ follow(
                    { .m_trace = &t,
                      .m_to    = t.m_end,
                      .m_state = state_at_entry( m_arena, m_inputs, t ),
                      .m_guard = m_arena.constant( 1, 1 ) } ) };

                if ( !end )
                    return std::unexpected( end.error( ) );

                return result_of( *end, t );
            }

        private:
            /// @param first the first trace
            [[nodiscard]] std::expected< merged_t, refusal_t > result_of(
                const merge_state_t& end, const merge_trace_t& first ) {
                const auto is_kept{ all_premises( ) };
                const auto answer{ [ & ]( const id_t value ) {
                    if ( is_kept == k_none )
                        return value;

                    const auto width{ m_arena.at( value ).m_width };
                    return m_arena.select(
                        is_kept, value,
                        m_arena.symbol( std::string{ symbolic::k_unmodeled_prefix } + "premise", width ) );
                } };

                merged_t out{ .m_result    = answer( end.m_gpr[ arch::k_win64.result( ) ] ),
                              .m_decisions = m_decisions,
                              .m_traces    = m_recorder.recorded( ),
                              .m_sections  = m_sections,
                              .m_premises  = m_premises.size( ) };

                if ( m_recorder.has_head( ) ) {
                    auto head{ head_of( end, first ) };

                    if ( !head )
                        return std::unexpected( std::move( head.error( ) ) );

                    out.m_head = std::move( *head );
                }

                for ( const auto& in : m_inputs ) {
                    if ( in.m_gpr )
                        continue;

                    const auto value{ end.m_memory.load( m_arena, in.m_address, in.m_size ) };

                    if ( value == k_none )
                        return refused( "the memory input {} has no value after the merge", in.m_name );

                    out.m_memory.push_back( answer( value ) );
                }

                return out;
            }

            [[nodiscard]] std::expected< merged_head_t, refusal_t > head_of(
                const merge_state_t& end, const merge_trace_t& first ) {
                if ( !m_premises.empty( ) )
                    return refused(
                        "{} premise(s) (conditions taken as holding) in a walk to a loop head", m_premises.size( ) );

                if ( end.m_at_head == k_none )
                    return refused( "the merged walk did not end at the loop head or the end" );

                merged_head_t out{ .m_reached = end.m_at_head, .m_gpr = end.m_gpr };

                for ( const auto& cell : m_options.m_head_cells ) {
                    auto value{ symbolic::c_value::number( m_arena, 0, cell.m_size ) };

                    for ( std::uint8_t b{ }; b < cell.m_size; ++b ) {
                        const symbolic::c_value byte{ m_arena,
                                                      byte_at( m_arena, { &end, &first }, cell.m_address + b ) };

                        value |= byte.as( cell.m_size ) << b * 8;
                    }

                    out.m_cells.push_back( value.id( ) );
                }

                return out;
            }

            /// @brief that an input breaks none of the premises, k_none if there are none
            [[nodiscard]] id_t all_premises( ) {
                auto out{ k_none };

                for ( const auto premise : m_premises )
                    out = out == k_none ? premise : m_arena.binary( symbolic::e_kind::bit_and, out, premise );

                return out;
            }

            [[nodiscard]] std::expected< std::unique_ptr< merge_trace_t >, refusal_t > record(
                const std::vector< std::uint64_t >& values ) {
                auto trace{ m_recorder.record( values, m_max_steps ) };

                if ( !trace )
                    return refused( "{}", trace.error( ) );

                m_solver.add_recorded( ( *trace )->m_inputs );

                return std::move( *trace );
            }

            template < class... Args >
            void report( const std::format_string< Args... > text, Args&&... args ) const {
                if ( m_options.m_report )
                    m_options.m_report( std::format( text, std::forward< Args >( args )... ) );
            }

            /// @brief the state at the end of @p whole, with every decision on the way merged
            /// @note a decision in an arm has to be merged before the arm goes on. with thousands of them one inside
            ///       another there is no room for nested calls, so the walks wait in a list
            [[nodiscard]] walk_end_t follow( walk_t whole ) {
                std::vector< walk_t >       waiting{ };
                std::optional< walk_end_t > ended{ };

                waiting.push_back( std::move( whole ) );

                while ( !waiting.empty( ) ) {
                    auto next{ go_on( waiting.back( ), std::exchange( ended, std::nullopt ) ) };

                    if ( !next ) {
                        ended = std::unexpected( std::move( next.error( ) ) );

                        waiting.pop_back( );
                    }
                    else if ( !*next ) {
                        ended = std::move( waiting.back( ).m_state );

                        waiting.pop_back( );
                    }
                    else if ( waiting.size( ) > m_options.m_max_depth ) {
                        ended = refused( "over {} decisions one inside another", m_options.m_max_depth );
                    }
                    else {
                        waiting.push_back( std::move( **next ) );
                    }
                }

                return std::move( *ended );
            }

            /// @brief follows @p walk to its end or to the next decision, whose first arm is returned
            /// @param arm_end how the arm ended that @p walk waited for
            [[nodiscard]] next_walk_t go_on( walk_t& walk, std::optional< walk_end_t > arm_end ) {
                if ( arm_end )
                    if ( auto next{ after_arm( walk, std::move( *arm_end ) ) }; !next || *next )
                        return next;

                while ( walk.m_at < walk.m_to ) {
                    auto section{ replayed( *walk.m_trace, walk.m_at, walk.m_to, walk.m_state ) };

                    if ( !section )
                        return std::unexpected( std::move( section.error( ) ) );

                    const auto decision{ first_decision( walk, section->m_assumptions ) };

                    if ( !decision )
                        return std::unexpected( decision.error( ) );

                    if ( !*decision ) {
                        walk.m_state = std::move( section->m_after );
                        walk.m_at    = walk.m_to;
                        break;
                    }

                    auto split{ split_at( walk, **decision ) };

                    if ( !split )
                        return std::unexpected( std::move( split.error( ) ) );

                    if ( *split ) {
                        walk.m_split = std::move( *split );
                        return walk_arms( walk );
                    }

                    // the condition is taken for granted now, so the next replay gets further
                }

                if ( m_recorder.has_head( ) && walk.m_to == walk.m_trace->m_end && walk.m_state.m_at_head == k_none )
                    walk.m_state.m_at_head = m_arena.constant( walk.m_trace->m_gets_to_head ? 1 : 0, 1 );

                return std::nullopt;
            }

            /// @brief the steps [ @p from, @p to ) from @p state on, each one compared with the trace
            [[nodiscard]] std::expected< section_t, refusal_t > replayed(
                const merge_trace_t& t, const std::size_t from, const std::size_t to, const merge_state_t& state ) {
                ++m_sections;

                const auto&                steps{ t.m_call.m_steps };
                std::vector< id_t >        conditions{ };
                std::vector< std::size_t > at{ };
                replay::pinned_seed_t      seed{ };

                seed.m_trace            = emulation::c_steps_view{ steps }.subspan( from, to - from );
                seed.m_next_after       = to < steps.size( ) ? std::optional{ steps.address( to ) } : std::nullopt;
                seed.m_accesses         = t.m_call.m_accesses;
                seed.m_trace_base       = from;
                seed.m_initial          = state.m_gpr;
                seed.m_entry_rsp        = steps[ from ].rsp( );
                seed.m_initial_cells    = &state.m_memory;
                seed.m_initial_flags    = state.m_flags;
                seed.m_memory           = &t.m_first_reads;
                seed.m_path_constraints = &conditions;
                seed.m_path_steps       = &at;
                seed.m_verify           = true;
                seed.m_verify_bind      = t.m_inputs;
                seed.m_max_steps        = static_cast< std::uint32_t >( to - from ) + 16;
                seed.m_regions          = m_regions;
                seed.m_page_in_cells    = m_options.m_page_in_cells;

                auto walked{ replay::walk( m_arena, m_image, seed ) };

                report(
                    "  steps [{}, {}): {} replayed, {} assumption(s), {} bytes of memory", from, to, walked.m_steps,
                    conditions.size( ), walked.m_cells.cells( ).size( ) );

                if ( const auto& verified{ walked.m_verification }; !verified.clean( ) )
                    return refused(
                        "a section [{}, {}) does not replay its trace: {}", from, to,
                        verified.m_first.empty( ) ? "" : verified.m_first.front( ) );

                if ( !walked.m_complete )
                    return refused(
                        "a section [{}, {}) ended at step {}: not decoded", from, to, from + walked.m_steps );

                section_t out{ .m_after = { .m_gpr    = walked.m_gpr,
                                            .m_flags  = walked.m_flags,
                                            .m_memory = std::move( walked.m_cells ) } };

                for ( const auto& [ step, condition ] : std::views::zip( at, conditions ) )
                    out.m_assumptions.push_back( { .m_step = step, .m_condition = condition } );

                return out;
            }

            [[nodiscard]] std::expected< std::optional< decision_t >, refusal_t > first_decision(
                const walk_t& walk, const std::span< const assumption_t > assumptions ) {
                const auto conditions{ assumptions
                                       | std::views::transform( &assumption_t::m_condition )
                                       | std::ranges::to< std::vector >( ) };
                const auto implied{ m_solver.implied_prefix( walk.m_guard, conditions ) };

                std::optional< decision_t > out{ };

                for ( const auto& [ step, condition ] : assumptions.subspan( implied ) ) {
                    if ( out && step != out->m_step )
                        break;

                    const auto holds{ m_settled.contains( { walk.m_trace->m_id, step } )
                                          ? std::optional{ true }
                                          : m_solver.implied( walk.m_guard, condition ) };

                    if ( holds ? *holds : m_solver.holds_by_its_top( condition ) )
                        continue;
                    if ( out )
                        return refused( "two decisions at step {}", step );

                    out = decision_t{ .m_step = step, .m_taken = condition, .m_undecided = !holds };
                }

                return out;
            }

            /// @brief the two arms of @p decision, up to where they meet. none if it is taken for granted instead
            [[nodiscard]] std::expected< std::optional< split_t >, refusal_t > split_at(
                const walk_t& walk, const decision_t& decision ) {
                if ( ++m_decisions > m_options.m_max_decisions )
                    return refused( "more than {} decisions", m_options.m_max_decisions );

                split_t split{ .m_undecided = decision.m_undecided,
                               .m_own       = { .m_trace     = walk.m_trace,
                                                .m_step      = decision.m_step,
                                                .m_condition = decision.m_taken } };

                const auto has_arms{ find_other_condition( walk, split )
                                         .and_then( [ & ] { return find_state( walk, split ); } )
                                         .and_then( [ & ] { return check_loop( split ); } ) };

                if ( !has_arms )
                    return std::unexpected( has_arms.error( ) );

                const auto input{ other_input( walk, split ) };

                if ( !input ) {
                    if ( split.m_undecided && take_as_premise( walk, split.m_own, "no input found against it" ) )
                        return std::nullopt;

                    return refused(
                        "no input takes the other arm at step {}{}", split.m_own.m_step,
                        split.m_undecided ? " (none found by sampling, the condition cannot be bit-blasted)" : "" );
                }

                auto recorded{ record( *input ) };

                if ( !recorded )
                    return std::unexpected( std::move( recorded.error( ) ) );

                split.m_other_trace   = std::move( *recorded );
                split.m_other.m_trace = split.m_other_trace.get( );

                if ( split.m_undecided )
                    note_arms( split );

                const auto meets{
                    find_in_other( walk, split ).and_then( [ & ] { return find_meeting( walk, split ); } ) };

                if ( !meets )
                    return std::unexpected( meets.error( ) );

                split.m_own.m_guard   = symbolic::both( m_arena, walk.m_guard, split.m_own.m_condition );
                split.m_other.m_guard = symbolic::both( m_arena, walk.m_guard, split.m_other.m_condition );

                report(
                    "  decision{} at step {}: step {} of the other trace, they meet at {} / {}",
                    split.m_undecided ? " (undecided)" : "", split.m_own.m_step, split.m_other.m_step,
                    split.m_own.m_meeting, split.m_other.m_meeting );

                if ( split.m_undecided )
                    m_settled.insert( { step_of( split.m_own ), step_of( split.m_other ) } );

                split.m_settled = m_settled;

                return split;
            }

            /// @brief finds out which inputs take the other arm. a pointer whose values cannot be listed makes the
            ///        decision an undecided one
            [[nodiscard]] std::expected< void, refusal_t > find_other_condition( const walk_t& walk, split_t& split ) {
                const auto taken{ split.m_own.m_condition };
                const auto step{ split.m_own.m_step };
                const auto pointer{ symbolic::fact_of( m_arena, taken ) };

                std::optional< std::vector< std::uint64_t > > values{ };

                if ( pointer && !split.m_undecided ) {
                    values = m_solver.values_of( walk.m_guard, pointer->m_id, k_max_targets + 1 );

                    split.m_undecided = !values;
                }

                // one trace stands for all inputs of the other arm then, so there must not be a third value
                if ( pointer && split.m_undecided && !symbolic::value_set( m_arena, pointer->m_id, 2 ) )
                    return refused(
                        "the assumption at step {} cannot be bit-blasted, and its pointer may take more than two "
                        "values",
                        step );

                if ( !pointer || !values ) {
                    split.m_other.m_condition = symbolic::negation( m_arena, taken );
                    return { };
                }

                if ( values->size( ) < 2 )
                    return refused( "the pointer at step {} takes 1 value", step );

                // with more than two, the other arm is all the rest. its trace takes one of them, so the same step will
                // be a decision between that one and those left
                const auto is_pair{ values->size( ) == 2 };
                auto       value{ pointer->m_value };

                if ( is_pair )
                    value = values->front( ) == value ? values->back( ) : values->front( );

                split.m_other.m_condition = m_arena.compare(
                    is_pair ? symbolic::e_kind::cmp_eq : symbolic::e_kind::cmp_ne, pointer->m_id,
                    m_arena.constant( value, m_arena.at( pointer->m_id ).m_width ) );

                return { };
            }

            [[nodiscard]] std::expected< void, refusal_t > find_state( const walk_t& walk, split_t& split ) {
                if ( split.m_own.m_step <= walk.m_at ) {
                    split.m_state = walk.m_state;
                    return { };
                }

                auto before{ replayed( *walk.m_trace, walk.m_at, split.m_own.m_step, walk.m_state ) };

                if ( !before )
                    return std::unexpected( std::move( before.error( ) ) );

                split.m_state = std::move( before->m_after );

                return { };
            }

            /// @brief refuses a decision that the trace comes by more than once, before anything is solved or recorded
            ///        for it
            [[nodiscard]] static std::expected< void, refusal_t > check_loop( const split_t& split ) {
                const auto& t{ *split.m_own.m_trace };
                const auto  at{ t.point_at( split.m_own.m_step ) };

                if ( split.m_undecided || !at || t.count( t.m_points[ *at ].m_point ) == 1 )
                    return { };

                return refused_as_loop( t.m_points[ *at ].m_point );
            }

            [[nodiscard]] std::optional< std::vector< std::uint64_t > > other_input(
                const walk_t& walk, const split_t& split ) {
                const auto condition{ split.m_other.m_condition };
                auto input{ split.m_undecided ? input_by_trying( walk, condition )
                                              : m_solver.solve( walk.m_guard, condition, walk.m_trace->m_inputs ) };

                return input.transform( [ this ]( const symbolic::bindings_t& found ) {
                    return m_inputs
                         | std::views::transform( [ & ]( const merge_input_t& in ) { return found.at( in.m_name ); } )
                         | std::ranges::to< std::vector >( );
                } );
            }

            [[nodiscard]] std::optional< symbolic::bindings_t > input_by_trying(
                const walk_t& walk, const id_t condition ) {
                // best one that took the same arms of the undecided decisions so far: its trace comes by the decision
                // as often as this one, others may run apart from here to the end
                const auto alike{ symbolic::both( m_arena, walk.m_guard, undecided_arms( *walk.m_trace ) ) };

                if ( auto found{ m_solver.solve_by_trying( alike, condition ) } )
                    return found;

                return m_solver.solve_by_trying( walk.m_guard, condition );
            }

            [[nodiscard]] id_t undecided_arms( const merge_trace_t& t ) {
                return t.m_undecided == k_none ? m_arena.constant( 1, 1 ) : t.m_undecided;
            }

            void note_arms( const split_t& split ) {
                const auto before{ undecided_arms( *split.m_own.m_trace ) };

                for ( const auto* const arm : { &split.m_other, &split.m_own } )
                    arm->m_trace->m_undecided = symbolic::both( m_arena, before, arm->m_condition );
            }

            /// @brief takes the condition of @p arm for granted: there is no answer for an input of @p walk that breaks
            ///        it. false if that was done too often
            [[nodiscard]] bool take_as_premise( const walk_t& walk, const arm_t& arm, const std::string_view why ) {
                if ( m_premises.size( ) >= k_max_premises )
                    return false;

                --m_decisions;

                report( "  premise at step {}: {}", arm.m_step, why );

                m_settled.insert( step_of( arm ) );
                m_premises.push_back( m_arena.binary(
                    symbolic::e_kind::bit_or, symbolic::negation( m_arena, walk.m_guard ),
                    m_arena.extract( arm.m_condition, 1 ) ) );

                return true;
            }

            /// @brief finds the step at which the other trace comes to the decision
            [[nodiscard]] std::expected< void, refusal_t > find_in_other( const walk_t& walk, split_t& split ) {
                const auto& t{ *split.m_own.m_trace };
                const auto& u{ *split.m_other.m_trace };

                if ( const auto at{ t.point_at( split.m_own.m_step ) } ) {
                    if ( auto found{ find_same_pass( walk, split, *at ) }; !found )
                        return found;
                }
                else if ( m_recorder.has_head( ) ) {
                    split.m_other.m_step = split.m_own.m_step; // no trace has gone its own way yet
                }
                else {
                    return refused( "the decision at step {} comes before the first position", split.m_own.m_step );
                }

                if ( split.m_other.m_step >= u.m_call.m_steps.size( )
                     || u.m_call.m_steps.address( split.m_other.m_step )
                            != t.m_call.m_steps.address( split.m_own.m_step ) )
                    return refused(
                        "the decision at step {} is a different instruction in the other trace", split.m_own.m_step );

                return { };
            }

            /// @param at the point of the decision in the trace of @p walk
            [[nodiscard]] std::expected< void, refusal_t > find_same_pass(
                const walk_t& walk, split_t& split, std::size_t at ) {
                const auto& t{ *split.m_own.m_trace };
                const auto& u{ *split.m_other.m_trace };

                if ( !split.m_undecided && u.count( t.m_points[ at ].m_point ) == 0 ) {
                    const auto common{ move_to_common( walk, split, at ) };

                    if ( !common )
                        return std::unexpected( common.error( ) );

                    at = *common;
                }

                const auto& point{ t.m_points[ at ].m_point };

                if ( !split.m_undecided && ( t.count( point ) != 1 || u.count( point ) != 1 ) )
                    return refused_as_loop( point );

                // an undecided one may be in code that runs a fixed number of times. should the wrong pass be taken,
                // the arm will not replay
                auto passes{
                    std::ranges::count( std::span{ t.m_points }.first( at ), point, &passed_point_t::m_point ) };
                std::size_t same{ };

                while ( same < u.m_points.size( ) && ( u.m_points[ same ].m_point != point || passes-- != 0 ) )
                    ++same;

                if ( same == u.m_points.size( ) )
                    return refused( "the other trace does not reach the decision at step {}", split.m_own.m_step );

                split.m_point        = point;
                split.m_own.m_next   = at + 1;
                split.m_other.m_next = same + 1;
                split.m_other.m_step = u.m_points[ same ].m_step + ( split.m_own.m_step - t.m_points[ at ].m_step );

                return { };
            }

            /// @brief moves the decision back to the last point that both traces pass once
            /// @note traces can part without an assumption that shows it: the bytecode of two cases of a switch looks
            ///       like two entries of one table
            [[nodiscard]] std::expected< std::size_t, refusal_t > move_to_common(
                const walk_t& walk, split_t& split, const std::size_t at ) {
                const auto& t{ *split.m_own.m_trace };
                const auto& u{ *split.m_other.m_trace };
                const auto  is_common{ [ & ]( const std::size_t i ) {
                    const auto& point{ t.m_points[ i ].m_point };
                    return t.count( point ) == 1 && u.count( point ) == 1;
                } };

                auto common{ at };

                while ( common != 0 && !is_common( common ) )
                    --common;

                // an enclosing decision may have been taken after that point
                const auto step{ std::max( walk.m_at, t.m_points[ common ].m_step ) };

                if ( common == at
                     || step >= t.m_points[ common + 1 ].m_step
                     || u.count( t.m_points[ common ].m_point ) != 1 )
                    return refused(
                        "the other trace does not reach the decision at step {}, and no point before it is common",
                        split.m_own.m_step );

                split.m_own.m_step = step;

                return find_state( walk, split ).transform( [ common ] { return common; } );
            }

            [[nodiscard]] std::expected< void, refusal_t > find_meeting( const walk_t& walk, split_t& split ) const {
                const auto at{ meeting_of(
                    { split.m_own.m_trace, split.m_own.m_next }, { split.m_other.m_trace, split.m_other.m_next },
                    repeated_point( split ), m_options.m_window ) };

                split.m_own.m_meeting   = at.m_first;
                split.m_other.m_meeting = at.m_second;

                return check_meeting( walk, split );
            }

            /// @brief lets the arms of @p split meet no earlier than in @p step, which belongs to one of them
            [[nodiscard]] std::expected< void, refusal_t > meet_later(
                const walk_t& walk, split_t& split, const trace_step_t& step ) const {
                const auto is_own{ step.m_trace == split.m_own.m_trace->m_id };
                auto&      x{ is_own ? split.m_own : split.m_other };
                auto&      y{ is_own ? split.m_other : split.m_own };
                const auto at{ meeting_of(
                    { x.m_trace, x.m_next }, { y.m_trace, y.m_next }, repeated_point( split ), m_options.m_window,
                    step.m_step ) };

                x.m_meeting = at.m_first;
                y.m_meeting = at.m_second;

                report(
                    "  decision at step {}: one in its arms meets later, so they meet at {} / {} now",
                    split.m_own.m_step, split.m_own.m_meeting, split.m_other.m_meeting );

                return check_meeting( walk, split );
            }

            [[nodiscard]] static std::expected< void, refusal_t > check_meeting(
                const walk_t& walk, const split_t& split ) {
                if ( split.m_own.m_meeting <= walk.m_to )
                    return { };

                return std::unexpected{
                    refusal_t{ .m_why = std::format(
                                   "the arms of the decision at step {} meet after the enclosing arm ends",
                                   split.m_own.m_step ),
                               .m_meets_at = trace_step_t{ walk.m_trace->m_id, split.m_own.m_meeting } } };
            }

            /// @brief the first arm of the decision that @p walk is at. the second one follows in after_arm( )
            [[nodiscard]] next_walk_t walk_arms( walk_t& walk ) {
                auto& split{ *walk.m_split };

                if ( const auto repeated{ repeated_point( split ) } ) {
                    const auto& point{ *repeated };
                    const auto  passes{ [ & ]( const arm_t& arm ) {
                        return arm.m_trace->count_between( point, arm.m_step, arm.m_meeting );
                    } };

                    // a choice between the states of two different rounds would be wrong
                    if ( passes( split.m_own ) != passes( split.m_other ) )
                        return refused(
                            "the arms of the decision at step {} meet at different passes of its point: a loop (not "
                            "modelled here)",
                            split.m_own.m_step );
                }

                split.m_own_end.reset( );

                m_settled = split.m_settled;

                return walk_of( split, split.m_own );
            }

            [[nodiscard]] next_walk_t after_arm( walk_t& walk, walk_end_t end ) {
                auto& split{ *walk.m_split };

                if ( !end )
                    return after_refusal( walk, std::move( end.error( ) ) );

                if ( !split.m_own_end ) {
                    split.m_own_end = std::move( *end );
                    return walk_of( split, split.m_other );
                }

                if ( const auto joins{ join( walk, *split.m_own_end, *end ) }; !joins )
                    return std::unexpected( joins.error( ) );

                walk.m_split.reset( );

                return std::nullopt;
            }

            [[nodiscard]] next_walk_t after_refusal( walk_t& walk, refusal_t why ) {
                auto& split{ *walk.m_split };

                const auto is_ours{ [ & ]( const trace_step_t& step ) {
                    return step.m_trace == split.m_own.m_trace->m_id || step.m_trace == split.m_other.m_trace->m_id;
                } };

                // several checks that jump to one label: the arms of the later ones meet at it, and those of the first
                // have met before
                if ( why.m_meets_at && is_ours( *why.m_meets_at ) && split.m_delays != k_max_delays ) {
                    ++split.m_delays;

                    if ( const auto meets{ meet_later( walk, split, *why.m_meets_at ) }; !meets )
                        return std::unexpected( meets.error( ) );

                    return walk_arms( walk );
                }

                // what was settled inside of the arms does not count, or the next walk would take it for granted
                // without a choice or a premise
                m_settled = split.m_settled;

                // the other trace of an undecided one may run apart: its input was only found by trying
                if ( !split.m_undecided || !take_as_premise( walk, split.m_own, "the arms do not replay" ) )
                    return std::unexpected( std::move( why ) );

                walk.m_split.reset( );

                return std::nullopt;
            }

            /// @brief lets @p walk go on where the arms of its decision meet
            [[nodiscard]] std::expected< void, refusal_t > join(
                walk_t& walk, const merge_state_t& own_end, const merge_state_t& other_end ) {
                const auto& split{ *walk.m_split };
                const auto  taken{ split.m_own.m_condition };
                const auto  condition{
                    symbolic::solver::simple_condition_of_choices( m_arena, m_solver.symbols( ), taken )
                        .value_or( taken ) };
                const followed_t own{ &own_end, split.m_own.m_trace };
                const followed_t other{ &other_end, split.m_other.m_trace };

                if ( m_options.m_report )
                    report_differences( m_arena, own, other, [ this ]( const std::string& line ) {
                        report( "  {}", line );
                    } );

                walk.m_state = joined( m_arena, condition, own, other );
                walk.m_at    = split.m_own.m_meeting;

                // the same in both traces, or it would not be the same point
                if ( const auto& steps{ walk.m_trace->m_call.m_steps }; walk.m_at < steps.size( ) )
                    walk.m_state.m_gpr[ arch::k_rsp ] = m_arena.constant( steps.gpr( walk.m_at, arch::k_rsp ), 8 );

                // at the end of the call there is no later step that would show a mistake
                for ( const auto* const arm : { &split.m_own, &split.m_other } )
                    if ( const auto wrong{
                             mismatch( m_arena, m_inputs, { &walk.m_state, arm->m_trace }, arm->m_meeting ) } )
                        return refused( "{}", *wrong );

                report(
                    "decision {} at step {}: the arms are joined at {} / {}, {} section(s) so far", m_decisions,
                    split.m_own.m_step, split.m_own.m_meeting, split.m_other.m_meeting, m_sections );

                return { };
            }

            symbolic::c_arena&                  m_arena;
            const emulation::c_program&         m_image;
            const std::vector< merge_input_t >& m_inputs;
            const merge_options_t&              m_options;
            c_merge_recorder                    m_recorder;
            c_guarded_solver                    m_solver;
            std::vector< replay::region_t >     m_regions{ }; ///< the memory inputs, joined to buffers

            std::uint64_t m_max_steps{ std::numeric_limits< std::uint64_t >::max( ) }; ///< of the next trace
            std::size_t   m_decisions{ };
            std::size_t   m_sections{ };

            std::vector< id_t > m_premises{ };

            /// undecided assumptions that a choice or a premise takes care of already. in the arms they just hold
            std::set< trace_step_t > m_settled{ };
        };

    } // namespace

    std::expected< merged_t, merge_refusal_t > merge_decisions(
        symbolic::c_arena&                  arena,
        const emulation::c_program&         image,
        emulation::c_emulator&              emulator,
        const emulation::call_spec_t&       spec,
        const std::vector< merge_input_t >& inputs,
        const std::vector< std::uint64_t >& first,
        const merge_options_t&              options ) {
        const diagnostics::profile::c_scope scope{ diagnostics::profile::e_stage::merge };

        return c_merger{ arena, image, emulator, spec, inputs, options }.run( first ).transform_error(
            []( refusal_t why ) { return merge_refusal_t{ .m_why = std::move( why.m_why ), .m_loop = why.m_loop }; } );
    }

} // namespace devmp::devirt::recovery
