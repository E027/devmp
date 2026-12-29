#include "growing_model.hpp"

#include <algorithm>
#include <format>
#include <functional>
#include <ranges>
#include <span>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/loops/pool.hpp"
#include "devirt/recovery/loops/transitions.hpp"
#include "devirt/recovery/loops/unify.hpp"
#include "devirt/recovery/paths/missing_inputs.hpp"
#include "devirt/recovery/simplify.hpp"
#include "symbolic/expr/fold.hpp"
#include "symbolic/solver/bit_blaster.hpp"
#include "symbolic/solver/comparison.hpp"

namespace devmp::devirt::recovery {

    using model::function_model_t;
    using model::path_alt_t;

    namespace {

        [[nodiscard]] std::vector< merge_input_t > merge_inputs_of( const explored_inputs_t& inputs ) {
            std::vector< merge_input_t > out{ };

            out.reserve( inputs.m_registers.size( ) + inputs.m_memory.size( ) );

            for ( const auto& name : inputs.m_registers )
                out.push_back( { .m_name = name, .m_size = 8, .m_gpr = arch::gpr_named( name ) } );

            for ( const auto& m : inputs.m_memory )
                out.push_back( { .m_name = m.m_name, .m_size = m.m_size, .m_address = m.m_address } );

            return out;
        }

        [[nodiscard]] bool is_constant( const symbolic::c_arena& arena, const symbolic::id_t e ) {
            return arena.at( e ).m_kind == symbolic::e_kind::constant;
        }

    } // namespace

    explored_inputs_t::explored_inputs_t( symbolic::c_arena& arena, const explore_options_t& options )
        : m_registers{ options.m_inputs },
          m_memory{ options.m_memory_inputs } {
        for ( const auto& name : m_registers )
            m_symbols.emplace_back( name, std::uint8_t{ 8 } );

        for ( const auto& m : m_memory ) {
            m_symbols.emplace_back( m.m_name, m.m_size );
            m_cells.push_back( m.cell( ) );

            m_overlay[ m.m_address ] = arena.symbol( m.m_name, m.m_size );
        }

        for ( const auto& s : m_symbols )
            m_names.push_back( s.m_name );

        m_regions = replay::regions_of( m_cells );

        for ( auto& r : m_regions )
            r.m_whole = options.m_whole_buffers;
    }

    symbolic::bindings_t explored_inputs_t::memory_of( const inputs_t& values ) const {
        symbolic::bindings_t out{ };

        for ( const auto& [ m, value ] : std::views::zip( m_memory, values | std::views::drop( m_registers.size( ) ) ) )
            out[ m.m_name ] = value & symbolic::width_mask( m.m_size );

        return out;
    }

    c_growing_model::c_growing_model(
        symbolic::c_arena&            arena,
        const emulation::c_program&   image,
        emulation::c_emulator&        emulator,
        const emulation::call_spec_t& spec,
        const explore_options_t&      options,
        const explored_inputs_t&      inputs,
        search_t&                     search )
        : m_arena{ arena },
          m_image{ image },
          m_emulator{ emulator },
          m_spec{ spec },
          m_options{ options },
          m_inputs{ inputs },
          m_search{ search },
          m_fm{ .m_outputs = inputs.m_memory } {}

    std::expected< bool, std::string > c_growing_model::add( const explored_trace_t& t ) {
        const auto options{ loop_options_of( t.m_args ) };
        auto       loop{ known_loop( t, options ) };
        const auto is_unknown{ !loop && loop.error( ).m_kind == e_loop_refusal::no_loop };

        if ( is_unknown )
            loop = recover_loop_model( m_arena, m_image, *t.m_run, options );

        const auto                         is_new{ is_unknown && loop };
        std::expected< void, std::string > added{ };

        if ( loop )
            add_loop( t, *std::move( loop ) );
        else if ( loop.error( ).m_kind == e_loop_refusal::no_loop )
            added = add_straight( t );
        else
            added = add_loops( t, options, loop.error( ).m_why );

        if ( added )
            added = check( t );

        if ( !added )
            return std::unexpected( std::move( added.error( ) ) );

        note_side_effects( t );

        return is_new;
    }

    std::vector< inputs_t > c_growing_model::take_straight_paths( ) {
        std::vector< inputs_t > out{ };

        for ( auto alt{ m_fm.m_alts.end( ) }; alt != m_fm.m_alts.begin( ); ) {
            --alt;

            // one whose condition always holds was merged over all inputs, so there is no loop on any of its paths
            if ( !alt->is_straight( )
                 || is_constant( m_arena, alt->m_path )
                 || std::ranges::contains( m_taken, alt->m_args ) )
                continue;

            m_taken.push_back( alt->m_args );
            out.push_back( alt->m_args );

            alt = m_fm.m_alts.erase( alt );
        }

        return out;
    }

    function_model_t c_growing_model::finish( const bool complete ) {
        auto& log{ m_search.m_log };

        m_fm.m_complete = complete;

        if ( const auto joined{ join_loop_alternatives( m_arena, m_fm ) }; joined != 0 )
            log.debug(
                "{} alternative(s) joined into another that runs the same loop: the decision before the loop chooses "
                "its starting state -> {} alternative(s), {} loop(s)",
                joined, m_fm.m_alts.size( ), m_fm.m_loops.size( ) );

        make_readable( m_arena, m_fm, m_readable_work );

        log.debug( "conditions made readable: {} million operations", m_readable_work / 1'000'000 );

        unify( );

        if ( m_options.m_on_built )
            m_options.m_on_built( m_fm );

        split_by_cases( m_arena, m_fm, log );

        if ( m_options.m_llvm )
            if ( auto line{ optimize( m_arena, m_fm, false ) }; !line.empty( ) )
                log.add( diagnostics::e_level::debug, std::move( line ) );

        if ( m_options.m_synthesize )
            shorten( m_arena, m_fm, m_inputs.m_symbols, log );

        return std::move( m_fm );
    }

    loop_options_t c_growing_model::loop_options_of( const inputs_t& args ) const {
        return { .m_inputs          = m_inputs.m_registers,
                 .m_symbolic_memory = m_inputs.overlay( ),
                 .m_memory_bind     = m_inputs.memory_of( args ),
                 .m_regions         = m_inputs.m_regions,
                 .m_outputs         = m_inputs.m_cells };
    }

    symbolic::id_t c_growing_model::readable( const symbolic::id_t condition ) {
        return c_readable{ m_arena, m_inputs.m_symbols, m_readable_work }.of( condition );
    }

    std::vector< symbolic::id_t > c_growing_model::folded( std::vector< symbolic::id_t > values ) {
        for ( auto& e : values )
            e = symbolic::fold_bitwise( m_arena, e );

        return values;
    }

    std::expected< found_loop_t, loop_refusal_t > c_growing_model::known_loop(
        const explored_trace_t& t, const loop_options_t& options ) {
        for ( const auto& known : m_fm.m_loops ) {
            auto loop{ recover_loop_model( m_arena, m_image, *t.m_run, options, &known ) };

            if ( loop || loop.error( ).m_kind != e_loop_refusal::no_loop )
                return loop;
        }

        return std::unexpected{ loop_refusal_t{ .m_kind = e_loop_refusal::no_loop } };
    }

    void c_growing_model::add_loop( const explored_trace_t& t, found_loop_t found ) {
        auto  before{ merge_before( t, found ) };
        auto& loop{ found.m_model };

        m_fm.m_alts.push_back(
            { .m_args = t.m_args, .m_path = readable( loop.m_entry_path ), .m_loop = m_fm.m_loops.size( ) } );

        if ( before )
            m_fm.m_alts.push_back( *std::move( before ) );

        m_search.m_log.debug(
            "trace ({}): loop, {} iterations, {} body path(s), {} exit(s){}", text_of( t.m_args ), found.iterations( ),
            loop.m_paths.size( ), loop.m_exits.size( ),
            found.no_path_repeats( )
                ? "; NO body path repeated: this loop model replays the trace, it does not generalize it"
                : "" );
        m_fm.m_loops.push_back( std::move( loop ) );

        if ( const auto pooled{ pool_last_loop( m_arena, m_fm, m_search.m_log ) }; pooled > 1 )
            m_search.m_log.debug(
                "  same loop as {} earlier trace(s): body paths and exits pooled -> {} body path(s), {} exit(s)",
                pooled - 1, m_fm.m_loops.back( ).m_paths.size( ), m_fm.m_loops.back( ).m_exits.size( ) );
    }

    std::expected< void, std::string > c_growing_model::add_loops(
        const explored_trace_t& t, const loop_options_t& options, const std::string& not_one ) {
        // only machines with the same layout can be pooled, so the first one is the pattern for all
        const auto* const known{ m_fm.m_machines.empty( ) ? nullptr : &m_fm.m_machines.front( ) };

        auto machine{ recover_machine_model( m_arena, m_image, *t.m_run, options, known ) };

        if ( machine ) {
            add_machine( t, *std::move( machine ) );
            return { };
        }

        if ( !t.m_again )
            return std::unexpected(
                std::format(
                    "trace ({}): {}; as cut points: {}", text_of( t.m_args ), not_one, machine.error( ).m_why ) );

        m_search.m_log.debug(
            "trace ({}): traced again, not the known loop ({}); a straight-line path again", text_of( t.m_args ),
            not_one );

        return add_straight( t );
    }

    void c_growing_model::add_machine( const explored_trace_t& t, model::machine_model_t machine ) {
        m_fm.m_alts.push_back(
            { .m_args = t.m_args, .m_path = readable( machine.m_entry_path ), .m_machine = m_fm.m_machines.size( ) } );
        m_search.m_log.debug(
            "trace ({}): {} loop heads as cut points, {} transition(s), {} exit(s), {} transition(s) in the trace",
            text_of( t.m_args ), machine.m_cuts.size( ), machine.m_transitions.size( ), machine.m_exits.size( ),
            machine.m_steps );
        m_fm.m_machines.push_back( std::move( machine ) );

        if ( !same_layout( m_fm.m_machines.back( ), m_fm.m_machines.front( ) ) ) {
            if ( const auto done{ lay_out_alike( *t.m_run ) } )
                m_search.m_log.debug(
                    "  {} earlier machine(s) rebuilt in a wider layout ({} cut points)", m_fm.m_machines.size( ) - 1,
                    m_fm.m_machines.back( ).m_cuts.size( ) );
            else
                m_search.m_log.debug( "  not rebuilt in this trace's layout: {}", done.error( ) );
        }

        pool_with_last( );
    }

    std::expected< void, std::string > c_growing_model::lay_out_alike( const emulation::call_result_t& newest ) {
        constexpr std::size_t k_max_rounds{ 6 };
        auto                  layout{ m_fm.m_machines.back( ) };

        for ( std::size_t round{ }; round < k_max_rounds; ++round ) {
            auto built{ built_like( layout, newest ) };

            if ( !built )
                return std::unexpected( std::move( built.error( ) ) );

            if ( !same_layout( built->back( ), layout ) ) {
                layout = std::move( built->back( ) );
                continue;
            }

            // a cut point that is met earlier now also changes what leads to the machine
            for ( auto& alt : m_fm.m_alts )
                if ( alt.m_machine )
                    alt.m_path = readable( ( *built )[ *alt.m_machine ].m_entry_path );

            m_fm.m_machines = *std::move( built );

            return { };
        }

        return std::unexpected( std::format( "the layout still widened after {} rounds", k_max_rounds ) );
    }

    std::expected< std::vector< model::machine_model_t >, std::string > c_growing_model::built_like(
        const model::machine_model_t& layout, const emulation::call_result_t& newest ) {
        std::vector< model::machine_model_t > out{ };

        // they are in the order of their machines
        for ( const auto& alt : m_fm.m_alts ) {
            if ( !alt.m_machine )
                continue;

            const auto index{ *alt.m_machine };
            const auto is_newest{ index + 1 == m_fm.m_machines.size( ) };

            // the model keeps the inputs of a trace, but not the trace
            const auto again{ is_newest ? emulation::c_emulator::partial_t{ }
                                        : emulation::call( m_emulator, m_spec, alt.m_args ) };

            if ( !again.m_error.empty( ) )
                return std::unexpected( std::format( "machine {}: traced again, the call did not complete", index ) );

            auto machine{ recover_machine_model(
                m_arena, m_image, is_newest ? newest : again.m_result, loop_options_of( alt.m_args ), &layout ) };

            if ( !machine )
                return std::unexpected( std::format( "machine {}: {}", index, machine.error( ).m_why ) );

            out.push_back( *std::move( machine ) );

            if ( !same_layout( out.back( ), layout ) )
                break;
        }

        return out;
    }

    void c_growing_model::pool_with_last( ) {
        const auto&                            last{ m_fm.m_machines.back( ) };
        std::vector< model::machine_model_t* > alike{ };

        for ( auto& machine : m_fm.m_machines )
            if ( same_layout( machine, last ) )
                alike.push_back( &machine );

        if ( alike.size( ) < 2 )
            return;

        pool_machines( m_arena, alike );

        m_search.m_log.debug(
            "  same machine as {} earlier trace(s): {} transition(s), {} exit(s) pooled", alike.size( ) - 1,
            last.m_transitions.size( ), last.m_exits.size( ) );
    }

    std::expected< void, std::string > c_growing_model::add_straight( const explored_trace_t& t ) {
        const replay::result_t r{ replay::run(
            m_arena, m_image, *t.m_run,
            { .m_symbolic_registers = m_inputs.m_registers,
              .m_symbolic_memory    = m_inputs.overlay( ),
              .m_verify             = true,
              .m_memory_bind        = m_inputs.memory_of( t.m_args ),
              .m_regions            = m_inputs.m_regions } ) };

        if ( !r.faithful( ) )
            return std::unexpected(
                std::format( "trace ({}): the replay goes wrong: {}", text_of( t.m_args ), r.mismatch( ) ) );

        const auto merged{ merged_straight( t, r ) };

        if ( !merged )
            return add_path( t, r );

        m_fm.m_alts.push_back(
            { .m_args   = t.m_args,
              .m_path   = m_arena.constant( 1, 1 ),
              .m_result = symbolic::fold_bitwise( m_arena, merged->m_result ),
              .m_memory = folded( merged->m_memory ) } );
        m_search.m_log.debug(
            "trace ({}): no loop, {} decision(s) merged over {} trace(s), {} section(s): {}", text_of( t.m_args ),
            merged->m_decisions, merged->m_traces, merged->m_sections,
            merged->m_premises == 0
                ? std::string{ "one model for every input" }
                : std::format(
                      "one model for every input but those breaking {} premise(s) (undecided conditions taken as "
                      "holding; those inputs are unmodeled)",
                      merged->m_premises ) );

        return { };
    }

    std::expected< void, std::string > c_growing_model::add_path(
        const explored_trace_t& t, const replay::result_t& r ) {
        auto conditions{ r.m_path };

        for ( auto& c : conditions )
            c = symbolic::solver::simple_condition( m_arena, m_inputs.m_symbols, c ).value_or( c );

        path_alt_t alt{ .m_args   = t.m_args,
                        .m_path   = symbolic::conjunction( m_arena, conditions ),
                        .m_result = symbolic::fold_bitwise( m_arena, r.m_result.m_gpr[ arch::k_win64.result( ) ] ) };

        for ( const auto& cell : m_inputs.m_cells ) {
            const auto value{ cell_after( m_arena, r.m_result.m_cells, cell, [ & ]( const binary::c_address b ) {
                return overlay_byte( m_arena, m_inputs.m_overlay, b );
            } ) };

            if ( value == symbolic::k_none )
                return std::unexpected(
                    std::format(
                        "trace ({}): output cell {:#x} has no value after the replay", text_of( t.m_args ),
                        cell.m_address ) );

            alt.m_memory.push_back( symbolic::fold_bitwise( m_arena, value ) );
        }

        m_fm.m_alts.push_back( std::move( alt ) );
        m_search.m_log.debug(
            "trace ({}): no loop, straight-line path ({} assumptions)", text_of( t.m_args ), r.m_path.size( ) );

        return { };
    }

    merge_options_t c_growing_model::merge_options( const explored_trace_t& t, const std::string_view what ) {
        merge_options_t out{ };

        out.m_page_in_cells = m_options.m_page_in_cells;
        out.m_on_trace      = [ this ]( const inputs_t& values, const emulation::call_result_t& call ) {
            note_reads( m_search.m_missing, m_image, call, m_inputs.m_cells, m_options.m_scratch.size( ) );

            if ( !std::ranges::contains( m_search.m_merged, values ) )
                m_search.m_merged.push_back( values );
        };

        if ( m_options.m_merge_debug )
            out.m_report = [ this, prefix = std::format( "trace ({}): {}: ", text_of( t.m_args ), what ) ](
                               const std::string& line ) { m_search.m_log.debug( "{}{}", prefix, line ); };

        return out;
    }

    std::expected< merged_t, merge_refusal_t > c_growing_model::merge(
        const explored_trace_t& t, const merge_options_t& options ) {
        return merge_decisions( m_arena, m_image, m_emulator, m_spec, merge_inputs_of( m_inputs ), t.m_args, options );
    }

    std::optional< merged_t > c_growing_model::merged_straight( const explored_trace_t& t, const replay::result_t& r ) {
        constexpr std::size_t k_max_stopped{ 2 };

        if ( r.m_path.empty( ) || !m_options.m_merge_decisions || m_stopped_by_loop >= k_max_stopped )
            return std::nullopt;

        auto merged{ merge( t, merge_options( t, "merge" ) ) };

        if ( merged )
            return *std::move( merged );

        m_search.m_log.debug( "trace ({}): decisions not merged: {}", text_of( t.m_args ), merged.error( ).m_why );

        if ( merged.error( ).m_loop )
            ++m_stopped_by_loop;

        return std::nullopt;
    }

    std::optional< path_alt_t > c_growing_model::merge_before( const explored_trace_t& t, found_loop_t& found ) {
        auto& loop{ found.m_model };

        if ( !m_options.m_merge_decisions
             || !m_options.m_merge_prefix
             || is_constant( m_arena, loop.m_entry_path )
             || m_not_merged.contains( loop.m_position ) )
            return std::nullopt;

        const auto merged{ merged_to_head( t, found ) };
        const auto starts{ merged.and_then( [ & ]( const merged_t& m ) { return starts_at( t, loop, m ); } ) };

        if ( !starts ) {
            m_search.m_log.debug(
                "trace ({}): decisions before the loop not merged: {}", text_of( t.m_args ), starts.error( ) );
            m_not_merged.insert( loop.m_position );

            return std::nullopt;
        }

        const auto reached{ merged->m_head->m_reached };

        for ( const auto& [ part, start ] : std::views::zip( loop.m_vars, *starts ) )
            part.m_initial = start;

        loop.m_entry_path = reached;
        m_search.m_log.debug(
            "trace ({}): the {} decision(s) before the loop merged over {} trace(s): its start for every input",
            text_of( t.m_args ), merged->m_decisions, merged->m_traces );

        if ( is_constant( m_arena, reached ) )
            return std::nullopt;

        return path_alt_t{ .m_args   = t.m_args,
                           .m_path   = symbolic::negation( m_arena, reached ),
                           .m_result = symbolic::fold_bitwise( m_arena, merged->m_result ),
                           .m_memory = folded( merged->m_memory ) };
    }

    std::expected< merged_t, std::string > c_growing_model::merged_to_head(
        const explored_trace_t& t, const found_loop_t& found ) {
        // with more ways to the loop than this, each stays an alternative of its own
        constexpr std::size_t k_max_traces{ 64 };

        const auto& parts{ found.m_model.m_vars };

        // the merge follows no xmm registers
        if ( std::ranges::any_of( parts, []( const auto& v ) { return v.is_xmm( ) && v.m_live; } ) )
            return std::unexpected( "an xmm register is loop state" );

        auto options{ merge_options( t, "merge before the loop" ) };

        options.m_head_step  = found.m_heads.front( );
        options.m_max_traces = k_max_traces;

        for ( const auto& v : parts )
            if ( !v.m_is_register )
                options.m_head_cells.push_back( v.cell( ) );

        return merge( t, options ).transform_error( []( merge_refusal_t why ) { return std::move( why.m_why ); } );
    }

    std::expected< std::vector< symbolic::id_t >, std::string > c_growing_model::starts_at(
        const explored_trace_t& t, const model::loop_model_t& loop, const merged_t& merged ) {
        const auto&                   head{ *merged.m_head };
        const auto                    inputs{ named( m_inputs.m_names, t.m_args ) };
        auto                          cell{ head.m_cells.begin( ) };
        std::vector< symbolic::id_t > out{ };

        const auto at_head{ [ & ]( const state_var_t& v ) {
            if ( !v.m_is_register )
                return *cell++;

            return v.is_xmm( ) ? v.m_initial : m_arena.extract( head.m_gpr[ v.m_register ], v.m_size );
        } };

        for ( const auto& v : loop.m_vars ) {
            const auto start{ symbolic::fold_bitwise( m_arena, at_head( v ) ) };

            out.push_back( start );

            if ( !v.m_live && !v.m_constant )
                continue;

            const auto was{ m_arena.evaluate( v.m_initial, inputs ) };
            const auto now{ m_arena.evaluate( start, inputs ) };

            if ( was && now != was )
                return std::unexpected(
                    std::format( "{} at the head is {:#x}, the loop had {:#x}", v.m_name, now.value_or( 0 ), *was ) );

            if ( !v.m_constant )
                continue;

            const auto                      differs{ m_arena.binary(
                symbolic::e_kind::bit_and, head.m_reached,
                m_arena.compare( symbolic::e_kind::cmp_ne, start, m_arena.constant( v.m_value, v.m_size ) ) ) };
            symbolic::solver::c_bit_blaster blaster{ m_arena, m_inputs.m_symbols };

            if ( !blaster.blast( differs ) || blaster.satisfying( differs, inputs ) )
                return std::unexpected(
                    std::format( "{} is not the loop's constant {:#x} for every input", v.m_name, v.m_value ) );
        }

        return out;
    }

    std::expected< void, std::string > c_growing_model::check( const explored_trace_t& t ) const {
        const auto answer{ model::run_function_model(
            m_arena, m_fm, named( m_inputs.m_names, t.m_args ),
            std::max< std::uint64_t >( k_sampling.m_max_iterations, t.m_run->m_steps.size( ) ) ) };

        if ( answer.m_status != loop_eval_t::e_status::ok )
            return { };

        const auto left{
            final_values( *t.m_run, m_inputs.m_cells, m_inputs.memory_of( t.m_args ), m_inputs.overlay( ), m_arena ) };
        const auto wrong{ model::differences( answer, t.m_run->m_rax, left, m_inputs.m_memory ) };

        if ( wrong.empty( ) )
            return { };

        return std::unexpected(
            std::format( "trace ({}): the model does not reproduce the call:{}", text_of( t.m_args ), wrong ) );
    }

    void c_growing_model::note_side_effects( const explored_trace_t& t ) {
        const auto fresh{ note_writes( m_search.m_missing, m_fm, m_image, *t.m_run, m_inputs.m_cells ) };

        if ( fresh.empty( ) )
            return;

        const auto [ lowest, highest ]{ std::ranges::minmax( fresh ) };

        m_search.m_log.debug(
            "trace ({}): writes {} byte(s) in {:#x}..{:#x} that are not memory inputs: side effects the model does not "
            "carry",
            text_of( t.m_args ), fresh.size( ), lowest, highest );
    }

    void c_growing_model::unify( ) {
        auto machine{ unify_alternatives( m_arena, m_fm, m_inputs.m_symbols ) };

        if ( !machine )
            return;

        const auto what{ std::format(
            "{} alternative(s) as one transition system: {} cut point(s) (with the entry), {} transition(s), {} "
            "exit(s)",
            m_fm.m_alts.size( ), machine->m_cuts.size( ), machine->m_transitions.size( ), machine->m_exits.size( ) ) };

        auto one{ m_fm };

        one.m_loops.clear( );
        one.m_machines.assign( 1, *std::move( machine ) );
        one.m_alts.assign(
            1, { .m_args = m_fm.m_alts.front( ).m_args, .m_path = m_arena.constant( 1, 1 ), .m_machine = 0 } );

        if ( const auto why{ difference( m_arena, m_fm, one, m_inputs.m_names, m_search.m_traced, k_sampling ) };
             !why.empty( ) ) {
            m_search.m_log.debug( "{}; not adopted: {}", what, why );
            return;
        }

        m_search.m_log.debug(
            "{}; the same answers on {} traced and {} sampled inputs: adopted", what, m_search.m_traced.size( ),
            5 * k_sampling.m_samples );

        m_fm = std::move( one );
    }

} // namespace devmp::devirt::recovery
