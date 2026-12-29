#include "cut_run.hpp"

#include <algorithm>
#include <bit>
#include <format>
#include <ranges>
#include <set>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::recovery {

    using diagnostics::profile::e_counter;
    using diagnostics::profile::e_stage;
    using symbolic::k_none;

    namespace {

        /// rounds that go the same way tend to follow each other
        constexpr std::size_t k_max_kept{ 4 };

        [[nodiscard]] std::unexpected< loop_refusal_t > refused( std::string why ) {
            return std::unexpected( loop_refusal_t{ .m_why = std::move( why ) } );
        }

    } // namespace

    c_cut_run::c_cut_run(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& run,
        const loop_options_t&           options,
        std::vector< piece_t >          pieces )
        : m_arena{ arena },
          m_image{ image },
          m_run{ run },
          m_options{ options },
          m_first_reads{ replay::first_reads( run ) },
          m_pieces{ std::move( pieces ) } {}

    std::size_t c_cut_run::end_of( const std::size_t piece ) const {
        return piece + 1 < m_pieces.size( ) ? m_pieces[ piece + 1 ].m_first : m_run.m_steps.size( );
    }

    symbolic::bindings_t c_cut_run::inputs( ) const {
        auto       out{ m_options.m_memory_bind };
        const auto first{ m_run.m_steps.front( ) };

        for ( const auto& name : m_options.m_inputs )
            if ( const auto reg{ arch::gpr_named( name ) } )
                out[ name ] = first.m_gpr[ *reg ];

        return out;
    }

    std::vector< cell_t > c_cut_run::cells( ) const {
        const diagnostics::profile::c_scope ps{ e_stage::state_build };

        std::vector< cell_t > reads{ };

        for ( std::size_t i{ }; i < m_pieces.size( ); ++i )
            add_read_first( m_run.m_accesses, m_pieces[ i ].m_first, end_of( i ), reads );

        const auto in_buffer{ [ this ]( const binary::c_address at ) {
            return std::ranges::any_of( m_options.m_regions, [ at ]( const auto& r ) {
                return at >= r.m_begin && at < r.m_end;
            } );
        } };

        if ( m_options.m_symbolic_memory != nullptr )
            for ( const auto& [ address, value ] : *m_options.m_symbolic_memory )
                if ( in_buffer( address ) )
                    reads.push_back( { address, m_arena.at( value ).m_width } );

        return split_where_known( joined_cells( std::move( reads ) ) );
    }

    std::vector< cell_t > c_cut_run::split_where_known( const std::vector< cell_t >& cells ) const {
        const c_memory_history history{ m_run.m_accesses, cells };

        const auto known_at{ [ & ]( const binary::c_address at ) {
            return m_pieces
                 | std::views::transform(
                       [ & ]( const auto& p ) { return history.byte_at( at, p.m_first ).has_value( ); } )
                 | std::ranges::to< std::vector< bool > >( );
        } };

        std::vector< cell_t > out{ };

        for ( const auto& cell : cells ) {
            const auto known{
                binary::bytes_of( cell ) | std::views::transform( known_at ) | std::ranges::to< std::vector >( ) };

            for ( auto byte{ known.begin( ) }; byte != known.end( ); ) {
                const auto alike{
                    std::ranges::find_if( byte, known.end( ), [ & ]( const auto& k ) { return k != *byte; } ) - byte };
                const auto size{ std::bit_floor( static_cast< std::uint8_t >( alike ) ) };

                out.push_back( { cell.m_address + static_cast< std::uint64_t >( byte - known.begin( ) ), size } );
                byte += size;
            }
        }

        return out;
    }

    std::expected< replay::result_t, loop_refusal_t > c_cut_run::replay_prefix( ) {
        const auto length{ m_pieces.front( ).m_first };

        if ( length == 0 )
            return refused( "the loop begins with the first instruction of the function" );

        replay::options_t options{ };

        options.m_first_reads        = &m_first_reads;
        options.m_symbolic_registers = m_options.m_inputs;
        options.m_symbolic_memory    = m_options.m_symbolic_memory;
        options.m_memory_bind        = m_options.m_memory_bind;
        options.m_regions            = m_options.m_regions;
        options.m_verify             = true;
        options.m_count              = length;

        auto out{ replay::run( m_arena, m_image, m_run, options ) };

        m_stats.m_replay_steps += out.m_result.m_steps;

        if ( !out.faithful( ) )
            return refused( "the replay of the code before the loop goes wrong: " + out.mismatch( ) );

        return out;
    }

    symbolic::id_t c_cut_run::enter( const replay::result_t& prefix ) {
        const diagnostics::profile::c_scope ps{ e_stage::state_build };

        record( );

        const auto path{ symbolic::conjunction( m_arena, prefix.m_path ) };
        const auto given{ inputs( ) };
        auto&      first{ m_pieces.front( ) };

        for ( const auto [ s, recorded ] : std::views::zip( *first.m_state, first.m_recorded ) ) {
            s.m_initial = value_after( m_arena, prefix.m_result, s, recorded );

            if ( s.m_initial == k_none )
                s.m_initial = model::undefined_initial( m_arena, s );
            else if ( s.is_xmm( ) )
                recorded = m_arena.evaluate( s.m_initial, given );
        }

        return path;
    }

    void c_cut_run::record( ) {
        std::vector< cell_t >      cells{ };
        std::set< const state_t* > done{ };

        for ( const auto& piece : m_pieces )
            if ( done.insert( piece.m_state ).second )
                for ( const auto& s : *piece.m_state )
                    if ( !s.m_is_register )
                        cells.push_back( s.cell( ) );

        const c_memory_history history{ m_run.m_accesses, cells };

        for ( auto& piece : m_pieces ) {
            const auto step{ m_run.m_steps[ piece.m_first ] };

            piece.m_recorded.clear( );

            for ( const auto& s : *piece.m_state ) {
                std::optional< std::uint64_t > value{ };

                // a trace has no xmm registers. their values are computed from the pieces, see take_next_state
                if ( !s.m_is_register )
                    value = history.value_at( s.cell( ), piece.m_first );
                else if ( !s.is_xmm( ) )
                    value = step.m_gpr[ s.m_register ];

                piece.m_recorded.push_back( value );
            }
        }
    }

    std::optional< std::uint64_t > c_cut_run::common_value( const state_t& state, const std::size_t v ) const {
        std::optional< std::uint64_t > out{ };

        for ( const auto& piece : m_pieces ) {
            if ( piece.m_state != &state )
                continue;

            const auto& value{ piece.m_recorded[ v ] };

            if ( !value || ( out && out != value ) )
                return std::nullopt;

            out = value;
        }

        return out;
    }

    bool c_cut_run::is_seen( const state_t& state, const std::size_t v ) const {
        return std::ranges::any_of( m_pieces, [ & ]( const piece_t& p ) {
            return p.m_state == &state && p.m_recorded[ v ].has_value( );
        } );
    }

    symbolic::bindings_t c_cut_run::bindings( const piece_t& piece ) {
        symbolic::bindings_t out{ };

        // a part without a value is written before it is read, so the piece does not depend on it
        for ( const auto& [ s, recorded ] : std::views::zip( *piece.m_state, piece.m_recorded ) )
            if ( !s.m_constant && recorded )
                out[ s.m_name ] = *recorded;

        return out;
    }

    std::expected< void, loop_refusal_t > c_cut_run::follow( ) {
        for ( bool settled{ }; !settled; ) {
            m_kept.clear( );

            settled = true;

            for ( std::size_t i{ }; i < m_pieces.size( ) && settled; ++i ) {
                if ( auto done{ replay_piece( i ) }; !done )
                    return done;

                settled = i + 1 == m_pieces.size( ) || keeps_constants( i );
            }
        }

        return { };
    }

    std::expected< void, loop_refusal_t > c_cut_run::replay_piece( const std::size_t piece ) {
        auto& p{ m_pieces[ piece ] };

        overlay_t         memory{ };
        replay::options_t options{ };

        options.m_first_reads     = &m_first_reads;
        options.m_first           = p.m_first;
        options.m_count           = end_of( piece ) - p.m_first;
        options.m_symbolic_memory = &memory;
        options.m_memory_bind     = bindings( p );
        options.m_regions         = m_options.m_regions;
        options.m_verify          = true;

        for ( const auto& s : *p.m_state ) {
            if ( s.m_constant )
                continue;

            const auto symbol{ m_arena.symbol( s.m_name, s.m_size ) };

            if ( s.is_xmm( ) )
                options.m_initial_xmm[ s.m_register - model::k_xmm_base ] = symbol;
            else if ( s.m_is_register )
                options.m_initial_gpr[ s.m_register ] = symbol;
            else
                memory.emplace( s.m_address, symbol );
        }

        p.m_replay = replay_or_reuse( piece, options );

        if ( !p.m_replay->faithful( ) )
            return refused( std::format( "the replay of round {} goes wrong: {}", piece, p.m_replay->mismatch( ) ) );

        const diagnostics::profile::c_scope ps{ e_stage::section_out };

        p.m_path = symbolic::conjunction( m_arena, p.m_replay->m_path );

        if ( piece + 1 < m_pieces.size( ) )
            take_next_state( piece, options.m_memory_bind );

        return { };
    }

    std::shared_ptr< const replay::result_t > c_cut_run::replay_or_reuse(
        const std::size_t piece, replay::options_t& options ) {
        const auto& p{ m_pieces[ piece ] };
        const auto  count{ end_of( piece ) - p.m_first };

        diagnostics::profile::add( e_counter::sections );

        for ( const auto& [ earlier, used ] : m_kept ) {
            const auto& e{ m_pieces[ earlier ] };

            if ( e.m_state != p.m_state
                 || end_of( earlier ) - e.m_first != count
                 || !replay::walks_alike( m_run, e.m_first, m_run, p.m_first, count, used ) )
                continue;

            ++m_stats.m_sections_reused;

            diagnostics::profile::add( e_counter::sections_reused );
            diagnostics::profile::add( e_counter::section_steps_reused, count );

            return e.m_replay;
        }

        replay::consumption_t used{ };

        options.m_consumption = m_options.m_reuse_sections ? &used : nullptr;

        auto out{ std::make_shared< const replay::result_t >( replay::run( m_arena, m_image, m_run, options ) ) };

        options.m_consumption = nullptr; // it ends with this call

        m_stats.m_replay_steps += out->m_result.m_steps;

        if ( m_options.m_reuse_sections && out->faithful( ) ) {
            if ( m_kept.size( ) == k_max_kept )
                m_kept.erase( m_kept.begin( ) );

            m_kept.push_back( { piece, std::move( used ) } );
        }

        return out;
    }

    void c_cut_run::take_next_state( const std::size_t piece, const symbolic::bindings_t& bind ) {
        auto& p{ m_pieces[ piece ] };
        auto& next{ m_pieces[ piece + 1 ] };

        p.m_next.clear( );

        for ( const auto [ s, recorded ] : std::views::zip( *next.m_state, next.m_recorded ) ) {
            auto value{ value_after( m_arena, p.m_replay->m_result, s, recorded ) };

            if ( s.is_xmm( ) ) {
                if ( value == k_none )
                    value = m_arena.unknown( s.m_size );

                recorded = m_arena.evaluate( value, bind );
            }

            p.m_next.push_back( value );
        }
    }

    bool c_cut_run::keeps_constants( const std::size_t piece ) {
        bool out{ true };

        for ( const auto [ s, value ] : std::views::zip( *m_pieces[ piece + 1 ].m_state, m_pieces[ piece ].m_next ) ) {
            if ( !s.m_constant )
                continue;

            // k_none: the piece neither reads nor writes it
            if ( value == k_none || m_arena.constant_of( value ) == s.m_value ) {
                value = k_none;
            }
            else {
                s.m_constant = false;

                out = false;
            }
        }

        return out;
    }

    std::expected< model::exit_t, loop_refusal_t > c_cut_run::exit( ) {
        const auto& last{ m_pieces.back( ) };
        const auto& end{ last.m_replay->m_result };

        model::exit_t out{ .m_condition = last.m_path, .m_result = end.m_gpr[ arch::k_win64.result( ) ] };

        for ( const auto& cell : m_options.m_outputs ) {
            const auto value{ cell_after( m_arena, end.m_cells, cell, [ & ]( const binary::c_address at ) {
                return state_byte( m_arena, *last.m_state, at );
            } ) };

            if ( value == k_none )
                return refused(
                    std::format( "it is not known what the memory at {:#x} holds after the loop", cell.m_address ) );

            out.m_memory.push_back( value );
        }

        return out;
    }

    std::expected< void, loop_refusal_t > c_cut_run::check( ) const {
        const diagnostics::profile::c_scope ps{ e_stage::self_check };

        for ( std::size_t i{ }; i + 1 < m_pieces.size( ); ++i ) {
            const auto& next{ m_pieces[ i + 1 ] };
            const auto  bind{ bindings( m_pieces[ i ] ) };

            for ( const auto& [ s, recorded, value ] :
                  std::views::zip( *next.m_state, next.m_recorded, m_pieces[ i ].m_next ) )
                if ( s.m_live && recorded && m_arena.evaluate( value, bind ) != recorded )
                    return refused( std::format( "{} is not what the run has after round {}", s.m_name, i ) );
        }

        return { };
    }

    std::expected< void, loop_refusal_t > c_cut_run::check( const model::loop_eval_t& answer ) const {
        const diagnostics::profile::c_scope ps{ e_stage::self_check };

        const auto rounds{ m_pieces.size( ) - 1 };

        if ( answer.m_status != model::loop_eval_t::e_status::ok
             || answer.m_iterations != rounds
             || answer.m_value != m_run.m_rax )
            return refused(
                std::format(
                    "the model does not answer as the run it is from: {:#x} after {} round(s) instead of {:#x} after "
                    "{}, "
                    "status {}",
                    answer.m_value, answer.m_iterations, m_run.m_rax, rounds, std::to_underlying( answer.m_status ) ) );

        if ( answer.m_memory
             != final_values(
                 m_run, m_options.m_outputs, m_options.m_memory_bind, m_options.m_symbolic_memory, m_arena ) )
            return refused( "the model does not leave the same memory as the run it is from" );

        return { };
    }

    state_var_t register_part( const std::uint8_t reg, const std::string& prefix ) {
        return { .m_is_register = true,
                 .m_register    = reg,
                 .m_size        = arch::k_word,
                 .m_name        = prefix + register_label( reg ) };
    }

    state_var_t cell_part( const cell_t& cell, const binary::c_address rsp, const std::string& prefix ) {
        return { .m_address = cell.m_address, .m_size = cell.m_size, .m_name = prefix + cell_label( cell, rsp ) };
    }

    std::vector< state_var_t > register_parts( const std::string& prefix ) {
        std::vector< state_var_t > out{ };

        for ( std::uint8_t reg{ }; reg < arch::k_gpr_count; ++reg )
            if ( reg != arch::k_rsp )
                out.push_back( register_part( reg, prefix ) );

        return out;
    }

} // namespace devmp::devirt::recovery
