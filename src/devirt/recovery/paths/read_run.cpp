#include "read_run.hpp"

#include <cstddef>
#include <format>
#include <string_view>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/recovery/paths/lent_memory.hpp"
#include "devirt/recovery/paths/run_end.hpp"

namespace devmp::devirt::recovery {

    using emulation::c_emulator;

    c_run_reader::c_run_reader( symbolic::c_arena& arena, const emulation::c_program& image )
        : m_arena{ arena },
          m_image{ image } {
        replay::set_constant_memory( arena, image );

        for ( std::size_t k{ arch::c_calling_convention::k_registers }; k < c_emulator::k_max_arguments; ++k )
            m_on_stack[ c_emulator::stack_argument_address( k ) ] =
                arena.symbol( arch::k_win64.name_of( k ), sizeof( std::uint64_t ) );

        for ( const auto* const name : arch::k_gpr_names )
            if ( std::string_view{ name } != "rsp" )
                m_registers.emplace_back( name );
    }

    read_run_t c_run_reader::read(
        const c_emulator::partial_t&               run,
        const scenario_t&                          given,
        replay::c_heads&                           heads,
        const std::span< const replay::arrival_t > arrivals,
        const std::optional< binary::c_address >   ends_at ) const {
        replay::c_effects effects{ m_arena, m_image, run.m_result, heads, arrivals };
        replay::options_t options{ };

        options.m_symbolic_registers = m_registers;
        options.m_symbolic_memory    = &m_on_stack;
        options.m_verify             = true;
        options.m_effects            = &effects;
        options.m_initial_xmm        = effects.entry_xmms( );

        for ( std::size_t k{ arch::c_calling_convention::k_registers }; k < given.m_arguments.size( ); ++k )
            options.m_memory_bind[ arch::k_win64.name_of( k ) ] = given.m_arguments[ k ];

        for ( std::size_t k{ }; k < given.m_xmms.size( ); ++k )
            options.m_memory_bind[ model::xmm_name( k, 0 ) ] = given.m_xmms[ k ];

        if ( ends_at )
            effects.end_at( *ends_at );

        read_run_t out{ .m_walk = replay::run( m_arena, m_image, run.m_result, options ) };

        out.m_values = std::move( options.m_memory_bind );

        for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
            out.m_values[ arch::k_win64.name_of( k ) ] = given.m_arguments[ k ];

        for ( std::size_t k{ }; k < run.m_result.m_outside.size( ); ++k ) {
            const auto& made{ run.m_result.m_outside[ k ] };

            out.m_values[ std::format( "call{}", k ) ] = made.m_rax;

            if ( made.m_second )
                out.m_values[ model::second_name( k ) ] = *made.m_second;

            for ( std::size_t half{ }; half < made.m_xmm0.size( ); ++half )
                out.m_values[ model::answer_name( k, half ) ] = made.m_xmm0[ half ];
        }

        out.m_values.insert( effects.loaded( ).begin( ), effects.loaded( ).end( ) );
        out.m_values.insert( effects.state( ).begin( ), effects.state( ).end( ) );

        const auto& result{ out.m_walk.m_result };

        out.m_run = effects.finish(
            out.m_walk.m_path, result.m_gpr[ arch::k_win64.result( ) ], std::span{ result.m_xmm }.first< 2 >( ) );

        if ( const auto trap{ trap_of( run ) }; trap != arch::e_trap::none ) {
            out.m_run.m_trap = trap;
            out.m_run.m_xmm0 = model::k_no_vector;
            out.m_run.m_rax  = symbolic::k_none;

            if ( trap == arch::e_trap::fail_fast )
                out.m_run.m_rax = m_arena.extract( result.m_gpr[ arch::k_rcx ], 4 );

            if ( is_access( trap ) )
                out.m_run.m_rax = effects.end_address( );
        }

        out.m_left  = effects.left( );
        out.m_end   = effects.end_address( );
        out.m_error = effects.error( );

        return out;
    }

    recorded_run_t recorded_run( read_run_t& read, const c_emulator::partial_t& done, const scenario_t& given ) {
        recorded_run_t out{ .m_given   = given,
                            .m_effects = std::move( read.m_run.m_effects ),
                            .m_calls   = done.m_result.m_outside,
                            .m_values  = std::move( read.m_values ) };

        out.m_values.insert( read.m_left.begin( ), read.m_left.end( ) );

        for ( const auto& [ name, value ] : out.m_values )
            if ( width_of_input( name ) == sizeof( std::uint64_t )
                 && ( is_lent_code( value ) || c_emulator::in_scratch( binary::c_address{ value } ) ) )
                out.m_given.m_pointers.try_emplace( name, value );

        keep_followed( out.m_given, out );

        return out;
    }

} // namespace devmp::devirt::recovery
