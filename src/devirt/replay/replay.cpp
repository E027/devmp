#include "replay.hpp"

#include <algorithm>
#include <format>
#include <optional>
#include <ranges>
#include <unordered_set>

#include "arch/registers.hpp"
#include "binary/pe/editor.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::replay {

    std::string result_t::mismatch( ) const {
        const auto& v{ verification( ) };

        return std::format(
            "{} of {} steps, {} register(s) and {} store(s) differ, {} value(s) are lost{}{}", m_result.m_steps,
            m_steps_total, v.m_register_divergences, v.m_store_divergences, v.m_lost_to_unknown,
            v.m_first.empty( ) ? "" : "; first: ", v.m_first.empty( ) ? "" : v.m_first.front( ) );
    }

    result_t run(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& call,
        const options_t&                options ) {
        result_t out{ };

        if ( options.m_first >= call.m_steps.size( ) )
            return out;

        const auto avail{ call.m_steps.size( ) - options.m_first };
        const auto n{ std::min( options.m_count.value_or( avail ), avail ) };

        if ( n == 0 ) {
            out.m_result.m_complete = true;
            return out;
        }

        const auto  steps{ emulation::c_steps_view{ call.m_steps }.subspan( options.m_first, n ) };
        const auto& entry{ steps.front( ).m_gpr };

        out.m_steps_total = n;

        std::optional< diagnostics::profile::c_scope > ps_init{ std::in_place,
                                                                diagnostics::profile::e_stage::replay_init };
        pinned_seed_t                                  seed{ };

        seed.m_trace       = steps;
        seed.m_next_after  = options.m_first + n < call.m_steps.size( )
                               ? std::optional{ call.m_steps[ options.m_first + n ].m_address }
                               : std::nullopt;
        seed.m_accesses    = call.m_accesses;
        seed.m_trace_base  = options.m_first;
        seed.m_initial     = options.m_initial_gpr;
        seed.m_initial_xmm = options.m_initial_xmm;
        seed.m_max_steps   = static_cast< std::uint32_t >( n ) + 16;
        seed.m_entry_rsp   = binary::c_address{ entry[ arch::k_rsp ] };

        for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
            seed.m_fixed.emplace( arch::k_gpr_names[ i ], entry[ i ] );

        for ( const auto& name : options.m_symbolic_registers )
            seed.m_fixed.erase( name );

        seed.m_overlay     = options.m_symbolic_memory;
        seed.m_consumption = options.m_consumption;
        seed.m_effects     = options.m_effects;
        seed.m_regions     = options.m_regions;

        // only needed for addresses that a step has not accessed itself
        arch::x64::snapshot_t oracle{ };

        if ( options.m_first_reads == nullptr )
            oracle = first_reads( call );

        seed.m_memory           = options.m_first_reads != nullptr ? options.m_first_reads : &oracle;
        seed.m_path_constraints = &out.m_path;
        seed.m_path_steps       = &out.m_path_steps;

        if ( options.m_verify ) {
            seed.m_verify      = true;
            seed.m_verify_bind = options.m_memory_bind;

            for ( const auto& name : options.m_symbolic_registers )
                if ( const auto r{ arch::gpr_named( name ) } )
                    seed.m_verify_bind[ name ] = entry[ *r ];
        }

        ps_init.reset( );

        out.m_result = walk( arena, image, seed );

        return out;
    }

    std::vector< data_input_t > inputs_read(
        const emulation::call_result_t&                            call,
        const std::function< bool( const emulation::access_t& ) >& belongs,
        const std::function< std::string( binary::c_address ) >&   name_of ) {
        std::vector< data_input_t >             out{ };
        std::unordered_set< binary::c_address > known{ }; // bytes written, or of an input

        for ( const auto& a : call.m_accesses ) {
            if ( !a.has_value( ) || !belongs( a ) )
                continue;

            const auto bytes{ binary::bytes_at( a.m_address, a.m_size ) };
            const auto is_known{ [ & ]( const auto b ) { return known.contains( b ); } };

            if ( !a.m_write && std::ranges::none_of( bytes, is_known ) )
                out.push_back( { a.m_address, a.m_size, a.m_value, name_of( a.m_address ) } );
            else if ( !a.m_write )
                for ( const auto b : bytes )
                    if ( !is_known( b ) )
                        out.push_back( { b, 1, a.byte_at( b ), name_of( b ) } );

            known.insert_range( bytes );
        }

        return out;
    }

    std::vector< data_input_t > data_inputs( const emulation::c_program& image, const emulation::call_result_t& call ) {
        return inputs_read(
            call,
            [ & ]( const emulation::access_t& a ) {
                const auto rva{ image.rva_of( a.m_address ) };

                const auto* const s{ image.section_of( a.m_address ) };

                // no constant either: what of the headers is not the same in the rebuilt file
                return s != nullptr ? s->variable( )
                                    : rva && binary::pe::c_editor::may_change( image.mapped( ), *rva, a.m_size );
            },
            [ & ]( const binary::c_address address ) { return std::format( "g_{:x}", address - image.base( ) ); } );
    }

} // namespace devmp::devirt::replay
