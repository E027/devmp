#include "call_spec.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <string>
#include <utility>

#include "binary/bytes.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::emulation {

    namespace {

        /// @brief @p scratch gets the page of the call, with the inputs in it and then as the call left it
        c_emulator::partial_t place_and_call(
            c_emulator&                            emulator,
            const call_spec_t&                     spec,
            const std::span< const std::uint64_t > values,
            std::vector< std::uint8_t >&           scratch ) {
            const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::emulate };
            const auto                          refuse{ []( std::string why ) {
                c_emulator::partial_t p{ };

                p.m_fault.m_kind = e_fault::setup;
                p.m_error        = std::move( why );

                return p;
            } };

            if ( values.size( ) != spec.m_inputs.size( ) )
                return refuse(
                    std::format( "{} input value(s) for {} input slot(s)", values.size( ), spec.m_inputs.size( ) ) );

            auto arguments{ spec.m_arguments };
            scratch = spec.m_scratch;

            // the patches refer to these, so there must be no reallocation
            std::vector< std::array< std::uint8_t, 8 > > cells( spec.m_inputs.size( ) );
            std::vector< image_patch_t >                 patches{ };

            for ( std::size_t i{ }; i < spec.m_inputs.size( ); ++i ) {
                const auto value{ values[ i ] };

                if ( const auto* const argument{ std::get_if< argument_slot_t >( &spec.m_inputs[ i ] ) } ) {
                    if ( argument->m_index >= c_emulator::k_max_arguments )
                        return refuse(
                            std::format(
                                "input {}: argument {} is past the {} a call stages", i, argument->m_index,
                                c_emulator::k_max_arguments ) );

                    if ( arguments.size( ) <= argument->m_index )
                        arguments.resize( argument->m_index + 1 );

                    arguments[ argument->m_index ] = value;
                    continue;
                }

                const auto& cell{ std::get< memory_slot_t >( spec.m_inputs[ i ] ) };

                if ( cell.m_size == 0 || !binary::write_number( cells[ i ], 0, value, cell.m_size ) )
                    return refuse(
                        std::format( "input {}: a memory cell of {} bytes (1..8 are placed)", i, cell.m_size ) );

                const auto placed{ std::span< const std::uint8_t >{ cells[ i ] }.first( cell.m_size ) };

                if ( c_emulator::in_scratch( cell.m_address ) ) {
                    const auto offset{ c_emulator::scratch_offset( cell.m_address ) };

                    if ( offset % c_emulator::k_scratch_stride + cell.m_size > c_emulator::k_scratch_size
                         || offset + cell.m_size > std::max( scratch.size( ), c_emulator::k_scratch_size ) )
                        return refuse(
                            std::format(
                                "input {}: the cell at 0x{:X} crosses the end of the scratch page", i,
                                cell.m_address ) );

                    if ( scratch.size( ) < c_emulator::k_scratch_size )
                        scratch.resize( c_emulator::k_scratch_size );

                    std::ranges::copy( placed, scratch.begin( ) + static_cast< std::ptrdiff_t >( offset ) );
                }
                else {
                    patches.push_back( { cell.m_address, placed } );
                }
            }

            return emulator.call_partial( spec.m_rva, arguments, spec.m_max_steps, scratch, patches );
        }

    } // namespace

    c_emulator::partial_t call(
        c_emulator& emulator, const call_spec_t& spec, const std::span< const std::uint64_t > values ) {
        std::vector< std::uint8_t > scratch{ };
        return place_and_call( emulator, spec, values, scratch );
    }

    c_emulator::partial_t call(
        c_emulator&                                    emulator,
        const call_spec_t&                             spec,
        const std::span< const std::uint64_t >         values,
        std::vector< std::optional< std::uint64_t > >& memory_after ) {
        std::vector< std::uint8_t > scratch{ };
        auto                        p{ place_and_call( emulator, spec, values, scratch ) };

        memory_after.clear( );

        for ( const auto& slot : spec.m_inputs ) {
            const auto* const cell{ std::get_if< memory_slot_t >( &slot ) };

            if ( cell == nullptr )
                continue;

            if ( !c_emulator::in_scratch( cell->m_address ) ) {
                memory_after.push_back(
                    p.m_error.empty( ) ? emulator.read( cell->m_address, cell->m_size ) : std::nullopt );
                continue;
            }

            const auto offset{ c_emulator::scratch_offset( cell->m_address ) };

            memory_after.push_back(
                p.m_error.empty( ) ? binary::read_number( scratch, offset, cell->m_size ) : std::nullopt );
        }

        return p;
    }

} // namespace devmp::emulation
