#include "positions.hpp"

#include <map>
#include <utility>

#include "devirt/vmprotect/registers.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::recovery {

    std::optional< std::size_t > position_source_t::at( const binary::c_address entry ) const {
        if ( m_by_entry.empty( ) )
            return m_vip;

        const auto found{ m_by_entry.find( entry ) };

        return found != m_by_entry.end( ) ? std::optional{ found->second } : std::nullopt;
    }

    std::expected< position_source_t, std::string > position_register(
        const emulation::call_result_t&                   run,
        const std::span< const vmprotect::handler_run_t > runs,
        const emulation::c_program&                       image ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::vm_registers };

        if ( vmprotect::without_vm( runs ) )
            return position_source_t{ };

        // finding it takes seconds in a long trace, and all traces of a function use the same VM. another trace may go
        // on into further VMs, though, so it has to be checked
        constexpr std::size_t k_max_known{ 4096 };

        static thread_local std::map< std::pair< std::uint64_t, binary::c_address >, std::size_t > known{ };

        const std::pair key{ image.serial( ),
                             run.m_steps.empty( ) ? binary::c_address{ } : run.m_steps.front( ).m_address };

        if ( const auto it{ known.find( key ) };
             it != known.end( ) && vmprotect::still_vip( it->second, run, runs, image ) )
            return position_source_t{ .m_vip = it->second };

        const auto vip{ vmprotect::find_vip( run, runs, image ) };

        if ( vip ) {
            if ( known.size( ) > k_max_known )
                known.clear( );

            known.insert_or_assign( key, *vip );

            return position_source_t{ .m_vip = *vip };
        }

        auto by_entry{ vmprotect::vip_by_entry( run, runs, image ) };

        if ( by_entry.empty( ) )
            return std::unexpected( "the virtual instruction pointer was not found: " + vip.error( ) );

        return position_source_t{ .m_by_entry = std::move( by_entry ) };
    }

    std::vector< position_at_t > trace_positions(
        const emulation::c_program&                       image,
        const emulation::c_steps_view                     steps,
        const std::span< const vmprotect::handler_run_t > runs,
        const position_source_t&                          source ) {
        std::vector< position_at_t > out{ };

        if ( steps.empty( ) )
            return out;

        const auto                   has_vm{ source.has_vm( ) };
        const binary::pe::section_t* home{ };

        if ( const auto rva{ image.rva_of( steps.address( 0 ) ) } )
            home = image.section_at( *rva );

        const auto is_native{ [ & ]( const binary::c_address at ) {
            const auto rva{ image.rva_of( at ) };

            return rva && ( !has_vm || ( home != nullptr && home->contains( *rva ) ) );
        } };

        auto handler{ runs.begin( ) };

        for ( std::size_t i{ }; i < steps.size( ); ++i ) {
            while ( handler != runs.end( ) && handler->m_first < i )
                ++handler;

            if ( handler != runs.end( ) && handler->m_first == i )
                if ( const auto vip{ source.at( handler->m_entry ) } )
                    out.push_back( { { handler->m_entry, steps.gpr( i, *vip ) }, i } );

            if ( i == 0 )
                continue;

            const auto here{ steps.address( i ) };
            const auto before{ steps.address( i - 1 ) };

            if ( here <= before && is_native( here ) && is_native( before ) )
                out.push_back( { { here, k_native_vip }, i } );
        }

        return out;
    }

    std::optional< position_t > uncut_repeat(
        const std::span< const position_at_t > positions, const std::set< position_t >& cuts ) {
        std::set< position_t > passed{ };

        for ( const auto& [ position, step ] : positions )
            if ( cuts.contains( position ) )
                passed.clear( );
            else if ( !passed.insert( position ).second )
                return position;

        return std::nullopt;
    }

    std::expected< std::vector< position_at_t >, std::string > positions_of(
        const emulation::c_program& image, const emulation::call_result_t& run ) {
        std::optional< diagnostics::profile::c_scope > ps{ std::in_place, diagnostics::profile::e_stage::trace_split };

        const auto runs{ vmprotect::join( run.m_steps, vmprotect::split( run.m_steps ) ) };

        ps.reset( );

        const auto source{ position_register( run, runs, image ) };

        if ( !source )
            return std::unexpected( source.error( ) );

        ps.emplace( diagnostics::profile::e_stage::loop_detect );

        return trace_positions( image, run.m_steps, runs, *source );
    }

} // namespace devmp::devirt::recovery
