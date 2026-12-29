#include "memory.hpp"

#include <algorithm>
#include <optional>
#include <ranges>
#include <utility>

namespace devmp::devirt::replay {

    std::vector< region_t > regions_of( std::vector< binary::cell_t > cells ) {
        std::ranges::sort( cells );

        std::vector< region_t > out{ };

        for ( const auto& [ address, size ] : cells ) {
            if ( !out.empty( ) && address <= out.back( ).m_end )
                out.back( ).m_end = std::max( out.back( ).m_end, address + size );
            else
                out.push_back( { address, address + size } );
        }

        return out;
    }

    void set_constant_memory(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        const binary::c_address     page_at,
        std::vector< std::uint8_t > page ) {
        // without the page: the solver goes through these ranges to find tables, and those are only in the image
        std::vector< symbolic::c_arena::range_t > ranges{ };

        for ( const auto& s : image.sections( ) )
            if ( s.constant( ) && s.m_virtual_size != 0 )
                ranges.emplace_back( image.address_of( s.m_rva ).value( ), s.m_virtual_size );

        arena.set_constant_memory(
            [ &image, page_at, page = std::move( page ) ]( const std::uint64_t at, const std::uint8_t size )
                -> std::optional< std::uint64_t > {
                const binary::c_address address{ at };

                if ( const auto v{ binary::read_number( page, address - page_at, size ) } )
                    return v;

                const auto* const s{ image.section_of( address ) };

                return s != nullptr && s->constant( ) ? image.read_number( address, size ) : std::nullopt;
            },
            std::move( ranges ) );
    }

    arch::x64::snapshot_t first_reads( const emulation::call_result_t& call ) {
        arch::x64::snapshot_t snapshot{ };

        for ( const auto& access : call.m_accesses )
            if ( !access.m_write && access.has_value( ) )
                for ( const auto at : binary::bytes_at( access.m_address, access.m_size ) )
                    snapshot.try_emplace( at, access.byte_at( at ) );

        return snapshot;
    }

} // namespace devmp::devirt::replay
