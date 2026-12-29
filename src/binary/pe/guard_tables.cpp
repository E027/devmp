#include "guard_tables.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <span>
#include <utility>

#include "binary/windows/pe.hpp"

namespace devmp::binary::pe {

    std::vector< directory_t > guard_tables( const c_file& file ) {
        using windows::pe_load_config64_t;

        const auto at{ file.directory( e_directory::load_config ) };
        const auto offset{ file.offset_of( at.m_rva, sizeof( std::uint32_t ) ) };

        if ( !at || !offset )
            return { };

        // older linkers write a shorter structure. its first field is its size
        const auto rest{ std::span{ file.bytes( ) }.subspan( *offset ) };
        const auto size{ std::min< std::size_t >(
            { read< std::uint32_t >( rest, 0 ).value_or( 0 ), rest.size( ), sizeof( pe_load_config64_t ) } ) };

        pe_load_config64_t config{ };
        std::memcpy( &config, rest.data( ), size );

        const auto entry{ sizeof( std::uint32_t ) + ( config.m_guard_flags >> windows::k_guard_extra_shift ) };

        std::vector< directory_t > out{ };

        for ( const auto& t : { config.m_functions, config.m_imports, config.m_long_jumps, config.m_continuations } ) {
            const auto rva{ t.m_address - file.base( ).value( ) };
            const auto bytes{ t.m_count * entry };

            if ( t.m_address >= file.base( ).value( )
                 && t.m_count != 0
                 && t.m_count < file.image_size( )
                 && fits( rva, bytes, file.image_size( ) ) )
                out.emplace_back( c_rva{ static_cast< std::uint32_t >( rva ) }, static_cast< std::uint32_t >( bytes ) );
        }

        return out;
    }

} // namespace devmp::binary::pe
