#include "file.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <format>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::binary::pe {

    namespace {

        using namespace binary::windows;

        constexpr std::uint16_t k_is_dll{ 0x2000 };        // IMAGE_FILE_DLL
        constexpr std::uint16_t k_has_no_relocations{ 1 }; // IMAGE_FILE_RELOCS_STRIPPED
        constexpr std::uint16_t k_is_movable{ 0x40 };      // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE

    } // namespace

    std::uint32_t checksum( const std::span< const std::uint8_t > file, const std::uint64_t field ) noexcept {
        std::uint64_t sum{ };

        for ( std::size_t i{ }; i < file.size( ); ++i )
            if ( i < field || i - field >= sizeof( std::uint32_t ) )
                sum += static_cast< std::uint64_t >( file[ i ] ) << ( i % 2 * 8 );

        // 16-bit words, with the carries added back in
        while ( sum > 0xFFFF )
            sum = ( sum & 0xFFFF ) + ( sum >> 16U );

        return static_cast< std::uint32_t >( sum + file.size( ) );
    }

    std::expected< c_file, error_t > c_file::parse( std::vector< std::uint8_t > bytes ) {
        const auto dos{ read< pe_dos_header_t >( bytes, 0 ) };

        if ( !dos || dos->m_magic != k_pe_dos_signature || dos->m_nt_offset < 0 )
            return std::unexpected( "not a PE file: no MZ header" );

        const auto at{ static_cast< std::size_t >( dos->m_nt_offset ) };
        const auto nt{ read< pe_nt_headers64_t >( bytes, at ) };

        if ( !nt || nt->m_signature != k_pe_nt_signature )
            return std::unexpected( "not a PE file: e_lfanew does not point at a PE signature" );

        if ( nt->m_file.m_machine != k_pe_machine_x64 )
            return std::unexpected(
                std::format( "machine 0x{:X} is not AMD64; only x64 images are supported", nt->m_file.m_machine ) );

        const auto& optional{ nt->m_optional };

        if ( optional.m_magic != k_pe_magic64 )
            return std::unexpected( "optional header is not PE32+" );

        // the optional header may be shorter than the structure read here, the rest belongs to the section table then
        constexpr auto    k_fixed{ offsetof( pe_optional_header64_t, m_directories ) };
        const std::size_t declared{ nt->m_file.m_optional_header_size };

        if ( declared < k_fixed )
            return std::unexpected( "optional header is truncated" );

        if ( optional.m_image_size == 0 || optional.m_image_size > k_max_image_size )
            return std::unexpected( std::format( "SizeOfImage 0x{:X} is out of range", optional.m_image_size ) );

        if ( optional.m_entry_point >= optional.m_image_size )
            return std::unexpected(
                std::format( "entry point RVA 0x{:X} lies outside the image", optional.m_entry_point ) );

        c_file out{ };

        out.m_bytes            = std::move( bytes );
        out.m_headers_at       = at;
        out.m_section_table_at = at + offsetof( pe_nt_headers64_t, m_optional ) + declared;
        out.m_base             = c_address{ optional.m_image_base };
        out.m_entry            = c_rva{ optional.m_entry_point };
        out.m_image_size       = optional.m_image_size;
        out.m_headers_size     = optional.m_headers_size;
        out.m_dll              = ( nt->m_file.m_characteristics & k_is_dll ) != 0;
        out.m_has_relocations  = ( nt->m_file.m_characteristics & k_has_no_relocations ) == 0;
        out.m_may_move         = ( optional.m_dll_characteristics & k_is_movable ) != 0 && out.m_has_relocations;

        const auto held{ std::min< std::size_t >( { optional.m_directory_count,
                                                    ( declared - k_fixed ) / sizeof( pe_data_directory_t ),
                                                    k_pe_directory_count } ) };

        for ( const auto& d : std::span{ optional.m_directories }.first( held ) )
            out.m_directories.push_back( { c_rva{ d.m_virtual_address }, d.m_size } );

        if ( const auto r{ out.read_sections( nt->m_file.m_section_count ) }; !r )
            return std::unexpected( r.error( ) );

        return out;
    }

    std::expected< void, error_t > c_file::read_sections( const std::uint16_t count ) {
        const auto headers{ read_table< pe_section_header_t >( m_bytes, m_section_table_at, count ) };

        if ( !headers )
            return std::unexpected( "section table runs past the end of the file" );

        m_sections.reserve( count );

        for ( const auto& header : *headers ) {
            section_t s{ .m_name            = std::string{ header.name( ) },
                         .m_rva             = c_rva{ header.m_virtual_address },
                         .m_virtual_size    = header.m_virtual_size,
                         .m_raw_offset      = header.m_raw_pointer,
                         .m_raw_size        = header.m_raw_size,
                         .m_characteristics = header.m_characteristics };

            // zero means as large as the raw data, some linkers and packers rely on it
            if ( s.m_virtual_size == 0 )
                s.m_virtual_size = s.m_raw_size;

            if ( !fits( s.m_rva.value( ), s.m_virtual_size, m_image_size ) )
                return std::unexpected(
                    std::format( "section {} at RVA 0x{:X} lies outside SizeOfImage", s.m_name, s.m_rva ) );

            m_sections.push_back( std::move( s ) );
        }

        return { };
    }

    std::optional< std::size_t > c_file::offset_of( const c_rva rva, const std::uint64_t size ) const {
        for ( const auto& s : m_sections ) {
            if ( rva < s.m_rva )
                continue;

            const auto within{ static_cast< std::size_t >( rva - s.m_rva ) };

            if ( fits( within, size, s.m_raw_size ) && fits( s.m_raw_offset, s.m_raw_size, m_bytes.size( ) ) )
                return s.m_raw_offset + within;
        }

        return std::nullopt;
    }

} // namespace devmp::binary::pe
