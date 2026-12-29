#include "editor.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <format>
#include <tuple>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::binary::pe {

    namespace {

        using namespace binary::windows;

        constexpr std::uint32_t k_max_file_alignment{ 0x10000 }; ///< the largest the format allows

        /// @brief whether the place behind the section table is unused: zeros, or the header of a removed section,
        ///        which strip tools leave there
        [[nodiscard]] bool is_free( const std::span< const std::uint8_t > bytes, const std::uint32_t alignment ) {
            constexpr std::uint32_t k_contents{ k_code | k_initialized | k_uninitialized };

            if ( std::ranges::all_of( bytes, []( const auto b ) { return b == 0; } ) )
                return true;

            const auto h{ read< pe_section_header_t >( bytes, 0 ) };

            return h
                && h->m_name[ 0 ] != '\0'
                && h->m_virtual_size != 0
                && h->m_virtual_address != 0
                && h->m_virtual_address % alignment == 0
                && h->m_relocation_count == 0
                && h->m_line_number_count == 0
                && ( h->m_characteristics & k_contents ) != 0;
        }

        /// @brief the NT headers, which c_file::parse has already checked
        [[nodiscard]] pe_nt_headers64_t headers_of( const c_file& file, const std::span< const std::uint8_t > bytes ) {
            return *read< pe_nt_headers64_t >( bytes, file.headers_at( ) );
        }

    } // namespace

    c_editor::c_editor( c_file file, const std::uint8_t filler )
        : m_file{ std::move( file ) },
          m_bytes{ m_file.bytes( ) },
          m_filler{ filler } {
        const auto nt{ headers_of( m_file, m_bytes ) };

        m_section_alignment = std::max( nt.m_optional.m_section_alignment, 1U );
        m_file_alignment    = std::max( nt.m_optional.m_file_alignment, 1U );
    }

    std::expected< void, error_t > c_editor::write( const c_rva rva, const std::span< const std::uint8_t > bytes ) {
        const auto at{ m_file.offset_of( rva, bytes.size( ) ) };

        if ( !at )
            return std::unexpected( std::format( "the file does not hold {} bytes at {:#x}", bytes.size( ), rva ) );

        std::ranges::copy( bytes, m_bytes.begin( ) + static_cast< std::ptrdiff_t >( *at ) );
        return { };
    }

    std::expected< void, error_t > c_editor::fill(
        const c_rva rva, const std::uint32_t size, const std::uint8_t value ) {
        const auto at{ m_file.offset_of( rva, size ) };

        if ( !at )
            return std::unexpected( std::format( "the file does not hold {} bytes at {:#x}", size, rva ) );

        std::fill_n( m_bytes.begin( ) + static_cast< std::ptrdiff_t >( *at ), size, value );
        return { };
    }

    std::expected< void, error_t > c_editor::rebase( const c_address base ) {
        if ( !m_file.has_relocations( ) )
            return std::unexpected( "it can be nowhere else: it was linked without relocations" );

        const auto fields{ c_image::map( m_file ).relocations( ) };

        if ( !fields )
            return std::unexpected( fields.error( ) );

        const auto distance{ base - m_file.base( ) };

        for ( const auto rva : *fields ) {
            const auto at{ m_file.offset_of( rva, sizeof( std::uint64_t ) ) };
            const auto address{ at ? read< std::uint64_t >( m_bytes, *at ) : std::nullopt };

            if ( !address )
                return std::unexpected( std::format( "the file does not hold the address at {:#x}", rva ) );

            std::ignore = binary::write( m_bytes, *at, *address + distance );
        }

        auto nt{ headers_of( m_file, m_bytes ) };

        nt.m_optional.m_image_base = base.value( );

        std::ignore = binary::write( m_bytes, m_file.headers_at( ), nt );

        return { };
    }

    std::uint64_t c_editor::end( ) const {
        std::uint64_t out{ m_file.headers_size( ) };

        // the loader goes by the virtual size and refuses a gap before the next section
        for ( const auto& s : m_file.sections( ) )
            out = std::max(
                out, std::uint64_t{ s.m_rva.value( ) } + ( s.m_virtual_size != 0 ? s.m_virtual_size : s.m_raw_size ) );

        for ( const auto& s : m_added )
            out = std::max( out, std::uint64_t{ s.m_rva.value( ) } + s.m_bytes.size( ) );

        return align_up( out, m_section_alignment );
    }

    std::expected< c_rva, error_t > c_editor::append_section(
        const std::string_view name, std::vector< std::uint8_t > bytes, const std::uint32_t characteristics ) {
        constexpr auto k_header{ sizeof( pe_section_header_t ) };
        const auto header{ m_file.section_table_at( ) + k_header * ( m_file.sections( ).size( ) + m_added.size( ) ) };
        const std::size_t room{ std::min< std::size_t >( m_file.headers_size( ), m_bytes.size( ) ) };

        if ( !fits( header, k_header, room )
             || !is_free( std::span{ m_bytes }.subspan( header, k_header ), m_section_alignment ) )
            return std::unexpected( "no room in the headers for one more section" );

        if ( m_file_alignment > k_max_file_alignment )
            return std::unexpected( std::format( "a file alignment of {:#x}", m_file_alignment ) );

        const auto rva{ next_section( ) };

        if ( !fits( end( ), align_up( bytes.size( ), m_section_alignment ), k_max_image_size ) )
            return std::unexpected( "the image becomes too large" );

        m_added.push_back(
            { std::string{ name.substr( 0, k_pe_section_name_size ) }, rva, characteristics, std::move( bytes ) } );

        return rva;
    }

    std::expected< directory_t, error_t > c_editor::replace_exception_table(
        const std::span< const function_t > table ) {
        constexpr std::size_t k_alignment{ 16 };

        if ( m_added.empty( ) )
            return std::unexpected( "no section was added to hold the exception table" );

        if ( m_file.directories( ) <= std::to_underlying( e_directory::exceptions ) )
            return std::unexpected( "the headers have no place for an exception table" );

        auto& [ name, rva, characteristics, bytes ]{ m_added.back( ) };

        if ( !fits( end( ), align_up( table.size_bytes( ) + k_alignment, m_section_alignment ), k_max_image_size ) )
            return std::unexpected( "the image becomes too large" );

        bytes.resize( align_up( bytes.size( ), k_alignment ), padding( characteristics ) );

        const directory_t out{ rva + static_cast< std::uint32_t >( bytes.size( ) ),
                               static_cast< std::uint32_t >( table.size_bytes( ) ) };
        const auto        first{ bytes.size( ) };

        bytes.resize( first + table.size_bytes( ) );

        if ( !table.empty( ) )
            std::memcpy( &bytes[ first ], table.data( ), table.size_bytes( ) );

        m_functions = out;

        return out;
    }

    std::vector< std::uint8_t > c_editor::take_appended( ) {
        std::size_t end{ m_file.headers_size( ) };

        for ( const auto& s : m_file.sections( ) )
            if ( s.m_raw_size != 0 )
                end = std::max( end, std::size_t{ s.m_raw_offset } + s.m_raw_size );

        if ( end >= m_bytes.size( ) )
            return { };

        const auto                  from{ m_bytes.begin( ) + static_cast< std::ptrdiff_t >( end ) };
        std::vector< std::uint8_t > out{ from, m_bytes.end( ) };

        m_bytes.erase( from, m_bytes.end( ) );

        return out;
    }

    bool c_editor::may_change(
        const std::span< const std::uint8_t > image, const c_rva rva, const std::uint32_t size ) {
        const auto dos{ read< pe_dos_header_t >( image, 0 ) };
        const auto at{ dos ? static_cast< std::uint32_t >( dos->m_nt_offset ) : 0U };
        const auto nt{ read< pe_nt_headers64_t >( image, at ) };

        if ( !nt )
            return false;

        struct field_t {
            std::uint64_t m_at{ }; ///< from the NT headers on
            std::uint64_t m_size{ };
        };

        constexpr auto k_file{ offsetof( pe_nt_headers64_t, m_file ) };
        constexpr auto k_optional{ offsetof( pe_nt_headers64_t, m_optional ) };
        constexpr auto k_table{ sizeof( pe_data_directory_t ) };
        constexpr auto k_tables{ k_optional + offsetof( pe_optional_header64_t, m_directories ) };

        constexpr std::array k_fields{
            field_t{ k_file + offsetof( pe_file_header_t, m_section_count ),
                     sizeof( pe_file_header_t::m_section_count ) },
            field_t{ k_file + offsetof( pe_file_header_t, m_symbol_table ),
                     sizeof( pe_file_header_t::m_symbol_table ) },
            field_t{ k_optional + offsetof( pe_optional_header64_t, m_image_size ),
                     sizeof( pe_optional_header64_t::m_image_size ) },
            field_t{ k_optional + offsetof( pe_optional_header64_t, m_checksum ),
                     sizeof( pe_optional_header64_t::m_checksum ) },
            field_t{ k_tables + std::to_underlying( e_directory::exceptions ) * k_table, k_table },
            field_t{ k_tables + std::to_underlying( e_directory::signature ) * k_table, k_table },
        };

        const std::uint64_t begin{ rva.value( ) };
        const auto          sections_end{ at
                                          + k_optional
                                          + nt->m_file.m_optional_header_size
                                          + nt->m_file.m_section_count * sizeof( pe_section_header_t ) };

        return begin + size > sections_end || std::ranges::any_of( k_fields, [ begin, size, at ]( const field_t f ) {
                   return begin < at + f.m_at + f.m_size && at + f.m_at < begin + size;
               } );
    }

    std::vector< std::uint8_t > c_editor::finish( ) && {
        // programs find data appended to their file from its end or behind the last section, so it has to stay last
        const auto appended{ m_added.empty( ) ? std::vector< std::uint8_t >{ } : take_appended( ) };
        const auto appended_at{ m_bytes.size( ) };

        std::vector< pe_section_header_t > headers{ };

        for ( const auto& s : m_added ) {
            const auto raw{ align_up( m_bytes.size( ), m_file_alignment ) };
            const auto raw_size{ align_up( s.m_bytes.size( ), m_file_alignment ) };

            auto& header{ headers.emplace_back( ) };

            std::ranges::copy( s.m_name, header.m_name );

            header.m_virtual_size    = static_cast< std::uint32_t >( s.m_bytes.size( ) );
            header.m_virtual_address = s.m_rva.value( );
            header.m_raw_size        = static_cast< std::uint32_t >( raw_size );
            header.m_raw_pointer     = static_cast< std::uint32_t >( raw );
            header.m_characteristics = s.m_characteristics;

            m_bytes.resize( raw );
            m_bytes.append_range( s.m_bytes );
            m_bytes.resize( raw + raw_size, padding( s.m_characteristics ) );
        }

        auto  nt{ headers_of( m_file, m_bytes ) };
        auto& directories{ nt.m_optional.m_directories };

        if ( m_functions )
            directories[ std::to_underlying( e_directory::exceptions ) ] = { m_functions->m_rva.value( ),
                                                                             m_functions->m_size };

        if ( !m_added.empty( ) ) {
            nt.m_file.m_section_count  = static_cast< std::uint16_t >( nt.m_file.m_section_count + m_added.size( ) );
            nt.m_optional.m_image_size = std::max( nt.m_optional.m_image_size, next_section( ).value( ) );

            if ( constexpr auto k_signature{ std::to_underlying( e_directory::signature ) };
                 m_file.directories( ) > k_signature )
                directories[ k_signature ] = { };

            if ( auto& symbols{ nt.m_file.m_symbol_table }; symbols >= appended_at )
                symbols += static_cast< std::uint32_t >( m_bytes.size( ) - appended_at );
        }

        // the section headers go last: a short optional header leaves the end of nt lying over the section table
        const auto at{ m_file.headers_at( ) };
        std::ignore = binary::write( m_bytes, at, nt );

        for ( auto place{ m_file.section_table_at( ) + sizeof( pe_section_header_t ) * m_file.sections( ).size( ) };
              const auto& header : headers ) {
            std::ignore = binary::write( m_bytes, place, header );

            place += sizeof( header );
        }

        m_bytes.append_range( appended );

        // a file without a checksum gets none: only drivers need one
        if ( nt.m_optional.m_checksum != 0 ) {
            constexpr auto k_field{ offsetof( pe_nt_headers64_t, m_optional )
                                    + offsetof( pe_optional_header64_t, m_checksum ) };

            std::ignore = binary::write( m_bytes, at + k_field, checksum( m_bytes, at + k_field ) );
        }

        return std::move( m_bytes );
    }

} // namespace devmp::binary::pe
