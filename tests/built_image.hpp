#pragma once

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::tests {

    using bytes_t = std::vector< std::uint8_t >;

    inline constexpr std::uint32_t k_text{ 0x1000 };
    inline constexpr std::uint32_t k_pdata{ 0x2000 };
    inline constexpr std::uint32_t k_other{ 0x3000 };
    inline constexpr std::uint32_t k_section_size{ 0x1000 };

    /// the function under test, at the start of the code
    inline constexpr binary::c_rva k_function{ k_text };

    template < class T >
    void put( bytes_t& out, const std::size_t at, const T& value ) {
        std::memcpy( out.data( ) + at, &value, sizeof( T ) );
    }

    /// @brief a PE32+ file with the code @p text, and @p other in an executable section named fothk. file offsets are
    ///        the same as RVAs
    /// @param body the size of the function at the start of @p text, for its unwind data. 0 for a function without
    [[nodiscard]] inline bytes_t file_of( const bytes_t& text, const std::uint32_t body, const bytes_t& other ) {
        using namespace binary::windows;

        constexpr std::uint32_t k_code{ 0x6000'0020 };
        constexpr std::uint32_t k_data{ 0x4000'0040 };
        constexpr std::int32_t  k_nt{ 0x80 };
        bytes_t                 out( k_other + k_section_size );

        pe_dos_header_t dos{ };

        dos.m_magic     = k_pe_dos_signature;
        dos.m_nt_offset = k_nt;

        put( out, 0, dos );

        pe_nt_headers64_t nt{ };

        nt.m_signature                    = k_pe_nt_signature;
        nt.m_file.m_machine               = 0x8664;
        nt.m_file.m_section_count         = 3;
        nt.m_file.m_optional_header_size  = sizeof( nt.m_optional );
        nt.m_optional.m_magic             = 0x20B;
        nt.m_optional.m_image_base        = 0x1'4000'0000;
        nt.m_optional.m_image_size        = static_cast< std::uint32_t >( out.size( ) );
        nt.m_optional.m_headers_size      = 0x400;
        nt.m_optional.m_section_alignment = k_section_size;
        nt.m_optional.m_file_alignment    = 0x200;
        nt.m_optional.m_entry_point       = k_text;
        nt.m_optional.m_directory_count   = 16;

        if ( body != 0 ) {
            nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ].m_virtual_address =
                k_pdata;
            nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ].m_size = 12;

            put( out, k_pdata, k_text );
            put( out, k_pdata + 4, k_text + body );
        }

        put( out, k_nt, nt );

        const auto section{ [ & ](
                                const std::size_t index, const char* name, const std::uint32_t rva,
                                const std::uint32_t characteristics ) {
            pe_section_header_t header{ };
            std::memcpy( header.m_name, name, std::strlen( name ) );

            header.m_virtual_address = rva;
            header.m_virtual_size    = k_section_size;
            header.m_raw_pointer     = rva;
            header.m_raw_size        = k_section_size;
            header.m_characteristics = characteristics;

            put( out, k_nt + sizeof( nt ) + index * sizeof( header ), header );
        } };

        section( 0, ".text", k_text, k_code );
        section( 1, ".pdata", k_pdata, k_data );
        section( 2, "fothk", k_other, k_code );

        std::ranges::copy( text, out.begin( ) + k_text );
        std::ranges::copy( other, out.begin( ) + k_other );

        return out;
    }

    /// @brief @p file with @p change made to its headers
    [[nodiscard]] bytes_t with_headers(
        bytes_t file, const std::invocable< binary::windows::pe_nt_headers64_t& > auto& change ) {
        binary::windows::pe_dos_header_t   dos{ };
        binary::windows::pe_nt_headers64_t nt{ };

        std::memcpy( &dos, file.data( ), sizeof( dos ) );
        std::memcpy( &nt, &file[ static_cast< std::size_t >( dos.m_nt_offset ) ], sizeof( nt ) );

        change( nt );

        put( file, static_cast< std::size_t >( dos.m_nt_offset ), nt );

        return file;
    }

} // namespace devmp::tests
