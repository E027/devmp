#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/bytes.hpp"

namespace devmp::binary::pe {

    /// @brief what is wrong with the file, for people
    using error_t = std::string;

    // section characteristics
    inline constexpr std::uint32_t k_code{ 0x20 };
    inline constexpr std::uint32_t k_initialized{ 0x40 };
    inline constexpr std::uint32_t k_uninitialized{ 0x80 };
    inline constexpr std::uint32_t k_execute{ 0x2000'0000 };
    inline constexpr std::uint32_t k_read{ 0x4000'0000 };
    inline constexpr std::uint32_t k_write{ 0x8000'0000 };

    /// @brief indices of the data directories used here
    enum class e_directory : std::uint8_t {
        exports         = 0,
        imports         = 1,
        exceptions      = 3,
        signature       = 4, ///< an offset in the file, not an rva
        relocations     = 5,
        debug           = 6,
        tls             = 9, ///< thread-local storage
        load_config     = 10,
        slots           = 12, ///< the import address table: what the loader makes writable to fill it
        delayed_imports = 13, ///< those the program looks up itself when it first needs them
    };

    /// @brief larger than any real image: a broken SizeOfImage must not allocate everything
    inline constexpr std::uint32_t k_max_image_size{ 512U << 20 };

    struct section_t {
        std::string   m_name{ };
        c_rva         m_rva{ };
        std::uint32_t m_virtual_size{ };
        std::uint32_t m_raw_offset{ };
        std::uint32_t m_raw_size{ };
        std::uint32_t m_characteristics{ };

        [[nodiscard]] bool executable( ) const noexcept { return ( m_characteristics & k_execute ) != 0; }

        [[nodiscard]] bool writable( ) const noexcept { return ( m_characteristics & k_write ) != 0; }

        [[nodiscard]] bool constant( ) const noexcept { return !writable( ) && !executable( ); }

        [[nodiscard]] bool variable( ) const noexcept { return writable( ) && !executable( ); }

        [[nodiscard]] bool contains( const c_rva rva, const std::uint32_t size = 1 ) const noexcept {
            return rva >= m_rva && binary::fits( static_cast< std::uint64_t >( rva - m_rva ), size, m_virtual_size );
        }
    };

    struct directory_t {
        c_rva         m_rva{ };
        std::uint32_t m_size{ };

        /// @brief whether the header names one
        [[nodiscard]] explicit operator bool( ) const noexcept { return m_rva != c_rva{ } && m_size != 0; }
    };

    /// @brief the checksum Windows computes. @p field is where the file stores it, those bytes count as 0
    [[nodiscard]] std::uint32_t checksum( std::span< const std::uint8_t > file, std::uint64_t field ) noexcept;

    /// @brief headers and sections of a PE32+ file for x64. every field is checked against the file before it is used,
    ///        so a broken header is an error and not a read out of bounds
    class c_file {
    public:
        /// @brief the error names the field that is out of range
        [[nodiscard]] static std::expected< c_file, error_t > parse( std::vector< std::uint8_t > bytes );

        [[nodiscard]] static std::expected< c_file, error_t > parse( const std::span< const std::uint8_t > bytes ) {
            return parse( std::vector< std::uint8_t >{ bytes.begin( ), bytes.end( ) } );
        }

        [[nodiscard]] const std::vector< std::uint8_t >& bytes( ) const noexcept { return m_bytes; }

        [[nodiscard]] const std::vector< section_t >& sections( ) const noexcept { return m_sections; }

        [[nodiscard]] c_address base( ) const noexcept { return m_base; }

        [[nodiscard]] c_rva entry( ) const noexcept { return m_entry; }

        [[nodiscard]] std::uint32_t image_size( ) const noexcept { return m_image_size; }

        [[nodiscard]] std::uint32_t headers_size( ) const noexcept { return m_headers_size; }

        [[nodiscard]] bool is_dll( ) const noexcept { return m_dll; }

        /// @brief whether every address in it is listed. a file without them may still have a few: protectors add some
        ///        for themselves
        [[nodiscard]] bool has_relocations( ) const noexcept { return m_has_relocations; }

        /// @brief whether the loader may put it at another address
        [[nodiscard]] bool may_move( ) const noexcept { return m_may_move; }

        /// @brief empty if the header has no such table
        [[nodiscard]] directory_t directory( const std::size_t index ) const noexcept {
            return index < m_directories.size( ) ? m_directories[ index ] : directory_t{ };
        }

        [[nodiscard]] directory_t directory( const e_directory which ) const noexcept {
            return directory( std::to_underlying( which ) );
        }

        /// @brief how many tables the header has room for
        [[nodiscard]] std::size_t directories( ) const noexcept { return m_directories.size( ); }

        /// @brief where the file holds @p size bytes at @p rva, none unless it holds all of them
        [[nodiscard]] std::optional< std::size_t > offset_of( c_rva rva, std::uint64_t size ) const;

        /// @brief offset of the NT headers
        [[nodiscard]] std::size_t headers_at( ) const noexcept { return m_headers_at; }

        /// @brief offset of the section table
        [[nodiscard]] std::size_t section_table_at( ) const noexcept { return m_section_table_at; }

    private:
        c_file( ) = default;

        std::vector< std::uint8_t > m_bytes{ };
        std::vector< section_t >    m_sections{ };
        std::vector< directory_t >  m_directories{ }; ///< as many as the header has
        std::size_t                 m_headers_at{ };
        std::size_t                 m_section_table_at{ };
        c_address                   m_base{ };
        c_rva                       m_entry{ };
        std::uint32_t               m_image_size{ };
        std::uint32_t               m_headers_size{ };
        bool                        m_dll{ };
        bool                        m_has_relocations{ };
        bool                        m_may_move{ };

        [[nodiscard]] std::expected< void, error_t > read_sections( std::uint16_t count );
    };

} // namespace devmp::binary::pe
