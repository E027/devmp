#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"

namespace devmp::binary::pe {

    /// @brief @p file with room in its headers for @p sections more. if it has none, everything behind the headers
    ///        moves on in the file. nothing moves in memory
    /// @return an error if the first section begins too early in memory
    [[nodiscard]] std::expected< c_file, error_t > with_header_room( const c_file& file, std::size_t sections );

    /// @brief changes a PE32+ file: bytes in place, the entry point, new sections, new exception and import tables.
    ///        finish( ) brings the headers up to date
    class c_editor {
    public:
        /// @param filler pads sections with code, others are padded with zeros
        c_editor( c_file file, std::uint8_t filler );

        [[nodiscard]] const c_file& original( ) const noexcept { return m_file; }

        /// @brief where the changed file starts
        [[nodiscard]] c_rva entry( ) const noexcept { return m_entry; }

        void set_entry( const c_rva rva ) noexcept { m_entry = rva; }

        /// @brief of the changed file
        [[nodiscard]] directory_t directory( const e_directory which ) const {
            const auto changed{ m_directories.find( which ) };
            return changed != m_directories.end( ) ? changed->second : m_file.directory( which );
        }

        /// @brief an error if the headers have no place for it
        [[nodiscard]] std::expected< void, error_t > set_directory( e_directory which, directory_t place );

        /// @brief an error if the file does not hold these bytes, as for zero-initialised data
        [[nodiscard]] std::expected< void, error_t > write( c_rva rva, std::span< const std::uint8_t > bytes );

        /// @brief the same with @p size times @p value
        [[nodiscard]] std::expected< void, error_t > fill( c_rva rva, std::uint32_t size, std::uint8_t value );

        /// @brief relocates the file to @p base as the loader would. an error if it has no relocations or does not hold
        ///        one of the addresses
        [[nodiscard]] std::expected< void, error_t > rebase( c_address base );

        /// @brief where the next section will go: code that refers to the image has to know before it is appended
        [[nodiscard]] c_rva next_section( ) const { return c_rva{ static_cast< std::uint32_t >( end( ) ) }; }

        /// @brief adds a section at next_section( ) and returns its rva. @p name is cut to eight characters. an error
        ///        if the headers have no room or the image gets too large
        [[nodiscard]] std::expected< c_rva, error_t > append_section(
            std::string_view name, std::vector< std::uint8_t > bytes, std::uint32_t characteristics );

        /// @brief drops everything from @p end on, zeros, from the last section the file has now. the image stays as it
        ///        is
        void shorten_last_section( c_rva end );

        /// @brief puts @p table, which has to be sorted, behind the last section added and makes it the exception
        ///        table. the old one stays in the file unused
        [[nodiscard]] std::expected< directory_t, error_t > replace_exception_table(
            std::span< const function_t > table );

        /// @brief puts an import table behind the last section added and fills the slots of @p imports, which have to
        ///        be in the original file. neighbours of one DLL get a common entry
        /// @param keep the imports the file has now stay in front of them
        [[nodiscard]] std::expected< void, error_t > write_imports( std::span< const import_t > imports, bool keep );

        /// @brief the changed file. new sections drop the signature, which would be wrong, and a checksum is only made
        ///        anew if there was one
        [[nodiscard]] std::vector< std::uint8_t > finish( ) &&;

        /// @brief whether the headers at @p rva may differ in a changed file: the fields finish( ) writes and what is
        ///        behind the section table
        [[nodiscard]] static bool may_change( std::span< const std::uint8_t > image, c_rva rva, std::uint32_t size );

    private:
        struct added_t {
            std::string                 m_name{ };
            c_rva                       m_rva{ };
            std::uint32_t               m_characteristics{ };
            std::vector< std::uint8_t > m_bytes{ };
        };

        c_file                               m_file;
        std::vector< std::uint8_t >          m_bytes;
        std::vector< added_t >               m_added{ };
        c_rva                                m_entry{ };
        std::map< e_directory, directory_t > m_directories{ }; ///< the changed ones
        std::optional< std::uint32_t >       m_last_size{ };   ///< in the file, of the last section it has now
        std::uint32_t                        m_section_alignment{ };
        std::uint32_t                        m_file_alignment{ };
        std::uint8_t                         m_filler{ };

        /// @brief end of the last section, aligned. 64 bits, because a broken file can have any raw size
        [[nodiscard]] std::uint64_t end( ) const;

        /// @brief adds @p table to the last section added, aligned, and returns its place
        [[nodiscard]] std::expected< directory_t, error_t > append_table( std::span< const std::uint8_t > table );

        /// @brief cuts the last section to m_last_size
        void apply_last_size( );

        /// @brief cuts off what is appended behind the last section
        [[nodiscard]] std::vector< std::uint8_t > take_appended( );

        [[nodiscard]] std::uint8_t padding( const std::uint32_t characteristics ) const noexcept {
            return ( characteristics & k_execute ) != 0 ? m_filler : std::uint8_t{ };
        }
    };

} // namespace devmp::binary::pe
