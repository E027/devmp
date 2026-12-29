#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"

namespace devmp::binary::pe {

    /// @brief changes a PE32+ file: bytes in place, new sections, a new exception table. finish( ) brings the headers
    ///        up to date
    class c_editor {
    public:
        /// @param filler pads sections with code, others are padded with zeros
        c_editor( c_file file, std::uint8_t filler );

        [[nodiscard]] const c_file& original( ) const noexcept { return m_file; }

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

        /// @brief puts @p table, which has to be sorted, behind the last section added and makes it the exception
        ///        table. the old one stays in the file unused
        [[nodiscard]] std::expected< directory_t, error_t > replace_exception_table(
            std::span< const function_t > table );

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

        c_file                       m_file;
        std::vector< std::uint8_t >  m_bytes;
        std::vector< added_t >       m_added{ };
        std::optional< directory_t > m_functions{ };
        std::uint32_t                m_section_alignment{ };
        std::uint32_t                m_file_alignment{ };
        std::uint8_t                 m_filler{ };

        /// @brief end of the last section, aligned. 64 bits, because a broken file can have any raw size
        [[nodiscard]] std::uint64_t end( ) const;

        /// @brief cuts off what is appended behind the last section
        [[nodiscard]] std::vector< std::uint8_t > take_appended( );

        [[nodiscard]] std::uint8_t padding( const std::uint32_t characteristics ) const noexcept {
            return ( characteristics & k_execute ) != 0 ? m_filler : std::uint8_t{ };
        }
    };

} // namespace devmp::binary::pe
