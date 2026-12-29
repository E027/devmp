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

namespace devmp::binary::pe::object {

    /// @brief unwind data of one function, as offsets in the block
    struct unwind_t {
        std::uint32_t m_begin{ };
        std::uint32_t m_end{ };
        std::uint32_t m_data{ };
    };

    /// @brief a function of the block, or a place that refers to a symbol
    struct symbol_t {
        std::string m_name{ };
        std::size_t m_at{ }; ///< offset in the block
    };

    struct block_t {
        std::vector< std::uint8_t > m_bytes{ };
        std::size_t                 m_code_size{ }; ///< code comes first, constants behind it

        /// those defined here
        std::vector< symbol_t > m_functions{ };

        /// @brief rel32 fields that refer to something outside of the block. they already hold what has to be added to
        ///        the symbol
        std::vector< symbol_t > m_references{ };

        /// @brief 4-byte fields that become an rva. they already hold the distance from the symbol, and one without a
        ///        name is counted from the start of the block
        std::vector< symbol_t > m_rva_references{ };

        std::vector< unwind_t > m_unwind{ }; ///< in order; a function that calls nothing has none

        /// @brief offset of the function, if the block defines it
        [[nodiscard]] std::optional< std::size_t > entry( std::string_view name ) const;

        [[nodiscard]] std::vector< std::size_t > references_to( std::string_view symbol ) const;

        /// @brief what is added to the symbol by the reference at @p at. negative if a constant follows the field,
        ///        because the instruction ends behind that
        [[nodiscard]] std::int64_t addend( std::size_t at ) const;

        /// @brief offset of the data for the exception handler of @p u, none if it has no handler
        [[nodiscard]] std::optional< std::size_t > handler_data( const unwind_t& u ) const;

        /// @brief has the frames found by rsp instead of a frame register, which a callee may leave wrong when an
        ///        exception passes: VMProtect's code does
        /// @note only valid if rsp does not change behind the prologue
        void drop_frame_registers( );

        /// @brief gives every function the exception handler at @p code, an rva of the final image, and @p data for it
        void add_handler( c_rva code, std::span< const std::uint8_t > data );
    };

    /// @brief the sections of an object file one after another, code first, with the references between them resolved.
    ///        those to @p external are collected in the block
    /// @param filler goes between the sections
    /// @return an error if the block could not work at any multiple of 16: it has an absolute reference, an unknown
    ///         symbol or writable data
    [[nodiscard]] std::expected< block_t, error_t > lay_out(
        std::span< const std::uint8_t >     bytes,
        std::uint8_t                        filler,
        std::span< const std::string_view > external = { } );

} // namespace devmp::binary::pe::object
