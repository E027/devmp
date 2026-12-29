#pragma once

#include <cstdint>

namespace devmp::binary::pe {

    /// @brief operations of an UNWIND_CODE
    enum class e_unwind_operation : std::uint8_t {
        push            = 0,
        large           = 1,
        small           = 2,
        set_frame       = 3,
        save            = 4,
        save_far        = 5,
        epilogue        = 6, ///< version 2 only: where an epilogue is, takes no stack
        save_vector     = 8,
        save_vector_far = 9,
    };

    /// @brief UNWIND_CODE. some operations use the next slots for a size or an offset
    struct unwind_code_t {
        std::uint8_t m_end{ };  ///< of the instruction, from the start of the function
        std::uint8_t m_what{ }; ///< the operation in the low half, a register or a small number in the high one

        [[nodiscard]] constexpr e_unwind_operation operation( ) const noexcept {
            return static_cast< e_unwind_operation >( m_what & 0xFU );
        }

        [[nodiscard]] constexpr std::uint8_t info( ) const noexcept {
            return static_cast< std::uint8_t >( m_what >> 4U );
        }
    };

    inline constexpr std::uint32_t k_unwind_slot{ sizeof( unwind_code_t ) };

    inline constexpr unsigned k_has_handler{ 0x3U << 3U }; ///< UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER
    inline constexpr unsigned k_chained{ 0x4U << 3U };     ///< UNW_FLAG_CHAININFO: a part of another entry's function

    /// @brief UNWIND_INFO without its codes
    struct unwind_head_t {
        std::uint8_t m_version_and_flags{ };
        std::uint8_t m_prologue_size{ };
        std::uint8_t m_codes{ };
        std::uint8_t m_frame_register{ };

        [[nodiscard]] constexpr bool has_handler( ) const noexcept {
            return ( m_version_and_flags & k_has_handler ) != 0;
        }

        [[nodiscard]] constexpr bool is_chained( ) const noexcept { return ( m_version_and_flags & k_chained ) != 0; }
    };

    /// @brief distance from @p head to what follows the codes, which are padded to an even number
    [[nodiscard]] constexpr std::uint32_t codes_end( const unwind_head_t& head ) noexcept {
        return static_cast< std::uint32_t >( sizeof( head ) ) + ( ( head.m_codes + 1U ) & ~1U ) * k_unwind_slot;
    }

} // namespace devmp::binary::pe
