#pragma once

#include <cstdint>

#include "symbolic/expr/value.hpp"

namespace devmp::arch::x64 {

    /// @brief PF of @p res: 1 if its low byte has an even number of set bits
    [[nodiscard]] symbolic::c_value parity_of( symbolic::c_value res );

    /// @brief the smallest signed number of @p bytes bytes
    [[nodiscard]] constexpr std::uint64_t smin( const std::uint8_t bytes ) noexcept {
        return std::uint64_t{ 1 } << ( bytes * 8U - 1U );
    }

    [[nodiscard]] constexpr std::uint64_t smax( const std::uint8_t bytes ) noexcept {
        return smin( bytes ) - 1U;
    }

    /// @brief the low @p from bytes of @p x, sign- or zero-extended to @p to bytes
    [[nodiscard]] symbolic::c_value extend( symbolic::c_value x, std::uint8_t from, std::uint8_t to, bool is_signed );

    struct wide_t {
        symbolic::c_value m_lo;
        symbolic::c_value m_hi;
    };

    /// @brief both halves of the product of two operands of @p wb bytes
    [[nodiscard]] wide_t multiply_wide(
        symbolic::c_value a_in, symbolic::c_value b_in, std::uint8_t wb, bool is_signed );

    /// @brief @p x rotated by @p n: to the left if @p first is shl, to the right if it is shr
    [[nodiscard]] symbolic::c_value rotate( symbolic::e_kind first, symbolic::c_value x, symbolic::c_value n );

} // namespace devmp::arch::x64
