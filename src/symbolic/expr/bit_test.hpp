#pragma once

#include <cstdint>
#include <optional>

#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/known_bits.hpp"

namespace devmp::symbolic {

    enum class e_bits_asked : std::uint8_t {
        decide,   ///< only whether one of them is set matters. any comparison is simpler than what computes them
        are_part, ///< they are part of a value. a bit of a single sum may stay as it is
    };

    /// @brief whether any of the bits @p bits of @p e is set, as one comparison, or as a constant if the answer is
    ///        always the same. none if it is not that simple
    /// @param known of the expressions in @p arena
    /// @note code without a flags register computes the flags itself: a is below b where ( ~a & b ) | ( ( ~a | b ) & (
    ///       a - b ) ) has its sign bit, and x is 0 where ~x & ( x - 1 ) has it
    [[nodiscard]] std::optional< id_t > bit_test(
        c_arena& arena, c_known_bits& known, id_t e, std::uint64_t bits, e_bits_asked asked );

} // namespace devmp::symbolic
