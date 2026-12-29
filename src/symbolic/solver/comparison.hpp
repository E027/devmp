#pragma once

#include <cstddef>
#include <optional>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::symbolic::solver {

    /// @brief one comparison that equals the 0/1 condition @p c for all values of @p symbols: of an input with a
    ///        number, or of two inputs, one of which may have a number added
    /// @note the virtual machine computes the flags and picks a branch by arithmetic on them. what the source compared
    ///       is guessed here from values of the condition, and the guess is proven
    [[nodiscard]] std::optional< id_t > simple_condition( c_arena& arena, const symbols_t& symbols, id_t c );

    /// @brief the same with a new @p blaster of the caller, who wants to limit the work or to know how much it was
    [[nodiscard]] std::optional< id_t > simple_condition( c_arena& arena, c_bit_blaster& blaster, id_t c );

    /// @brief the same, or 0 or 1 if @p c is always that
    /// @param max_named symbols in @p c. it may depend on fewer: flags of earlier comparisons are masked out, but still
    ///        there
    [[nodiscard]] std::optional< id_t > comparison_or_constant(
        c_arena& arena, c_bit_blaster& blaster, id_t c, std::size_t max_named );

} // namespace devmp::symbolic::solver
