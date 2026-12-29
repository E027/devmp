#pragma once

#include <cstdint>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::solver {

    /// @brief @p id with what does not reach the bits of @p needed left out: equal to @p id in those bits wherever @p
    ///        id has a value, anything in the others. @p id itself where it is too large to go through
    [[nodiscard]] symbolic::id_t needed_bits( symbolic::c_arena& arena, symbolic::id_t id, std::uint64_t needed );

} // namespace devmp::symbolic::solver
