#pragma once

#include <cstdint>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::solver {

    enum class e_equality : std::uint8_t {
        refuted, ///< a value differs, or the original may have none (c_arena::may_lack_value)
        sampled, ///< equal on all values tried, but too large for a proof
        proven,
    };

    /// @brief whether an expression made from @p original by somebody else, llvm for example, has the same value for
    ///        all inputs
    /// @note llvm takes a division, a load or an unknown for any value. it may fold it away or move it under a select,
    ///       and the result has a value where the program faults. that is why an original with one in it is refused
    [[nodiscard]] e_equality equality( const c_arena& arena, id_t original, id_t candidate );

} // namespace devmp::symbolic::solver
