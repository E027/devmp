#pragma once

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief @p id with its nets of bitwise operations as what they compute, and repeated addends as multiples
    /// @note vmprotect writes a single xor as a tree of nands and nors over the operands and constants. in such a net
    ///       every bit of the result depends on the same bit of the leaves only, so it is known from the values it has
    ///       where each leaf is all zeroes or all ones
    [[nodiscard]] id_t fold_bitwise( c_arena& arena, id_t id );

} // namespace devmp::symbolic
