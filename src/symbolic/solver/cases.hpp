#pragma once

#include <cstddef>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::solver {

    inline constexpr std::size_t k_max_cases{ 64 }; ///< an index with more values is left alone

    /// @brief @p e case by case of the index it reads tables with, if that is smaller: a chain of selects over the
    ///        index with what each case computes. equal to @p e wherever the 0/1 condition @p given holds, elsewhere
    ///        anything
    /// @note a switch comes out of the virtual machine as one expression over its jump table: the entry, the keys
    ///       decrypted from it, and the operands these unlock. with an index from 0 to 9 all of that is ten constants
    [[nodiscard]] id_t by_cases( c_arena& arena, id_t e, id_t given );

} // namespace devmp::symbolic::solver
