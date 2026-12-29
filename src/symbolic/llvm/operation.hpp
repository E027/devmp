#pragma once

#include <functional>
#include <llvm/IR/IRBuilder.h>
#include <optional>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::llvm {

    /// @brief gives an operand, which is computed already, as an integer of so many bits
    using operand_t = std::function< ::llvm::Value*( id_t, unsigned ) >;

    /// @brief @p n as instructions where @p b stands, with exactly the meaning it has in the arena
    /// @note not for a leaf, a load or a division. those may have no value, an instruction always gives one, and what
    ///       to do about that only the caller knows
    [[nodiscard]] ::llvm::Value* operation(
        ::llvm::IRBuilderBase& b, const c_arena& arena, const node_t& n, const operand_t& operand );

    /// @brief the comparison that @p predicate is in the arena. none for those of floating point numbers
    [[nodiscard]] std::optional< e_kind > comparison_of( ::llvm::CmpInst::Predicate predicate );

} // namespace devmp::symbolic::llvm
