#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::solver {

    /// @brief enough for the condition of a branch or the address of a jump table
    inline constexpr std::size_t k_nodes_for_values{ 200'000 };

    /// @brief all values @p e has where @p facts hold, ascending. none if there are more than @p most, or if no diagram
    ///        of @p e has room in @p max_nodes nodes
    /// @note the entries of a jump table are found this way: under the check of the index its address has exactly as
    ///       many values as the table has entries
    /// @note a fact without a diagram is passed over, and if the diagram grows too large, so are those about symbols
    ///       that @p e does not have. that may add values, never take one away
    [[nodiscard]] std::optional< std::vector< std::uint64_t > > values_of(
        const c_arena&            arena,
        id_t                      e,
        std::span< const fact_t > facts,
        std::size_t               most,
        std::size_t               max_nodes = k_nodes_for_values );

} // namespace devmp::symbolic::solver
