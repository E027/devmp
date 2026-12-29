#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief the values @p id can have, ascending, if there are @p most at most. some of them may be impossible, since
    ///        the operands are taken for independent, but none is missing
    /// @note none for an expression too deep or too widely shared: nothing is kept between two uses of a part, so it
    ///       would take forever
    [[nodiscard]] std::optional< std::vector< std::uint64_t > > value_set(
        const c_arena& arena, id_t id, std::size_t most );

} // namespace devmp::symbolic
