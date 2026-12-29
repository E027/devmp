#pragma once

#include <optional>

#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief makes one machine of all alternatives of @p fm, so that code they share is there only once. its first cut
    ///        point is the entry of the function, with the inputs as its state. the others are the heads of all loops
    /// @param inputs registers and memory
    /// @return none if there are fewer than two loops
    /// @note parts of a state are the same if they are the same register or memory, whatever they are called. one that
    ///       is not known on some way has no value there, and a model that reads it has no answer
    /// @note the machine must be compared with the alternatives before it takes their place
    [[nodiscard]] std::optional< model::machine_model_t > unify_alternatives(
        symbolic::c_arena& arena, const model::function_model_t& fm, const symbolic::symbols_t& inputs );

} // namespace devmp::devirt::recovery
