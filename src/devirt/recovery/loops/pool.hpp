#pragma once

#include <cstddef>
#include <expected>
#include <string>

#include "devirt/model/function_model.hpp"
#include "diagnostics/journal.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief adds to @p into what another run has shown of the same loop: more ways through it and out of it. how it
    ///        is entered is not touched, each run has its own way to the loop
    /// @note parts are matched by name. one that is a constant only in one of them, or another constant, becomes a
    ///       variable, and what was found with the constant then holds only for this value
    /// @return why they do not fit. @p into is not changed then
    [[nodiscard]] std::expected< void, std::string > merge_loops(
        symbolic::c_arena& arena, model::loop_model_t& into, const model::loop_model_t& from );

    /// @brief merges the last loop of @p fm with the earlier models of the same loop, so that all of them have the same
    ///        ways through it and out of it
    /// @return how many models that are
    std::size_t pool_last_loop( symbolic::c_arena& arena, model::function_model_t& fm, diagnostics::c_journal& log );

    /// @brief makes one alternative of those that run the same loop. how the loop begins then depends on the condition
    ///        that leads there
    /// @return how many alternatives have gone
    std::size_t join_loop_alternatives( symbolic::c_arena& arena, model::function_model_t& fm );

} // namespace devmp::devirt::recovery
