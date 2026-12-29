#pragma once

#include <expected>
#include <string>

#include "devirt/model/effects.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief rewrites @p run so that each piece only depends on the state at its beginning, on its own calls and
    ///        reads, and on the inputs of the function. an error if a piece uses anything else
    /// @param told gets a line for each piece
    [[nodiscard]] std::expected< model::effect_run_t, std::string > in_pieces(
        symbolic::c_arena& arena, model::effect_run_t run, recorded_run_t& recorded );

} // namespace devmp::devirt::recovery
