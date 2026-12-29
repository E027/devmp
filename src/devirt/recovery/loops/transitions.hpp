#pragma once

#include <expected>
#include <span>

#include "devirt/model/function_model.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/loops/cut_run.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    using model::cut_point_t;
    using model::machine_model_t;
    using model::run_machine_model;
    using model::transition_t;

    /// @brief makes a model of all loops in @p run, one after the other or nested, and checks it against the run
    /// @param known a machine of the same function from another run. its cut points come first, and so do the parts of
    ///        its states, because only machines with the same layout can be pooled. a run may pass an inner loop just
    ///        once, for example, and would not be cut there on its own
    [[nodiscard]] std::expected< machine_model_t, loop_refusal_t > recover_machine_model(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& run,
        const loop_options_t&           options,
        const machine_model_t*          known = nullptr );

    /// @brief whether they have the same cut points in the same order, with the same parts and the same constants
    [[nodiscard]] bool same_layout( const machine_model_t& a, const machine_model_t& b );

    /// @brief gives each of @p machines the transitions and exits of all. they must have the same layout
    /// @note how one is entered stays its own, that depends on the run
    void pool_machines( const symbolic::c_arena& arena, std::span< machine_model_t* const > machines );

} // namespace devmp::devirt::recovery
