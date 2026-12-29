#pragma once

#include <cstddef>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include "devirt/model/function_model.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/loops/cut_run.hpp"
#include "devirt/recovery/loops/positions.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    using model::loop_eval_t;
    using model::loop_model_t;
    using model::loop_path_t;
    using model::run_loop_model;

    /// @brief where the rounds of a loop begin
    struct loop_head_t {
        position_t                 m_position{ };
        std::vector< std::size_t > m_steps{ };  ///< each time the run is there
        std::size_t                m_bodies{ }; ///< different ways through the loop
    };

    /// @brief finds the only loop of a run
    /// @param known its head, if an earlier run has shown it. a single round is enough then. otherwise the most
    ///        frequent position is taken, and it has to look like a loop
    [[nodiscard]] std::expected< loop_head_t, loop_refusal_t > find_loop_head(
        std::span< const position_at_t > positions, const std::optional< position_t >& known );

    /// @brief a loop, and the run that showed it
    struct found_loop_t {
        loop_model_t               m_model{ };
        std::vector< std::size_t > m_heads{ }; ///< the steps where its rounds begin, and where the run leaves it
        loop_stats_t               m_stats{ };

        [[nodiscard]] std::size_t iterations( ) const noexcept { return m_heads.size( ) - 1; }

        /// @brief whether each round went another way. most likely their conditions fix the state to the values of this
        ///        run then, like the index of a table, and the model has no answer for other inputs
        [[nodiscard]] bool no_path_repeats( ) const noexcept {
            return iterations( ) >= 2 && !m_model.some_path_repeats( );
        }
    };

    /// @brief makes a model of the loop in @p run. it takes the replayed rounds as they are and does not generalize
    ///        over them, and it is checked against the run
    /// @param known an earlier model of the same loop. what varies there also varies here, so the two can be merged
    [[nodiscard]] std::expected< found_loop_t, loop_refusal_t > recover_loop_model(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& run,
        const loop_options_t&           options,
        const loop_model_t*             known = nullptr );

} // namespace devmp::devirt::recovery
