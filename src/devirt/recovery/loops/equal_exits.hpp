#pragma once

#include <optional>
#include <vector>

#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief what holds after a path or an exit that is taken under a condition
    struct outcome_t {
        symbolic::id_t                m_condition{ };
        std::vector< symbolic::id_t > m_values{ }; ///< k_none for what is not known
    };

    /// @brief one outcome for both, if their conditions differ only in one decision and no expression gets larger
    [[nodiscard]] std::optional< outcome_t > joined( symbolic::c_arena& arena, const outcome_t& a, const outcome_t& b );

    /// @brief joins paths and exits of a loop that do the same in different ways. a compiler divides in 32 bits if the
    ///        numbers are small enough and in 64 bits otherwise, for example
    /// @note m_live of the parts has to be right. what the others hold after a joined path is lost
    void join_equal_exits( symbolic::c_arena& arena, model::loop_model_t& loop );

    void join_equal_exits( symbolic::c_arena& arena, model::machine_model_t& machine );

} // namespace devmp::devirt::recovery
