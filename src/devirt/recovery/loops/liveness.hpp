#pragma once

#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief sets state_var_t::m_live: whether a condition or a result depends on the part, directly or through the
    ///        value of another part
    void mark_live( const symbolic::c_arena& arena, model::loop_model_t& loop );

    void mark_live( const symbolic::c_arena& arena, model::machine_model_t& machine );

} // namespace devmp::devirt::recovery
