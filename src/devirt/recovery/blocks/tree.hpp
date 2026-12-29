#pragma once

#include <expected>
#include <string>

#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/parts.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief where a function may leave a result, besides rax
    struct results_t {
        bool m_second{ }; ///< in c_calling_convention::second_result
        bool m_xmm0{ };
    };

    /// @brief one tree for the beginning and for every join in @p blocks that the function can reach. an error if some
    ///        code was not followed to its end
    /// @param results the ones that callers look at
    [[nodiscard]] std::expected< model::c_effect_tree, std::string > tree_of(
        symbolic::c_arena& arena,
        c_static_machine&  machine,
        c_parts&           parts,
        const blocks_t&    blocks,
        results_t          results );

} // namespace devmp::devirt::recovery::blocks
