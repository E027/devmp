#pragma once

#include <cstdint>

#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/lift.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief the tree of @p f with @p value in place of everything that nobody gave a value to: garbage, and the
    ///        registers of the caller. where two trees with different values differ, the function depends on such
    ///        things
    /// @param show puts @p value also where garbage is only handed on. otherwise nothing is there
    /// @note a decision by a register of the caller is left as it is. no code can be written for that
    [[nodiscard]] model::c_effect_tree with_left_over( lifted_function_t& f, std::uint64_t value, bool show );

    /// @brief whether @p f returns a value on some path, and not just whatever is left in rax
    [[nodiscard]] bool gives_back( lifted_function_t& f );

} // namespace devmp::devirt::recovery::blocks
