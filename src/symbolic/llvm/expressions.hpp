#pragma once

#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::llvm {

    using candidates_t = std::vector< std::optional< id_t > >; ///< none where the arena has no form for llvm's result

    /// @brief what the passes of @p level make of each of @p roots. "O0" only translates there and back
    /// @return an error if llvm refuses the module
    /// @note a candidate has to be proven equal to its root before it takes its place, see solver::equality
    [[nodiscard]] std::expected< candidates_t, std::string > optimize_expressions(
        c_arena& arena, std::span< const id_t > roots, std::string_view level );

    /// @brief the functions f0, f1, ... of the module @p ir as expressions over their @p parameters, as wide as @p
    ///        roots. a test gives instructions to read this way that the passes seldom write
    /// @return an error if @p ir is no module
    [[nodiscard]] std::expected< candidates_t, std::string > read_module(
        c_arena&                               arena,
        std::string_view                       ir,
        std::span< const id_t >                roots,
        std::span< const std::vector< id_t > > parameters );

} // namespace devmp::symbolic::llvm
