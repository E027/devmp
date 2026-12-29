#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief a value for each input: the registers, then the memory
    using inputs_t = std::vector< std::uint64_t >;

    [[nodiscard]] symbolic::bindings_t named( const std::vector< std::string >& names, const inputs_t& values );

    /// @brief for the journal: "0x5, 0xb"
    [[nodiscard]] std::string text_of( const inputs_t& values );

    /// @brief how often a model is run to find something out about it. the function itself is not run
    struct sampling_t {
        std::size_t   m_samples{ };        ///< of each kind of input
        std::uint64_t m_max_iterations{ }; ///< in one run. nothing is known about an input that needs more
    };

    /// @brief looks for an input that @p fm goes off_path with. finding none proves nothing
    /// @param traced inputs of the function that were run. many of the inputs that are tried differ only a little from
    ///        one of these
    /// @param merged the same, but of runs that a merge has asked for
    /// @param round another one gives other inputs
    [[nodiscard]] std::optional< inputs_t > find_off_path(
        const symbolic::c_arena&          arena,
        const model::function_model_t&    fm,
        const std::vector< inputs_t >&    traced,
        const std::vector< inputs_t >&    merged,
        const std::vector< std::string >& names,
        const sampling_t&                 how,
        std::size_t                       round );

    /// @brief compares two models of the same function with all of @p traced, with random inputs, and with some that
    ///        are put together from values of @p traced
    /// @return the first difference. empty if there is none
    [[nodiscard]] std::string difference(
        const symbolic::c_arena&          arena,
        const model::function_model_t&    a,
        const model::function_model_t&    b,
        const std::vector< std::string >& names,
        const std::vector< inputs_t >&    traced,
        const sampling_t&                 how );

} // namespace devmp::devirt::recovery
