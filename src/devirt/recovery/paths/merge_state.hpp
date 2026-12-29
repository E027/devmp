#pragma once

#include <array>
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "devirt/recovery/paths/merge.hpp"
#include "devirt/recovery/paths/merge_trace.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief the machine over the inputs, between two steps
    struct merge_state_t {
        std::array< symbolic::id_t, arch::k_gpr_count > m_gpr{ };
        arch::x64::flags_t                              m_flags{ };
        arch::x64::c_memory                             m_memory{ };

        /// whether the input is at the head of the loop now. known at the end of a trace that was asked for one
        symbolic::id_t m_at_head{ symbolic::k_none };
    };

    /// @brief a state, and the trace that was followed to it
    struct followed_t {
        const merge_state_t* m_state{ };
        const merge_trace_t* m_trace{ };
    };

    /// @brief the state in which a call begins. all but the inputs is as in @p first
    [[nodiscard]] merge_state_t state_at_entry(
        symbolic::c_arena& arena, const std::vector< merge_input_t >& inputs, const merge_trace_t& first );

    /// @brief one byte of memory. if nothing was stored there, it is what every trace finds there
    [[nodiscard]] symbolic::id_t byte_at( symbolic::c_arena& arena, const followed_t& side, binary::c_address address );

    /// @brief the state after two arms: @p a where @p condition holds, otherwise @p b
    [[nodiscard]] merge_state_t joined(
        symbolic::c_arena& arena, symbolic::id_t condition, const followed_t& a, const followed_t& b );

    /// @brief calls @p report with everything that @p a and @p b hold different values of, each for its own inputs
    void report_differences(
        const symbolic::c_arena&                           arena,
        const followed_t&                                  a,
        const followed_t&                                  b,
        const std::function< void( const std::string& ) >& report );

    /// @brief what is not as the trace really had it at @p step, if anything. at the end of the call only rax and the
    ///        memory inputs count
    [[nodiscard]] std::optional< std::string > mismatch(
        symbolic::c_arena&                  arena,
        const std::vector< merge_input_t >& inputs,
        const followed_t&                   side,
        std::size_t                         step );

} // namespace devmp::devirt::recovery
