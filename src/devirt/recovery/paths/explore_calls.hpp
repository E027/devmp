#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <set>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/recovery/refusal.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// a varied run may be this many times longer than the longest known one
    inline constexpr std::uint64_t k_times_varied{ 4 };

    /// @brief every path through a function, and the runs that showed them
    struct calling_function_t {
        symbolic::c_arena             m_arena{ };
        model::c_effect_tree          m_tree{ };
        std::vector< recorded_run_t > m_runs{ };
        std::vector< scenario_t >     m_varied{ };  ///< from sample_calls: more inputs like these, not run yet
        std::size_t                   m_longest{ }; ///< steps of the longest run
        std::size_t m_open{ }; ///< decisions with an unknown side. nothing was done before any of them
    };

    /// @brief every path through the function at @p rva, or why they cannot all be found
    [[nodiscard]] std::expected< std::unique_ptr< calling_function_t >, refusal_t > explore_calls(
        const emulation::c_program& image,
        emulation::c_emulator&      emulator,
        binary::c_rva               rva,
        diagnostics::c_journal&     log );

    /// @brief runs of the function at @p rva along as many paths as a short search finds. they are inputs for judging
    ///        code that was made without them, and the tree may lack paths
    /// @param first inputs to begin with, for a function that returns on few. otherwise some that suit most functions
    /// @param comes_back where calls return to and the recovered code goes on. a run does not show otherwise then
    [[nodiscard]] std::unique_ptr< calling_function_t > sample_calls(
        const emulation::c_program&          image,
        emulation::c_emulator&               emulator,
        binary::c_rva                        rva,
        diagnostics::c_journal&              log,
        std::span< const scenario_t >        first      = { },
        const std::set< binary::c_address >& comes_back = { } );

} // namespace devmp::devirt::recovery
