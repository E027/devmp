#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "devirt/replay/consumption.hpp"
#include "devirt/replay/effects.hpp"
#include "devirt/replay/memory.hpp"
#include "devirt/replay/run_check.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    /// @brief the steps to walk, and the state before the first one
    struct pinned_seed_t {
        emulation::c_steps_view m_trace{ };

        /// where the run went after the last step, if it went on. the condition of a branch at the end of m_trace, like
        /// the back edge of a loop, belongs to the path as well
        std::optional< binary::c_address > m_next_after{ };

        /// all of the recorded call, sorted by step
        std::span< const emulation::access_t > m_accesses{ };
        std::size_t                            m_trace_base{ }; ///< the step of the call that m_trace begins with

        /// registers that begin with a constant, by name. any other one begins as a symbol of its name
        symbolic::bindings_t m_fixed{ };

        /// registers that begin with an expression. goes before m_fixed
        std::array< symbolic::id_t, arch::k_gpr_count > m_initial{ };

        /// the same for the halves of xmm registers (2 * register + half), unknown without one
        std::array< symbolic::id_t, 2 * arch::k_xmm_count > m_initial_xmm{ };

        std::optional< binary::c_address > m_entry_rsp{ }; ///< rsp stays symbolic without it

        const arch::x64::c_memory* m_initial_cells{ };

        /// expressions in memory, on top of m_initial_cells
        const std::unordered_map< binary::c_address, symbolic::id_t >* m_overlay{ };

        /// memory as the run has read it first, for an address that a step has not accessed
        const arch::x64::snapshot_t* m_memory{ };

        /// gets the conditions for which the run went this way. without it nothing is assumed, and no symbolic value
        /// becomes a constant
        std::vector< symbolic::id_t >* m_path_constraints{ };

        /// gets the step of the call for each of them
        std::vector< std::size_t >* m_path_steps{ };

        std::vector< region_t > m_regions{ };

        /// a read inside of a region adds no condition to the path if it is in the page of the call, see
        /// merge_options_t
        bool m_page_in_cells{ };

        std::optional< arch::x64::flags_t > m_initial_flags{ }; ///< unknown without it

        bool                 m_verify{ };      ///< see c_run_check
        symbolic::bindings_t m_verify_bind{ }; ///< the value of each symbol in the run

        /// follows what the program does outside of the VM: other memory, called functions
        c_effects* m_effects{ };

        /// gets what the walk takes from the run. m_fixed has to have the registers of the first step then
        consumption_t* m_consumption{ };

        std::uint32_t m_max_steps{ 4096 };
    };

    struct pinned_result_t {
        verification_t m_verification{ };

        // the state after the last step. k_none is unknown
        std::array< symbolic::id_t, arch::k_gpr_count >     m_gpr{ };
        std::array< symbolic::id_t, 2 * arch::k_xmm_count > m_xmm{ };
        arch::x64::flags_t                                  m_flags{ };
        arch::x64::c_memory                                 m_cells{ };

        binary::c_address m_stopped_at{ }; ///< the last instruction
        std::uint32_t     m_steps{ };
        bool              m_complete{ }; ///< the walk got to the end of the trace

        // conditions that a symbolic value is the one of the run
        std::uint32_t m_address_pins{ };
        std::uint32_t m_target_pins{ };
        std::uint32_t m_rsp_pins{ };
    };

    /// @brief goes through recorded steps of @p image and builds the expressions of what they compute
    [[nodiscard]] pinned_result_t walk(
        symbolic::c_arena& arena, const emulation::c_program& image, const pinned_seed_t& seed );

} // namespace devmp::devirt::replay
