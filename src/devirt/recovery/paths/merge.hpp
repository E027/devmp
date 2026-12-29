#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "emulation/call_spec.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    struct merge_input_t {
        std::string                  m_name{ };
        std::uint8_t                 m_size{ };    ///< in bytes
        std::optional< std::size_t > m_gpr{ };     ///< the register it comes in. none if it is in memory
        binary::c_address            m_address{ }; ///< where it is in memory
    };

    struct merge_options_t {
        std::size_t m_max_traces{ 512 };
        std::size_t m_max_decisions{ 4096 };
        std::size_t m_max_depth{ 2048 }; ///< decisions one inside another. each keeps a whole state while it waits
        std::size_t m_window{ 16 };      ///< points that two traces have to share to count as together again

        /// called with every recorded call and the inputs it had
        std::function< void( const std::vector< std::uint64_t >&, const emulation::call_result_t& ) > m_on_trace{ };

        /// called with a line about each step of the merge
        std::function< void( const std::string& ) > m_report{ };

        /// a pointer into the page that the call sets up may leave the memory inputs, without an assumption that it
        /// does not. more conditions are undecided then, so it is only for a test that needs such ones
        bool m_page_in_cells{ };

        /// the step at which the first trace comes to the head of a loop. the merge ends there if it is set
        std::optional< std::size_t >  m_head_step{ };
        std::vector< binary::cell_t > m_head_cells{ }; ///< memory whose value at the head is asked for
    };

    /// @brief the state at the head of a loop, over the inputs
    struct merged_head_t {
        symbolic::id_t                                  m_reached{ }; ///< 1 for the inputs that get there, otherwise 0
        std::array< symbolic::id_t, arch::k_gpr_count > m_gpr{ };
        std::vector< symbolic::id_t >                   m_cells{ }; ///< as in merge_options_t::m_head_cells
    };

    /// @brief what the function does for every input
    struct merged_t {
        symbolic::id_t                m_result{ }; ///< rax
        std::vector< symbolic::id_t > m_memory{ }; ///< the memory inputs after the call

        /// only with merge_options_t::m_head_step. the two above are for the inputs that do not get there then
        std::optional< merged_head_t > m_head{ };

        std::size_t m_decisions{ };
        std::size_t m_traces{ };
        std::size_t m_sections{ }; ///< parts of traces that were replayed
        std::size_t m_premises{ }; ///< undecided conditions taken for granted. an input that breaks one has no answer
    };

    struct merge_refusal_t {
        std::string m_why{ };
        bool        m_loop{ }; ///< the function has a loop here, for which there is another method
    };

    /// @brief one model of a function for all inputs, from the trace of @p first and as few others as possible
    /// @note a replay only knows the path of its own trace. with n branches in a row there would be 2^n of them, so
    ///       each decision is resolved where it is: an input is solved for that takes the other arm, both arms are
    ///       followed from the same state to where their traces are at the same points again, and there the state is a
    ///       choice between the two
    /// @note a decision is a native branch, or a pointer that depends on the inputs and has only a few values. that is
    ///       how the VM branches: it reads the target from one of two addresses
    [[nodiscard]] std::expected< merged_t, merge_refusal_t > merge_decisions(
        symbolic::c_arena&                  arena,
        const emulation::c_program&         image,
        emulation::c_emulator&              emulator,
        const emulation::call_spec_t&       spec,
        const std::vector< merge_input_t >& inputs,
        const std::vector< std::uint64_t >& first,
        const merge_options_t&              options = { } );

} // namespace devmp::devirt::recovery
