#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/vmprotect/handlers.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::recovery {

    using model::position_t;

    /// @brief position_t::second of code outside of the VM, which has no bytecode
    inline constexpr std::uint64_t k_native_vip{ ~0ULL };

    /// @brief a position, and the step at which the run is there
    struct position_at_t {
        position_t  m_position{ };
        std::size_t m_step{ };
    };

    /// @brief which register holds the virtual instruction pointer when a handler begins
    struct position_source_t {
        std::optional< std::size_t > m_vip{ }; ///< the same register in the whole run

        /// for a run that goes through several VMs: by the beginning of the handler. it is used if it is not empty
        std::unordered_map< binary::c_address, std::size_t > m_by_entry{ };

        /// @brief the register for a handler that begins at @p entry
        [[nodiscard]] std::optional< std::size_t > at( binary::c_address entry ) const;

        /// @brief whether there is any. a run without a VM has none
        [[nodiscard]] bool has_vm( ) const noexcept { return m_vip || !m_by_entry.empty( ); }
    };

    /// @brief finds that register. an error if @p run has a VM, but no register looks like it
    [[nodiscard]] std::expected< position_source_t, std::string > position_register(
        const emulation::call_result_t&             run,
        std::span< const vmprotect::handler_run_t > runs,
        const emulation::c_program&                 image );

    /// @brief the positions that a run goes through: one for each handler, and one for each native jump back
    /// @note a native function that the VM calls runs inside of a single handler (memcpy, strlen), so without the jumps
    ///       back its loop would repeat nothing. if there is a VM, only jumps inside of the section count that the
    ///       function begins in: the handlers lie in another one and jump back and forth all the time
    [[nodiscard]] std::vector< position_at_t > trace_positions(
        const emulation::c_program&                 image,
        emulation::c_steps_view                     steps,
        std::span< const vmprotect::handler_run_t > runs,
        const position_source_t&                    source );

    /// @brief the first position that comes a second time with none of @p cuts in between
    [[nodiscard]] std::optional< position_t > uncut_repeat(
        std::span< const position_at_t > positions, const std::set< position_t >& cuts );

    /// @brief the positions of a whole run
    [[nodiscard]] std::expected< std::vector< position_at_t >, std::string > positions_of(
        const emulation::c_program& image, const emulation::call_result_t& run );

} // namespace devmp::devirt::recovery
