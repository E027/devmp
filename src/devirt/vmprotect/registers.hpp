#pragma once

#include <cstddef>
#include <expected>
#include <span>
#include <string>
#include <unordered_map>

#include "binary/address.hpp"
#include "devirt/vmprotect/handlers.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    // VMProtect picks the native register that holds the virtual instruction pointer (VIP) anew for every protection,
    // and every handler is mutated. so the register is found by what handlers do: at the start of many of them it
    // points right at bytecode the handler reads. some runs are only a piece of a handler and read none, and junk may
    // read near any register by chance. the register therefore only has to win clearly, not to fit every run

    /// @brief whether there are too few @p runs for a VM: a virtualized function runs far more handlers. it is native
    ///        or mutated code then
    [[nodiscard]] bool without_vm( std::span< const handler_run_t > runs ) noexcept;

    /// @brief the VIP of the whole call @p result, cut into @p runs. an index into arch::k_gpr_names
    /// @return why there is none: too few runs, or no register wins, as in a function that runs through several VMs
    [[nodiscard]] std::expected< std::size_t, std::string > find_vip(
        const emulation::call_result_t&  result,
        std::span< const handler_run_t > runs,
        const emulation::c_program&      image );

    /// @brief the VIP for each address that runs start at, for a call that goes through several VMs, each with a
    ///        register of its own. addresses without a clear one are left out
    [[nodiscard]] std::unordered_map< binary::c_address, std::size_t > vip_by_entry(
        const emulation::call_result_t&  result,
        std::span< const handler_run_t > runs,
        const emulation::c_program&      image );

    /// @brief whether @p vip, found with another call of the function, is the VIP in this one too. looks at a sample of
    ///        the runs
    [[nodiscard]] bool still_vip(
        std::size_t                      vip,
        const emulation::call_result_t&  result,
        std::span< const handler_run_t > runs,
        const emulation::c_program&      image );

} // namespace devmp::devirt::vmprotect
