#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

#include "arch/trap.hpp"
#include "binary/address.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::recovery {

    /// @brief what the program ended itself with in @p run, if it did
    [[nodiscard]] arch::e_trap trap_of( const emulation::c_emulator::partial_t& run );

    /// @brief how many of @p calls, of a run that never stops, to let it make: enough for its rounds to repeat
    [[nodiscard]] std::size_t few_rounds( const std::vector< emulation::outside_call_t >& calls );

    /// @brief the call @p run, of the function at @p rva, made last before it went on where only a call that does not
    ///        come back leads: into the beginning of another function, not called, with rsp where no function begins
    ///        and no return address on top. where the VM goes on by itself, it shows when that other function returns,
    ///        to what it finds where the call left rsp
    [[nodiscard]] std::optional< emulation::call_site_t > never_came_back(
        const emulation::c_program& image, binary::c_rva rva, const emulation::c_emulator::partial_t& run );

} // namespace devmp::devirt::recovery
