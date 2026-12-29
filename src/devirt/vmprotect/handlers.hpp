#pragma once

#include <cstddef>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief one handler run once: the steps of a trace up to a jump to a value. VMProtect 3 has no table of handlers,
    ///        each one decrypts the address of the next from the bytecode and jumps there, or pushes it and returns
    struct handler_run_t {
        std::size_t       m_first{ }; ///< index of its first step
        std::size_t       m_count{ };
        binary::c_address m_entry{ }; ///< the same for all runs of one handler
    };

    /// @brief cuts @p steps behind every jump to a value and every ret. direct jumps are inside of handlers, VMProtect
    ///        scatters each of them over many places
    [[nodiscard]] std::vector< handler_run_t > split( emulation::c_steps_view steps );

    /// @brief joins the @p pieces that split has cut where a handler really goes on, so that each run is a whole
    ///        handler
    /// @note VMProtect 3.8 also writes jumps inside of a handler as indirect ones: a call pushes its return address, a
    ///       pop or mov gets it back later, an add or lea with a constant makes it the target, and a jmp goes there,
    ///       always to the same place. for the next handler it adds a decrypted number instead. so a jump stays inside
    ///       of the handler if it goes to a return address the handler has pushed, or that plus a constant of the last
    ///       piece. the call may be some pieces before the jump
    [[nodiscard]] std::vector< handler_run_t > join(
        emulation::c_steps_view steps, std::span< const handler_run_t > pieces );

} // namespace devmp::devirt::vmprotect
