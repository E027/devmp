#pragma once

#include <functional>
#include <optional>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief the registers that may still hold after a call what they held before it, none if the call does not come
    ///        back. @p next is the address behind it
    using left_by_call_t = std::function<
        std::optional< arch::c_register_set >( const arch::x64::instruction_t& call, binary::c_rva next ) >;

    /// @brief the general registers of arguments that neither the function at @p at nor one it calls ever reads. a
    ///        caller leaves anything there, a number of the VM or an address in its frame, and that is no argument
    /// @param results registers besides rax that a caller takes a result from. one that is returned as it was given
    ///        counts as read
    /// @note code that is not followed may read every register that nothing has written before: imported functions,
    ///       calls through a pointer and the protector's code
    [[nodiscard]] arch::c_register_set arguments_unread(
        const emulation::c_program& image,
        binary::c_rva               at,
        arch::c_register_set        results,
        const left_by_call_t&       left_by_call );

} // namespace devmp::devirt::vmprotect
