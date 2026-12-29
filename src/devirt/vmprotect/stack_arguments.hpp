#pragma once

#include <cstddef>
#include <optional>

#include "binary/address.hpp"
#include "devirt/vmprotect/no_return.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief how many arguments the function at @p at takes at most, those in registers included
    /// @return none if its code does not tell: it cannot be followed, or it takes the address of an argument
    /// @note the code is followed with the distance of every register from the stack pointer at the entry. whatever it
    ///       accesses past the home of the register arguments is an argument, the rest of that stack is the caller's
    [[nodiscard]] std::optional< std::size_t > arguments_taken(
        const emulation::c_program& image, binary::c_rva at, const c_no_return& no_return );

} // namespace devmp::devirt::vmprotect
