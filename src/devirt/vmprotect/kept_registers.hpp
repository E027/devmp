#pragma once

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief the registers that the calling convention lets a callee change, but that neither the function at @p at
    ///        nor one it calls ever writes. a compiler that sees the function relies on that and keeps values there
    ///        over the call
    /// @return empty if some of the code is unknown: imported functions, calls through a pointer, the protector's code.
    ///         also if the function is only called through pointers, the compiler does not see what it does then
    [[nodiscard]] arch::c_register_set kept_by( const emulation::c_program& image, binary::c_rva at );

} // namespace devmp::devirt::vmprotect
