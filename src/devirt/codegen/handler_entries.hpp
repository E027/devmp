#pragma once

namespace devmp::devirt::codegen {

    /// @brief tells LLVM that only rsp and rbp are intact when a `__except` begins. valid for everything compiled
    ///        afterwards
    /// @note LLVM knows this for a `catch`, which is a function of its own. a `__except` continues in the same
    ///       function, and if an instruction raised the exception there was no call after which LLVM would distrust the
    ///       registers
    void trash_registers_at_handlers( );

} // namespace devmp::devirt::codegen
