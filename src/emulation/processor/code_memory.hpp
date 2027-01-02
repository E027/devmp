#pragma once

namespace devmp::emulation {

    /// @brief makes this process commit the memory for the code that Unicorn makes before Unicorn has to. it may be
    ///        called again
    /// @note Unicorn only reserves that memory, and every engine has an exception handler that commits it when it is
    ///       used. windows asks all handlers about a fault, also those of engines in other threads. if one of these is
    ///       being closed, its handler is freed while it runs, and the process ends without a word. the handler here is
    ///       asked first, and then no other
    void commit_code_memory( );

} // namespace devmp::emulation
