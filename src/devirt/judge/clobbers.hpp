#pragma once

#include <cstdint>
#include <span>

#include "arch/registers.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::judge {

    /// @brief the volatile registers that @p code may write, on any path. never one too few: if an instruction cannot
    ///        be decoded or calls another function, it is all of them
    [[nodiscard]] arch::c_register_set clobbered( std::span< const std::uint8_t > code );

} // namespace devmp::devirt::judge
