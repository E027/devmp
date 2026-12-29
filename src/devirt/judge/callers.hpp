#pragma once

#include <cstdint>

#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    // What the callers of a function take as its result.
    enum class e_result : std::uint8_t {
        unknown,        // no caller found, or none tells
        integer,        // one reads rax as the call left it
        floating_point, // one reads xmm0 as the call left it
    };

    [[nodiscard]] e_result result_taken( const emulation::c_program& image, binary::c_rva rva );

} // namespace devmp::devirt::judge
