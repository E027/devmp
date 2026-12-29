#pragma once

#include <optional>

#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief @p image with the code found again that follows a block of Free Pascal which catches everything. the
    ///        protector mistakes the end of that code for its beginning. in the protected program an exception out of a
    ///        call skips it, and one of an instruction runs through it into what is not there any more. the code itself
    ///        stays where it was
    /// @return none if no function has lost such code, or it cannot be found
    [[nodiscard]] std::optional< emulation::c_program > with_left_code( const emulation::c_program& image );

} // namespace devmp::devirt::vmprotect
