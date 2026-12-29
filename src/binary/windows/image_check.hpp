#pragma once

#include <cstdint>
#include <optional>
#include <span>

namespace devmp::binary::windows {

    /// @brief lets the windows this runs on map @p file as an image, the way it starts a program. returns the error if
    ///        it does not, none if it does. nothing of the file is run
    /// @note windows only maps files on a disk, so there is a temporary one for a moment. none is returned as well if
    ///       it cannot be written
    [[nodiscard]] std::optional< std::uint32_t > loading_error( std::span< const std::uint8_t > file );

} // namespace devmp::binary::windows
