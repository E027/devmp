#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

#include "binary/address.hpp"
#include "devirt/judge/calling.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// the distance for the comparison in a moved image. the system could choose it as well, and it changes every byte
    /// of an address that a move can change
    inline constexpr std::uint64_t k_moved_by{ 0x12'3457'0000 };

    /// @brief @p image loaded k_moved_by further on, null if it cannot be moved. lives as long as @p image
    [[nodiscard]] const emulation::c_program* moved( const emulation::c_program& image );

    /// @brief the first difference between the new code in @p after and the protected function in @p image when both
    ///        images are moved. this finds numbers that were taken for addresses, and addresses that were taken for
    ///        numbers
    /// @param known the runs in the image that is not moved
    /// @param runs which of @p known to repeat
    /// @param shown see left_over_shown_t, for the image that is not moved
    /// @return empty if there is no difference, or if the image cannot be moved
    [[nodiscard]] std::string difference_in_moved_image(
        const emulation::c_program&    image,
        const emulation::c_program&    after,
        binary::c_rva                  rva,
        std::span< const known_run_t > known,
        std::span< const std::size_t > runs,
        const left_over_shown_t&       shown,
        unsigned                       workers,
        diagnostics::c_journal&        log );

} // namespace devmp::devirt::judge
