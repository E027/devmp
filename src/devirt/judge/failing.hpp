#pragma once

#include <cstddef>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "devirt/judge/calling.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief an access, and which of several runs made it
    struct run_access_t {
        std::size_t                 m_run{ };
        emulation::outside_access_t m_access{ };
    };

    /// @brief accesses through pointers that are worth letting fail: for each such instruction of the new code at @p
    ///        rva the first access in up to two of @p runs. early ones are preferred
    /// @param recorder an emulator of @p program that can record
    [[nodiscard]] std::vector< run_access_t > accesses_to_fail(
        const emulation::c_program&    program,
        emulation::c_emulator_pool&    recorder,
        binary::c_rva                  rva,
        std::span< const known_run_t > runs );

} // namespace devmp::devirt::judge
