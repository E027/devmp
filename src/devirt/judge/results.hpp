#pragma once

#include <cstddef>
#include <optional>
#include <span>
#include <string>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    // the judge compares rax, xmm0 and a second result known from the callers, and of these only what is defined

    /// @brief why a wrong result of the function at @p rva would look like a right one: a caller uses one that is
    ///        undefined in the runs of @p known, or defined in a few bytes only, or that the judge does not compare.
    ///        empty if there is no such result
    [[nodiscard]] std::string undetermined_result(
        const emulation::c_program& image, binary::c_rva rva, std::span< const known_run_t > known );

    /// @brief says so if a caller of the function at @p rva reads an xmm register besides xmm0, otherwise empty
    /// @param unchanged registers that hold something of the caller, because the function never writes them
    [[nodiscard]] std::string result_besides_xmm0(
        const emulation::c_program& image, binary::c_rva rva, arch::c_register_set unchanged );

    /// @brief the xmm register besides xmm0 that the function at @p rva seems to return something in, although no
    ///        caller can be seen that would show it: at the end it holds a value that the function computes and never
    ///        uses. compilers do not compute what nobody needs
    /// @param explorer runs @p known again and records them
    [[nodiscard]] std::optional< std::size_t > unshown_xmm_result(
        const emulation::c_program&    image,
        emulation::c_emulator&         explorer,
        binary::c_rva                  rva,
        std::span< const known_run_t > known );

} // namespace devmp::devirt::judge
