#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief runs the function at @p rva once and notes everything a comparison needs
    [[nodiscard]] seen_run_t run_on(
        const emulation::c_program&               image,
        emulation::c_emulator&                    emulator,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        const calling_input_t&                    input );

    /// @brief the @p size bytes at @p at of the stack that @p call was made with. none below the frame
    [[nodiscard]] std::optional< std::uint64_t > stack_word(
        const seen_run_t::call_t& call, binary::c_address at, std::uint8_t size );

    /// @brief what the protected function at @p rva does on @p given. it is run several times, each time with other
    ///        junk in the registers and memory nobody has set, and only what stays the same counts as known. none if
    ///        the path itself depends on the junk
    [[nodiscard]] std::optional< known_run_t > watch_run(
        const emulation::c_program&               image,
        emulation::c_emulator&                    on,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        const calling_input_t&                    given,
        std::uint64_t                             seed );

    /// @brief removes from the known values of @p run what the VM itself has left: whole addresses in its @p section
    ///        and copies of the flags. they reach the program through registers and variables nobody has set
    void forget_vm_values( const emulation::c_program& image, const binary::pe::section_t* section, seen_run_t& run );

} // namespace devmp::devirt::judge
