#pragma once

#include <functional>
#include <span>
#include <string>

#include "binary/address.hpp"
#include "devirt/judge/calling.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    using differs_on_t = std::function< std::string( std::span< known_run_t > ) >;

    /// @brief repairs varied runs that differ only because of their input. a varied input may lead to another path,
    ///        where the function reads words of its frame that a called function should have written. without an answer
    ///        for them, they contain what the VM left. each of @p runs with a text in @p differs is made again with
    ///        these words written
    /// @param differs_on compares the new code with some runs. if the first repaired run still differs, the words were
    ///        not the reason and the others are not tried, because each takes long
    /// @return false if that did not help or was not possible. @p runs are unchanged then
    [[nodiscard]] bool repair_varied_runs(
        const emulation::c_program&    image,
        emulation::c_emulator&         explorer,
        emulation::c_emulator_pool&    oracles,
        binary::c_rva                  rva,
        const left_over_shown_t&       shown,
        std::span< const std::string > differs,
        const differs_on_t&            differs_on,
        std::span< known_run_t >       runs );

} // namespace devmp::devirt::judge
