#pragma once

#include <optional>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "devirt/judge/calling.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief variations of @p runs in which a call throws an exception. every place that handles exceptions gets some
    ///        for each of its handlers and some that none of them catches
    [[nodiscard]] std::vector< calling_input_t > with_throws(
        const emulation::c_program& image, std::span< const known_run_t > runs );

    /// @brief the return address of a call in @p runs for which it is unclear what the function does with an exception.
    ///        with @p passes, the function is supposed to pass exceptions on, and a place that handles one counts as
    ///        well. none if there is no such call
    [[nodiscard]] std::optional< binary::c_address > undescribed_passage(
        const emulation::c_program& image, std::span< const known_run_t > runs, bool passes );

    /// @brief a return address in another function around a call in @p runs that handles exceptions. code made from the
    ///        runs has that function as a part of it, without its handlers. none if there is no such call
    [[nodiscard]] std::optional< binary::c_address > handling_part(
        const emulation::c_program& image, std::span< const known_run_t > runs );

} // namespace devmp::devirt::judge
