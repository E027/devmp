#pragma once

#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "devirt/recovery/paths/call_conditions.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/fault.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief runs the function on another input
    using run_again_t = std::function< emulation::c_emulator::partial_t( const scenario_t& ) >;

    inline constexpr std::string_view k_no_more_memory{ "it follows too many pointers" };

    /// @brief makes the input @p name point to a page of memory, or, with @p to_code, to a function that only returns.
    ///        an error (k_no_more_memory) if none is left
    [[nodiscard]] std::expected< void, std::string > lend(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const std::string&          name,
        bool                        to_code,
        scenario_t&                 given );

    /// @brief the input to try after @p run failed at @p fault, an address with nothing behind it. the pointer that led
    ///        there gets memory or a function. if only an index led there it becomes 0, or, where 0 leads out of the
    ///        memory too, something that stays inside
    /// @param address the failing address as an expression, or k_none
    /// @return an error: k_no_more_memory, or an empty text if no input led there
    [[nodiscard]] std::expected< scenario_t, std::string > follow(
        symbolic::c_arena&          arena,
        c_call_conditions&          conditions,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const emulation::fault_t&   fault,
        symbolic::id_t              address,
        const run_again_t&          again );

    /// @brief the input of @p run with 0 for every whole word added up in @p address. none if there is no such word
    [[nodiscard]] std::optional< scenario_t > without_pointers(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        symbolic::id_t              address );

    /// @brief drops the pointers of @p given that @p run does not have
    /// @note reads are numbered along the path. on another path the same number is another read, and the memory that
    ///       was lent for it is free again
    void keep_followed( scenario_t& given, const recorded_run_t& run );

} // namespace devmp::devirt::recovery
