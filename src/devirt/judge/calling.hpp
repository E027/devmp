#pragma once

#include <expected>
#include <functional>
#include <span>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief runs the protected function at @p rva on each of @p inputs. inputs it does not return on are left out
    [[nodiscard]] std::vector< known_run_t > watch_calls(
        const emulation::c_program&        image,
        emulation::c_emulator_pool&        old_code,
        binary::c_rva                      rva,
        std::span< const calling_input_t > inputs );

    /// @brief makes two versions of the program whose new code fills every undefined value with a pattern, the second
    ///        with the inverted one. whatever differs between them is undefined. empty if there is no such code
    using left_over_shown_t = std::function< std::vector< emulation::c_program >( ) >;

    /// @brief the same with @p own to say which functions of the image are answered instead of run. needed for an image
    ///        that was never protected
    [[nodiscard]] std::vector< known_run_t > watch_calls(
        const emulation::c_program&               image,
        emulation::c_emulator_pool&               old_code,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        std::span< const calling_input_t >        inputs );

    /// @brief runs the function at @p rva again on @p there, emulators with another stack, caller, thread and processor
    /// @note a word on the stack that differs there, and that the called function does not read, was left by the VM and
    ///       stops counting in @p known. whether it is read shows a run of the called function on @p explorer. bytes in
    ///       which the two programs of @p shown differ stop counting as well. they are only made if needed
    /// @note a word that both of them have exactly as the protected function has it on @p there takes that value,
    ///       because the new code is compared there
    /// @return for each run the first remaining difference, empty if there is none. an error if a called function takes
    ///        more arguments than are known
    [[nodiscard]] std::expected< std::vector< std::string >, std::string > differences_elsewhere(
        const emulation::c_program& image,
        emulation::c_emulator_pool& there,
        emulation::c_emulator&      explorer,
        binary::c_rva               rva,
        std::span< known_run_t >    known,
        const left_over_shown_t&    shown );

    /// @brief the first of these differences, or the error, or empty
    [[nodiscard]] std::string depends_on_circumstances(
        const emulation::c_program& image,
        emulation::c_emulator_pool& there,
        emulation::c_emulator&      explorer,
        binary::c_rva               rva,
        std::span< known_run_t >    known,
        const left_over_shown_t&    shown );

    /// @brief the same for runs that are not all needed: those with a difference are removed from @p known
    void leave_out_dependent(
        const emulation::c_program& image,
        emulation::c_emulator_pool& there,
        emulation::c_emulator&      explorer,
        binary::c_rva               rva,
        std::vector< known_run_t >& known,
        const left_over_shown_t&    shown );

    /// @brief removes something from an input, given a run on it. false if there was nothing to remove
    using take_out_t = std::function< bool( calling_input_t& input, const seen_run_t& seen ) >;

    /// @brief removes from the inputs of @p runs whatever @p take_out finds and runs them again. the function may take
    ///        another path then, so this is repeated a few times
    void watch_without(
        const emulation::c_program& image,
        emulation::c_emulator_pool& old_code,
        binary::c_rva               rva,
        std::vector< known_run_t >& runs,
        const take_out_t&           take_out );

    /// @brief removes writes of called functions past the end of reserved stack memory from @p input. other code has
    ///        something else there. for watch_without
    [[nodiscard]] bool drop_writes_past_taken( calling_input_t& input, const seen_run_t& seen );

    /// @brief removes writes of called functions that no real function would make from @p input: over a return address
    ///        or a saved register, through a leftover in an argument register, or past the return address from the
    ///        address of a local. for watch_without
    [[nodiscard]] bool drop_stray_writes( calling_input_t& input, const seen_run_t& seen );

    /// @brief the volatile registers that the protected function left unchanged in every run of @p known that returned
    [[nodiscard]] arch::c_register_set kept_in( std::span< const known_run_t > known ) noexcept;

    /// @brief describes a result that callers of the function at @p rva use although it is undefined in the runs of @p
    ///        known, or defined in a few bytes only. the judge could not tell a wrong result from a right one. empty if
    ///        there is none
    [[nodiscard]] std::string undetermined_result(
        const emulation::c_program& image, binary::c_rva rva, std::span< const known_run_t > known );

    /// @brief the first difference between @p known and the new code of the function at @p rva in @p after, empty if
    ///        there is none
    [[nodiscard]] std::string difference_in_calls(
        const emulation::c_program&    image,
        const emulation::c_program&    after,
        emulation::c_emulator_pool&    new_code,
        binary::c_rva                  rva,
        std::span< const known_run_t > known );

    /// @brief the same, but differences that cannot matter are ignored and stop counting in @p known. these are words
    ///        of the stack that the called function does not read, which shows a run of it on @p explorer, and bytes of
    ///        memory in which the programs of @p shown differ, if the protected function writes the same there in every
    ///        run
    [[nodiscard]] std::string difference_in_what_is_read(
        const emulation::c_program& image,
        emulation::c_emulator&      explorer,
        const emulation::c_program& after,
        emulation::c_emulator_pool& new_code,
        binary::c_rva               rva,
        std::span< known_run_t >    known,
        const left_over_shown_t&    shown = { } );

    /// @brief the same for each run
    [[nodiscard]] std::vector< std::string > differences_in_what_is_read(
        const emulation::c_program& image,
        emulation::c_emulator&      explorer,
        const emulation::c_program& after,
        emulation::c_emulator_pool& new_code,
        binary::c_rva               rva,
        std::span< known_run_t >    known,
        const left_over_shown_t&    shown = { } );

    /// @brief the same with @p own to say which functions of @p after are answered instead of run, see watch_calls
    [[nodiscard]] std::vector< std::string > differences_in_what_is_read(
        const emulation::c_program&               image,
        emulation::c_emulator&                    explorer,
        const emulation::c_program&               after,
        emulation::c_emulator_pool&               new_code,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        std::span< known_run_t >                  known,
        const left_over_shown_t&                  shown = { } );

} // namespace devmp::devirt::judge
