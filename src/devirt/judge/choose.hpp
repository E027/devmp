#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/judge/uncovered_code.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/recovery/refusal.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    struct chosen_code_t {
        replacement_t m_replacement{ };
        std::size_t   m_judged{ };  ///< calls on which the code and the protected function gave the same answer
        std::size_t   m_unknown{ }; ///< calls that only the protected function answers. the code hands them over

        /// @brief on some judged input the protected function calls out of the program. the code hands these over
        bool m_calls_out{ };

        /// @brief why the code lacks some paths, on which the function calls others or follows a pointer
        std::string m_left_out{ };

        /// @brief every judged input that the protected function returned on
        /// @note the judge runs the code outside of the image with a stub as fallback. so the code has to be run on
        ///       these once more when it is in the file
        std::vector< known_call_t > m_calls{ };

        /// @brief the same for functions that call others, and for inputs found from the branches of the new code
        std::vector< known_run_t > m_runs{ };

        /// @brief runs with a failing access to memory. what happens then depends on the tables of the function, which
        ///        only exist in the file
        std::vector< known_run_t > m_failing{ };

        reach_t m_reach{ }; ///< by the calls and the runs together
    };

    /// @brief chooses code for the function at @p rva with the analysis @p e. code that gave a single wrong answer is
    ///        never chosen
    /// @param oracles run the protected function
    /// @param lifted the function as recovered from its blocks, or null
    [[nodiscard]] std::expected< chosen_code_t, std::string > choose_code(
        const emulation::c_program&          image,
        emulation::c_emulator_pool&          oracles,
        binary::c_rva                        rva,
        const function::analysis_t&          e,
        recovery::blocks::lifted_function_t* lifted,
        diagnostics::c_journal&              log );

    /// @brief chooses code for the function at @p rva, which calls others: writes all of its paths and compares it with
    ///        the protected function
    /// @param lifted the function as recovered from its blocks, or null. its paths are then found by runs
    /// @return an error that says what is in the way or where the two differ
    [[nodiscard]] std::expected< chosen_code_t, recovery::refusal_t > choose_calling_code(
        const binary::pe::c_file&            file,
        const emulation::c_program&          image,
        emulation::c_emulator&               explorer,
        emulation::c_emulator_pool&          oracles,
        binary::c_rva                        rva,
        recovery::blocks::lifted_function_t* lifted,
        diagnostics::c_journal&              log );

    /// @brief judges @p code, of a function that calls no others, on inputs that reach the rest of its instructions,
    ///        and adds these runs to it. an error if the two differ
    [[nodiscard]] std::expected< void, std::string > judge_uncovered_code(
        const binary::pe::c_file&   file,
        const emulation::c_program& image,
        emulation::c_emulator&      explorer,
        emulation::c_emulator_pool& oracles,
        chosen_code_t&              code,
        diagnostics::c_journal&     log );

} // namespace devmp::devirt::judge
