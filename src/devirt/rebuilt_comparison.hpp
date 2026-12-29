#pragma once

#include <span>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "devirt/judge/seen_run.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief makes up calls of the protected function @p f and runs them on @p old_code, an emulator of its file.
    ///        calls that do not return are left out
    /// @note they need nothing from the devirtualization, so they can run at the same time
    [[nodiscard]] std::vector< judge::known_call_t > protected_calls(
        const emulation::c_program& image, emulation::c_emulator& old_code, const vmprotect::vm_function_t& f );

    /// @brief a replaced function, and what the protected one did in the calls to compare
    struct compared_t {
        binary::c_rva                      m_rva{ };
        std::vector< judge::known_call_t > m_calls{ };
        std::vector< judge::known_run_t >  m_runs{ };    ///< for a function that calls others
        std::vector< judge::known_run_t >  m_failing{ }; ///< see judge::chosen_code_t::m_failing
    };

    struct difference_t {
        binary::c_rva m_rva{ };
        std::string   m_why{ };
    };

    /// @brief runs the functions of the rebuilt file @p after and compares them with what the protected ones did.
    ///        returns the first difference of every function that has one
    /// @param filters see rebuilt_t::m_filters
    /// @param partial some functions may fall back to the original body. a call that runs out of steps is no difference
    ///        then
    [[nodiscard]] std::vector< difference_t > compare(
        const emulation::c_program&             image,
        const emulation::c_program&             after,
        std::span< const compared_t >           functions,
        const decltype( rebuilt_t::m_filters )& filters,
        bool                                    partial );

} // namespace devmp::devirt
