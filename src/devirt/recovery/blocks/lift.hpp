#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    class c_vm_functions;

    /// @brief a recovered function with all the paths through it
    struct lifted_function_t {
        symbolic::c_arena    m_arena{ };
        model::c_effect_tree m_tree{ };

        std::vector< emulation::inner_entry_t > m_inner_entries{ }; ///< of the functions that it calls inside of the VM

        /// where it takes memory for its frame. none if addresses of the VM are kept in there, see manner_t
        std::vector< emulation::taken_frame_t > m_taken_frames{ };

        /// where its calls return to in the VM. a tail call is not listed, because an exception from it is up to the
        /// caller
        std::set< binary::c_address > m_returns{ };

        /// of these, where its code goes on. the other calls do not come back
        std::set< binary::c_address > m_comes_back{ };

        /// an exception from one of its calls ends the program. lift does not know that, its caller may set it
        bool m_ends_exceptions{ };

        bool m_forgets_addresses{ }; ///< the VM had left addresses of the frame in it, and they were dropped
        bool m_meets_others{ };      ///< one of manner_t::m_others begins on a path through it

        /// how it handles exceptions. its calls have with them what is done then
        std::optional< vmprotect::unwinder_t > m_unwinder{ };

        /// filter functions that look at its frame. lift does not know them either
        std::set< binary::c_rva > m_frame_filters{ };
    };

    /// @brief why a function was not recovered
    struct not_lifted_t {
        std::string m_why{ };
        bool        m_is_final{ }; ///< it makes a call that no new code can make, see vmprotect::why_not_called
    };

    /// @brief what can be done in more than one way when a function is recovered
    struct manner_t {
        /// the other functions that run in the VM. if the code goes to one of them without leaving the VM, that becomes
        /// a call. without them it is a part of the function. a function that goes to its own beginning calls itself
        /// either way, but without callees there are no calls at all
        const c_vm_functions* m_others{ };

        /// keep the addresses that the VM leaves in the frame. code that reads such a word before it writes there then
        /// does what the protected code does. in any other function this only makes stores that nobody needs
        bool m_keeps_addresses{ };
    };

    /// @brief recovers the function at @p rva. an error says what in its code stands in the way its code is run
    ///        symbolically, straight from the image. a place is an instruction and a position in the bytecode, and
    ///        paths that come to the same place go on together from there. whatever they all bring along unchanged
    ///        keeps its value there: the numbers of the VM, and what the function was given. the rest becomes variables
    ///        of that place. if a later path has a different number, that is one more variable, and the code behind the
    ///        place is run again. there are only so many of them, so this comes to an end
    /// @param callees knows which functions of the program are called and not followed. null: none, and the function
    ///        may not call anything outside of the program
    /// @note this neither searches for inputs nor looks at a recorded run. a loop is a place that the code comes back
    ///       to, and paths that part and join again cost as much as their code, not as much as all the ways through it
    [[nodiscard]] std::expected< std::unique_ptr< lifted_function_t >, not_lifted_t > lift(
        const emulation::c_program& image,
        binary::c_rva               rva,
        vmprotect::c_callees*       callees,
        diagnostics::c_journal&     log,
        const manner_t&             manner = { } );

} // namespace devmp::devirt::recovery::blocks
