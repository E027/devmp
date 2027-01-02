#pragma once

#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/registers.hpp"
#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief the state in which the bytecode of a function begins, and how a call from inside of the VM compares to it
    /// @note the code that enters the VM puts all registers on the stack, above the data of the VM. to call the
    ///       function from inside, the VM does the same and goes to the beginning of its bytecode again. in a program
    ///       with a loader the bytecode first looks whether it is still on the same computer. a call from inside leaves
    ///       that out, so there the beginning is what comes after it
    class c_vm_entry {
    public:
        /// @brief what a path brings to that beginning
        struct call_t {
            /// the arguments and the registers that calls preserve, with rsp at the return address
            arch::x64::c_registers m_gpr{ };
            std::set< location_t > m_other{ }; ///< locations in the first state where this one has something else
        };

        /// @param idle call_t::m_other of the calls in earlier attempts
        c_vm_entry(
            symbolic::c_arena&      arena,
            c_static_machine&       machine,
            const binary::c_address function,
            std::set< location_t >  idle )
            : m_arena{ arena },
              m_machine{ machine },
              m_function{ function },
              m_idle{ std::move( idle ) } {}

        [[nodiscard]] binary::c_address function( ) const noexcept { return m_function; }

        [[nodiscard]] bool is_known( ) const noexcept { return m_first.m_rip != binary::c_address{ }; }

        /// @brief takes @p state as the first one. gives it back without everything that is different in some call. if
        ///        the function needs any of that, it is refused, otherwise it does not matter
        [[nodiscard]] state_t begin( state_t state );

        [[nodiscard]] bool is_at( binary::c_address rip, binary::c_address bytecode ) const noexcept {
            return is_known( ) && rip == m_first.m_rip && bytecode == m_first.m_bytecode;
        }

        /// @brief @p now, a state at the beginning of the bytecode, as a call
        /// @return if it is not a call: the expression it would return to, which has to be a number, or k_none if an
        ///         argument is missing
        [[nodiscard]] std::expected< call_t, symbolic::id_t > call( const state_t& now );

        /// @brief whether everything that is different in @p call is known not to matter. false if not. it is noted
        ///        then and counts from the next attempt on
        [[nodiscard]] bool admits( const call_t& call );

        [[nodiscard]] const std::set< location_t >& idle( ) const noexcept { return m_idle; }

        /// @brief this beginning as a run of the code comes to it. none if no call was found
        [[nodiscard]] std::optional< emulation::inner_entry_t > inner( ) const;

    private:
        /// @brief whether some byte of @p word holds something from before the bytecode that matters
        [[nodiscard]] bool holds_something( binary::c_address word ) const;

        /// @brief where @p now differs in the flags and in the stack below the registers, which begin at @p from. there
        ///        are the leftovers of the code that enters the VM, and the data of the VM
        /// @param by how much higher all this is in @p now
        [[nodiscard]] std::set< location_t > others_below(
            const state_t& now, binary::c_address from, std::uint64_t by );

        /// @brief the same as call, with the registers on the stack at @p from, and by @p by higher in @p now
        [[nodiscard]] std::expected< call_t, symbolic::id_t > call_from(
            const state_t& now, binary::c_address from, std::uint64_t by );

        symbolic::c_arena&     m_arena;
        c_static_machine&      m_machine;
        binary::c_address      m_function{ };
        std::set< location_t > m_idle{ };
        state_t                m_first{ }; ///< at the beginning of the bytecode

        /// the register that the VM addresses its stack with. known once a call was found
        std::size_t m_base{ arch::k_rsp };
    };

    /// @brief whether all of @p effects may come from the VM looking at its computer: it finds that through the data
    ///        that windows keeps for the thread
    [[nodiscard]] bool only_looks( std::span< const model::effect_t > effects );

    /// @brief the way of a function to its beginning in the VM, see c_vm_entry
    struct path_to_vm_t {
        state_t                          m_state{ };  ///< at the beginning
        std::vector< binary::c_address > m_passed{ }; ///< the native code before the VM without its first instruction
    };

    /// @brief follows the function at @p function until it begins in the VM. none if it has no bytecode, or more than
    ///        one way to it
    [[nodiscard]] std::optional< path_to_vm_t > path_to_vm( c_static_machine& machine, binary::c_address function );

    /// @brief @p entries of a program as they are in @p there, the same program moved by @p distance. those that are
    ///        not found there are left out
    /// @note adding the distance is not enough: some registers depend on where the image is, others on where it was
    ///       meant to be
    [[nodiscard]] std::vector< emulation::inner_entry_t > moved(
        std::span< const emulation::inner_entry_t > entries,
        const emulation::c_program&                 there,
        std::uint64_t                               distance );

    /// @brief the functions of a program that run in the VM, by the beginning of their bytecode
    class c_vm_functions {
    public:
        c_vm_functions( ) = default;

        /// @param found functions seen while the program ran, possibly with pieces of the protector among them. some
        ///        functions are only ever called inside of the VM, and nothing else shows them
        explicit c_vm_functions(
            const emulation::c_program& image, std::span< const vmprotect::vm_function_t > found = { } );

        /// @brief the function that begins at @p rip and @p bytecode
        [[nodiscard]] std::optional< binary::c_address > at( binary::c_address rip, binary::c_address bytecode ) const;

    private:
        /// @brief adds the functions at @p heads, except where another one is known already
        void add( const emulation::c_program& image, const std::set< binary::c_rva >& heads );

        /// none if several functions begin at the same place, because nothing says which one is meant
        std::map< std::pair< binary::c_address, binary::c_address >, std::optional< binary::c_address > >
            m_functions{ };
    };

} // namespace devmp::devirt::recovery::blocks
