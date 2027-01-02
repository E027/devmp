#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/memory.hpp"
#include "arch/x64/registers.hpp"
#include "binary/address.hpp"
#include "binary/unwinding.hpp"
#include "devirt/vmprotect/stack_pointer.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief the name of a symbol for garbage: whatever a register or the stack happened to hold
    [[nodiscard]] std::string garbage_name( std::size_t number );

    [[nodiscard]] bool is_garbage( std::string_view name ) noexcept;

    /// @brief whether @p e is an address in the stack, or its lower half
    [[nodiscard]] bool is_stack_address( const symbolic::c_arena& arena, symbolic::id_t e );

    /// @brief garbage for the bytes that are left of @p address, one in the stack, once a narrower value was written
    ///        over the others, as in mov rax, rsp; mov al, 1. the new code has its frame somewhere else, so it would
    ///        leave other bytes
    /// @note always the same symbol for the same address
    [[nodiscard]] symbolic::id_t rest_of_address( symbolic::c_arena& arena, symbolic::id_t address );

    /// @brief the @p size bytes of @p stack at @p at, see c_memory::load and rest_of_address
    [[nodiscard]] symbolic::id_t read_stack(
        symbolic::c_arena& arena, const arch::x64::c_memory& stack, binary::c_address at, std::uint8_t size );

    /// @brief whether the symbol @p name was given to the function, so it means the same everywhere in it
    [[nodiscard]] bool is_of_entry( std::string_view name ) noexcept;

    /// @brief the symbol for what the GPR @p r holds at the entry, if no argument comes in it
    [[nodiscard]] std::string entry_name( std::size_t r );

    /// @brief whether @p e is the return address of the function itself
    [[nodiscard]] bool is_own_return_address( const symbolic::c_arena& arena, symbolic::id_t e );

    /// the symbol for the address that a handler of an exception returns to
    inline constexpr std::string_view k_out_of_handler{ "entry_out_of_handler" };

    [[nodiscard]] bool is_handler_return( const symbolic::c_arena& arena, symbolic::id_t e );

    /// @brief whether the caller needs @p e back as it was: a register that calls preserve, or the return address
    [[nodiscard]] bool is_callers( const symbolic::c_arena& arena, symbolic::id_t e );

    /// @brief a call that has not returned yet
    struct open_call_t {
        binary::c_address m_at{ }; ///< where its return address is
        std::uint64_t     m_returns_to{ };

        [[nodiscard]] auto operator<=>( const open_call_t& ) const = default;
    };

    /// @brief code that an exception runs: a handler, or a cleanup step before it that is a part of the function
    ///        (binary::destructor_t::is_part)
    struct handling_t {
        binary::try_t   m_try{ };
        binary::catch_t m_by{ }; ///< without code for a cleanup step

        binary::c_address m_rsp{ };   ///< of the function when it was left. below that the stack is the handler's
        binary::c_address m_frame{ }; ///< of the function. the handler is given its address

        std::vector< binary::unwinding_t > m_after{ }; ///< what the exception does once a cleanup step is done

        [[nodiscard]] bool is_step( ) const noexcept { return m_by.m_code == binary::c_rva{ }; }

        /// @brief whether this is an __except block. it runs in the function, so handling is over as soon as it begins
        [[nodiscard]] bool is_in_function( ) const noexcept { return m_by.m_in_function; }

        [[nodiscard]] auto operator<=>( const handling_t& ) const = default;
    };

    /// @brief an expression that the next instruction needs as a number, and all the numbers it can be
    struct choice_t {
        symbolic::id_t               m_of{ symbolic::k_none };
        std::vector< std::uint64_t > m_values{ }; ///< if there are none, no input leads here

        /// if m_of is the address of a table entry or of the next place in the bytecode: the symbol of what was read
        /// there, and what it is for each of the values
        std::string                  m_read{ };
        std::vector< std::uint64_t > m_found{ };

        bool m_is_cut{ }; ///< m_of could have other values too, but the table has no entries for them
    };

    /// @brief what memory outside of the stack is known to hold
    struct known_memory_t {
        symbolic::id_t m_address{ symbolic::k_none };
        symbolic::id_t m_value{ symbolic::k_none };
        std::uint8_t   m_size{ };
    };

    /// @brief the lowest address in the stack that a variable can be
    struct lowest_place_t {
        binary::c_address m_at{ };           ///< null: no limit is known
        bool              m_in_frame{ };     ///< it counts down, but not below the frame, which begins at m_at
        bool              m_in_arguments{ }; ///< it may point to the arguments too, from their home on

        [[nodiscard]] bool operator==( const lowest_place_t& ) const = default;
    };

    /// @brief the part of the stack that others can read and write, because they have an address in it
    struct shared_t {
        binary::c_address m_from{ }; ///< the frame from here to the end of the home. null: none of it
        bool m_arguments{ };         ///< the stack arguments. they follow the home, so an address there reaches them

        [[nodiscard]] auto operator<=>( const shared_t& ) const noexcept = default;

        [[nodiscard]] bool is_any( ) const noexcept { return *this != shared_t{ }; }

        [[nodiscard]] bool has( binary::c_address at ) const noexcept;

        /// @brief what is in one of the two
        [[nodiscard]] shared_t with( const shared_t& other ) const noexcept;
    };

    /// @brief memory taken from the stack by a size that is no number (alloca). it ends at m_from
    /// @note the stack pointer has to stay a number, so this memory gets a fixed address far below the frame. the new
    ///       code takes it wherever the program has room
    struct reserve_t {
        symbolic::id_t    m_size{ symbolic::k_none }; ///< k_none: nothing was taken, or the size is not known here
        binary::c_address m_from{ };                  ///< null: nothing was taken

        [[nodiscard]] bool operator==( const reserve_t& ) const = default;
    };

    /// @brief the state of a path, except for the registers that every machine has
    struct context_t {
        binary::c_address m_rip{ };
        binary::c_address m_bytecode{ }; ///< the last of it that was read, null outside of the VM

        /// bits 128 to 255 of the ymm registers, in halves. k_none: anything, which is what a call leaves there
        std::array< symbolic::id_t, 2 * arch::k_xmm_count > m_upper{ };

        /// the x87 stack from its bottom: the low 64 bits of a number, then the upper 16. k_none: not in use
        std::array< symbolic::id_t, 16 > m_x87{ };

        arch::x64::c_memory        m_stack{ };
        std::vector< open_call_t > m_calls{ };

        /// numbers that expressions have on this path because of the decisions made on it
        std::unordered_map< symbolic::id_t, std::uint64_t > m_known{ };

        std::vector< choice_t > m_open{ }; ///< next places in the bytecode that were read but not decided on

        /// this part of the stack is treated like any memory. what m_stack has of it is only what is known to be there
        shared_t m_shared{ };

        std::map< std::string, lowest_place_t > m_pointers{ }; ///< the symbols that may be addresses in the stack

        /// the symbols that stand for something the program has given or read, whichever way the code came here. one of
        /// these may be a pointer to a function. it is never an address of the VM's own
        std::set< std::string > m_foreign{ };

        /// the symbols that stand for something kept for later on all these ways, see c_static_machine::is_saved
        std::set< std::string > m_saved{ };

        /// what was read since the last write or call, so that it is the same when it is read again. compilers check a
        /// value in memory and then read it once more to choose a case by it
        std::vector< known_memory_t > m_memory{ };

        /// rsp and the site of the last call at each depth of the stack, the deepest one last. the site has no name if
        /// the call was made through a pointer
        std::vector< std::pair< binary::c_address, emulation::call_site_t > > m_last_calls{ };

        reserve_t                   m_reserve{ };
        vmprotect::c_stack_pointers m_stack_pointers{ };
        std::vector< handling_t >   m_handling{ }; ///< the handlers this path is in, the outermost first

        bool m_compared{ }; ///< a repeated cmps or scas at m_rip did one step, now its flags decide if it goes on
    };

    struct state_t : context_t {
        arch::x64::c_registers                              m_gpr{ };
        std::array< symbolic::id_t, 2 * arch::k_xmm_count > m_xmm{ };
        arch::x64::flags_t                                  m_flags{ };
    };

} // namespace devmp::devirt::recovery::blocks
