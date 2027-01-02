#pragma once

#include <cstdint>
#include <optional>

#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief the instruction at @p at. none outside the image, or if the bytes there are not one
    [[nodiscard]] std::optional< arch::x64::instruction_t > instruction_at(
        const emulation::c_program& image, binary::c_rva at );

    /// @brief the same, but none outside the program's own code either
    [[nodiscard]] std::optional< arch::x64::instruction_t > program_instruction_at(
        const emulation::c_program& image, binary::c_rva at );

    /// @brief whether the code right behind @p i may run after it
    [[nodiscard]] bool goes_on( const arch::x64::instruction_t& i ) noexcept;

    /// @brief whether @p i leaves the same value in its first operand, a register, whatever was in the registers
    ///        before: xor eax, eax for example, or an or with all ones
    [[nodiscard]] bool is_fixed( const arch::x64::instruction_t& i );

    /// @brief how many bytes @p i puts on the stack, negative if it takes them off. none if the code alone does not say
    [[nodiscard]] std::optional< std::int64_t > pushed_by( const arch::x64::instruction_t& i );

    /// @brief the place in the image that @p i has a distance to: the target of a direct branch, or an operand relative
    ///        to rip. @p next is the address behind the instruction
    [[nodiscard]] std::optional< binary::c_rva > place_named_by(
        const arch::x64::instruction_t& i, binary::c_rva next );

    /// @brief the target of a direct branch or call, none for any other instruction
    [[nodiscard]] std::optional< binary::c_rva > target_of( const arch::x64::instruction_t& i, binary::c_rva next );

    /// @brief where in the program's own code a jump or a call goes through a constant pointer next to it. none for any
    ///        other instruction, and for an import, whose pointer the system sets
    [[nodiscard]] std::optional< binary::c_rva > target_through_pointer(
        const emulation::c_program& image, const arch::x64::instruction_t& i, binary::c_rva next );

    /// @brief where a function ends that begins at @p begin and is not in the exception table: at the first padding
    ///        that nothing before runs into, or at the next listed function
    [[nodiscard]] binary::c_rva end_of_unlisted( const emulation::c_program& image, binary::c_rva begin );

    /// @brief whether the code at @p at overwrites its return address or takes it off the stack before it decides
    ///        anything. a function never does that, but the pieces that the protector puts into the bodies of virtual
    ///        functions do. direct jumps and calls are followed
    [[nodiscard]] bool loses_return_address( const emulation::c_program& image, binary::c_rva at );

    /// @brief whether the function listed at @p at does not have the prologue that its unwind data describes: the
    ///        protector has taken its code away
    [[nodiscard]] bool has_lost_its_code( const emulation::c_program& image, binary::c_rva at );

    /// @brief whether the instruction at @p from leads from one piece of the protector to another, both where functions
    ///        have lost their code
    /// @note a compiler's code may be left there too, and that calls real functions. it is told apart by a complete
    ///       prologue at @p to that is more than a push, or by @p from being in emulation::left_code_t
    [[nodiscard]] bool is_between_pieces( const emulation::c_program& image, binary::c_rva from, binary::c_rva to );

    struct lost_branch_t {
        binary::c_rva m_from{ };
        binary::c_rva m_to{ };
    };

    /// @brief a branch from a part of a function that still runs natively into the part the VM runs. compilers move
    ///        code that seldom runs into a part of its own, and the protector takes only the first one, so nothing is
    ///        left where the branch goes and the protected program crashes there itself
    /// @pre the VM runs the function at @p at
    [[nodiscard]] std::optional< lost_branch_t > branch_into_lost_code(
        const emulation::c_program& image, binary::c_rva at );

    /// @brief the target of the direct call right before @p returns_to, none if there is no such call
    /// @note in the protector's code only its own pieces are called that way. it calls functions through their address
    [[nodiscard]] std::optional< binary::c_rva > called_before(
        const emulation::c_program& image, binary::c_rva returns_to );

    /// @brief whether a call of @p to can be one of a function. compiled code does not call the middle of a listed
    ///        function, but the way into the VM does: there are pieces of it where the bodies of virtual functions were
    [[nodiscard]] bool may_be_function( const emulation::c_program& image, binary::c_rva to );

    /// @brief whether the code at @p at just goes on into the protector's section, without calling a function on the
    ///        way. that is how a virtual function starts, and what is left where the body of one was
    [[nodiscard]] bool leads_to_vm( const emulation::c_program& image, binary::c_rva at );

    /// @brief the function that the code at @p at jumps to after computing something in registers only, otherwise @p
    ///        at. the new code has such a piece before a filter that needs its frame, see codegen::frame_filter_name
    [[nodiscard]] binary::c_rva filter_behind( const emulation::c_program& image, binary::c_rva at );

} // namespace devmp::devirt::vmprotect
