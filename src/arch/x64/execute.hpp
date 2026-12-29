#pragma once

#include <cstdint>
#include <optional>

#include "arch/x64/instruction.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/registers.hpp"
#include "symbolic/expr/value.hpp"

namespace devmp::arch::x64 {

    /// @brief the machine instructions are applied to. execute_instruction knows what an instruction computes; how
    ///        memory is addressed, what the stack holds and where control goes is up to the machine
    class c_machine {
    public:
        virtual ~c_machine( ) = default;

        [[nodiscard]] virtual symbolic::c_arena& arena( ) = 0;

        [[nodiscard]] virtual flags_t& flags( ) = 0;

        [[nodiscard]] virtual symbolic::c_value read_register( gpr_view_t view ) = 0;

        virtual void write_register( gpr_view_t view, symbolic::c_value value ) = 0;

        /// @brief whether it has the upper 128 bits of the ymm registers too, as halves 2 and 3
        [[nodiscard]] virtual bool has_upper( ) const noexcept { return false; }

        /// @brief 64 bits of xmm @p reg, half 0 being the low ones
        [[nodiscard]] virtual symbolic::c_value read_xmm( std::uint8_t reg, std::uint8_t half ) = 0;

        virtual void write_xmm( std::uint8_t reg, std::uint8_t half, symbolic::c_value value ) = 0;

        /// @brief the value of a register, memory or immediate operand
        [[nodiscard]] virtual symbolic::c_value read( const operand_t& op, std::uint16_t bits ) = 0;

        virtual void write( const operand_t& op, symbolic::c_value value ) = 0;

        /// @brief @p cond as 0 or 1, unknown if the flags do not tell
        [[nodiscard]] virtual symbolic::c_value condition( e_condition cond ) = 0;

        /// @brief makes @p condition an assumption the model depends on: it held in the recorded run
        /// @return false if it is known not to hold, the instruction is then not modelled
        [[nodiscard]] virtual bool assume( symbolic::c_value condition ) = 0;

        /// @brief add rsp, @p delta
        virtual void move_rsp( std::int64_t delta ) = 0;

        /// @brief the address of @p mem, into @p dst
        virtual void lea( const operand_t& dst, const operand_t& mem ) = 0;

        virtual void push( symbolic::c_value value ) = 0;

        /// @brief the value on top of the stack. unlike push it leaves rsp alone, because pop has to move it at the
        ///        right moment
        [[nodiscard]] virtual symbolic::c_value pop( ) = 0;

        virtual void push_flags( ) = 0;

        virtual void pop_flags( ) = 0;

        /// @brief like call and ret this only tells the machine: where the walk goes on is its own business
        virtual void jump( const instruction_t& dec ) = 0;

        virtual void call( const instruction_t& dec ) = 0;

        /// @param extra what ret imm16 pops besides the return address
        virtual void ret( std::int64_t extra ) = 0;

        /// @brief everything @p dec may have written becomes unknown
        virtual void unmodelled( const instruction_t& dec ) = 0;
    };

    void execute_instruction( c_machine& machine, const instruction_t& dec );

    /// @brief the register a 32-bit bsf, bsr or cmpxchg may leave unwritten. the processor then keeps its upper half
    ///        and Unicorn clears it, so no program can rely on either
    [[nodiscard]] std::optional< std::size_t > may_leave_upper_half( const instruction_t& dec ) noexcept;

    /// @brief whether a modelled movs or stos has a rep prefix, in which case each round is a recorded step of its own.
    ///        none for any other instruction
    [[nodiscard]] std::optional< bool > repeats( const instruction_t& dec );

    /// @brief whether it is a cmps or scas that goes on until it finds what it looks for. one round of it is the same
    ///        instruction without the prefix
    [[nodiscard]] bool compares_until( const instruction_t& dec ) noexcept;

} // namespace devmp::arch::x64
