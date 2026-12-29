#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "arch/trap.hpp"
#include "arch/x64/instruction.hpp"

namespace devmp::arch::x64 {

    /// @brief the instruction @p bytes begin with
    [[nodiscard]] std::optional< instruction_t > decode( std::span< const std::uint8_t > bytes ) noexcept;

    /// @brief the instruction @p bytes begin with, taking its operand from a register instead of from memory
    /// @param reg 0 to 7
    /// @return none if it has no memory operand, or does something else with a register
    [[nodiscard]] std::optional< std::vector< std::uint8_t > > with_register(
        std::span< const std::uint8_t > bytes, std::uint8_t reg );

    /// @brief an instruction that can be executed outside of its program
    struct detached_t {
        std::vector< std::uint8_t > m_code{ };
        std::uint8_t                m_base{ };   ///< the register that has to point at its memory operand, if any
        bool                        m_stores{ }; ///< to that operand
    };

    /// @brief the AVX instruction @p bytes begin with, its memory operand addressed by one free register
    /// @return none if it reads or writes more than that operand, or computes with rsp
    [[nodiscard]] std::optional< detached_t > detach( std::span< const std::uint8_t > bytes );

    inline constexpr std::size_t k_longest_trap{ 3 }; ///< how many bytes trap_of looks at

    /// @brief which trap @p bytes begin with
    [[nodiscard]] constexpr e_trap trap_of( const std::span< const std::uint8_t > bytes ) noexcept {
        constexpr std::uint8_t k_address_size{ 0x67 };

        const auto is{ [ & ]( const std::size_t at, const std::uint8_t first, const std::uint8_t second ) {
            return bytes.size( ) >= at + 2 && bytes[ at ] == first && bytes[ at + 1 ] == second;
        } };

        const auto prefixed{ !bytes.empty( ) && bytes[ 0 ] == k_address_size ? std::size_t{ 1 } : std::size_t{ } };

        if ( is( 0, 0xCD, 0x29 ) )
            return e_trap::fail_fast;

        // ud2, ud1 and ud0. clang's sanitizers emit ud1 and put the kind of the failure into its operands
        if ( is( prefixed, 0x0F, 0x0B ) || is( prefixed, 0x0F, 0xB9 ) || is( prefixed, 0x0F, 0xFF ) )
            return e_trap::undefined;

        return !bytes.empty( ) && bytes[ 0 ] == 0xCC ? e_trap::breakpoint : e_trap::none;
    }

    [[nodiscard]] constexpr e_trap trap_of_int( const std::uint32_t number ) noexcept {
        switch ( number ) {
            case 3:    return e_trap::breakpoint;
            case 0x29: return e_trap::fail_fast;
            default:   return e_trap::none;
        }
    }

} // namespace devmp::arch::x64
