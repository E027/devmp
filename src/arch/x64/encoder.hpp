#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "binary/bytes.hpp"

namespace devmp::arch::x64 {

    inline constexpr std::uint8_t k_nop{ 0x90 };
    inline constexpr std::uint8_t k_ret{ 0xC3 };
    inline constexpr std::uint8_t k_int3{ 0xCC };
    inline constexpr std::uint8_t k_hlt{ 0xF4 };
    inline constexpr std::uint8_t k_call{ 0xE8 };  ///< rel32
    inline constexpr std::uint8_t k_jump{ 0xE9 };  ///< rel32
    inline constexpr std::uint8_t k_rex_w{ 0x48 }; ///< the prefix for 64-bit operands

    /// @brief size of call rel32 and jmp rel32
    inline constexpr std::uint32_t k_branch_size{ 1 + sizeof( binary::distance_t ) };

    /// @brief jmp rel32, placed at @p at. none if @p target is out of reach
    [[nodiscard]] std::optional< std::array< std::uint8_t, k_branch_size > > jump(
        binary::c_rva at, binary::c_rva target );

    inline constexpr std::size_t k_push_address_size{ 15 };

    /// @brief code to be placed at @p at that pushes the address of @p target and changes no register and no flag. none
    ///        if @p target is out of reach
    [[nodiscard]] std::optional< std::array< std::uint8_t, k_push_address_size > > push_address(
        binary::c_rva at, binary::c_rva target );

    inline constexpr std::uint32_t k_branch_through_size{ 6 };
    inline constexpr std::uint32_t k_load_through_size{ 7 };

    /// @brief call [ rip + x ], placed at @p at, x leading to @p slot. none if it is out of reach
    [[nodiscard]] std::optional< std::array< std::uint8_t, k_branch_through_size > > call_through(
        binary::c_rva at, binary::c_rva slot );

    /// @brief jmp [ rip + x ]
    [[nodiscard]] std::optional< std::array< std::uint8_t, k_branch_through_size > > jump_through(
        binary::c_rva at, binary::c_rva slot );

    /// @brief mov @p to, [ rip + x ]
    [[nodiscard]] std::optional< std::array< std::uint8_t, k_load_through_size > > load_through(
        binary::c_rva at, e_gpr to, binary::c_rva slot );

    /// @brief whether linkers and compilers pad functions with @p byte
    [[nodiscard]] constexpr bool is_filler( const std::uint8_t byte ) noexcept {
        return byte == k_int3 || byte == k_nop || byte == 0;
    }

    /// @brief the few instructions devmp writes itself; code made from a model is LLVM's
    class c_encoder {
    public:
        /// @brief mov @p to, @p value
        c_encoder& move( e_gpr to, std::uint64_t value );

        /// @brief mov [ rsp + @p at ], @p from
        c_encoder& store_on_stack( std::int8_t at, e_gpr from );

        /// @brief add rsp, @p by
        c_encoder& move_rsp( std::int8_t by );

        /// @brief call @p to
        c_encoder& call( e_gpr to );

        c_encoder& ret( );

        /// @brief adds int3 until there are @p size bytes
        c_encoder& pad( std::size_t size );

        [[nodiscard]] std::span< const std::uint8_t > bytes( ) const noexcept { return m_bytes; }

    private:
        std::vector< std::uint8_t > m_bytes{ };
    };

} // namespace devmp::arch::x64
