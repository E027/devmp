#pragma once

#include <cstdint>

namespace devmp::arch {

    /// @brief how a run ends when it does not return
    enum class e_trap : std::uint8_t {
        none,
        fail_fast,  ///< int 29h
        breakpoint, ///< int3, which compilers put behind calls that never return
        undefined,  ///< ud2
        read,       ///< below k_lowest_mapped
        write,
        divide,
        divide_overflow, ///< INT_MIN / -1
        no_return,       ///< the last function called never returns
        cut,             ///< the last function called did not return this time
        thrown,          ///< the last function called threw, and nothing here caught it
    };

    /// @brief the first 64 KiB are never mapped, an access there is a null pointer
    inline constexpr std::uint64_t k_lowest_mapped{ 0x10000 };

    /// @brief a trap that comes with an address
    [[nodiscard]] constexpr bool is_access( const e_trap trap ) noexcept {
        return trap == e_trap::read || trap == e_trap::write;
    }

    /// @brief an instruction whose only purpose is to trap
    [[nodiscard]] constexpr bool is_instruction( const e_trap trap ) noexcept {
        return trap == e_trap::fail_fast || trap == e_trap::breakpoint || trap == e_trap::undefined;
    }

} // namespace devmp::arch
