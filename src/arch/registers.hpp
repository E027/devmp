#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>

namespace devmp::arch {

    /// @brief in encoding order
    enum class e_gpr : std::uint8_t {
        a,
        c,
        d,
        b,
        sp,
        bp,
        si,
        di,
        r8,
        r9,
        r10,
        r11,
        r12,
        r13,
        r14,
        r15,
    };

    /// @brief size of a register, an address and a stack slot
    inline constexpr std::uint8_t k_word{ sizeof( std::uint64_t ) };

    inline constexpr std::size_t k_gpr_count{ 16 };
    inline constexpr std::size_t k_xmm_count{ 16 };

    /// @brief a value for each general-purpose register
    using gprs_t = std::array< std::uint64_t, k_gpr_count >;

    inline constexpr std::size_t k_rax{ static_cast< std::size_t >( e_gpr::a ) };
    inline constexpr std::size_t k_rcx{ static_cast< std::size_t >( e_gpr::c ) };
    inline constexpr std::size_t k_rdx{ static_cast< std::size_t >( e_gpr::d ) };
    inline constexpr std::size_t k_rsp{ static_cast< std::size_t >( e_gpr::sp ) };
    inline constexpr std::size_t k_rbp{ static_cast< std::size_t >( e_gpr::bp ) };

    /// @brief CF, PF, AF, ZF, SF, OF
    inline constexpr std::uint64_t k_arithmetic_flags{ 0x8D5 };

    /// @brief what is always set in user mode: the reserved bit 1 and IF
    inline constexpr std::uint64_t k_user_flags{ 0x202 };

    /// @brief x87 control word of a new thread: 53-bit precision, exceptions masked
    inline constexpr std::uint64_t k_x87_control{ 0x27F };

    /// @brief mxcsr of a new thread: round to nearest, exceptions masked
    inline constexpr std::uint32_t k_mxcsr{ 0x1F80 };

    /// @brief the bits of mxcsr that collect the exceptions there were. the others are the mode it computes in
    inline constexpr std::uint32_t k_mxcsr_seen{ 0x3F };

    inline constexpr std::array< const char*, k_gpr_count > k_gpr_names{
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
    };

    /// @brief index of the register with that name
    [[nodiscard]] constexpr std::optional< std::size_t > gpr_named( const std::string_view name ) noexcept {
        for ( std::size_t r{ }; r < k_gpr_count; ++r )
            if ( name == k_gpr_names[ r ] )
                return r;

        return std::nullopt;
    }

    class c_register_set {
    public:
        constexpr c_register_set( ) noexcept = default;

        [[nodiscard]] static constexpr c_register_set gpr( const std::size_t i ) noexcept {
            return c_register_set{ 1U << i };
        }

        [[nodiscard]] static constexpr c_register_set of( const e_gpr r ) noexcept {
            return gpr( static_cast< std::size_t >( r ) );
        }

        [[nodiscard]] static constexpr c_register_set xmm( const std::size_t i ) noexcept {
            return c_register_set{ 1U << ( k_gpr_count + i ) };
        }

        [[nodiscard]] static constexpr c_register_set every_gpr( ) noexcept {
            return c_register_set{ ( 1U << k_gpr_count ) - 1 };
        }

        [[nodiscard]] static constexpr c_register_set every( ) noexcept { return c_register_set{ ~0U }; }

        [[nodiscard]] constexpr bool has_gpr( const std::size_t i ) const noexcept { return meets( gpr( i ) ); }

        [[nodiscard]] constexpr bool has_xmm( const std::size_t i ) const noexcept { return meets( xmm( i ) ); }

        [[nodiscard]] constexpr bool empty( ) const noexcept { return m_bits == 0; }

        [[nodiscard]] constexpr bool meets( const c_register_set o ) const noexcept { return !( *this & o ).empty( ); }

        [[nodiscard]] constexpr c_register_set operator|( const c_register_set o ) const noexcept {
            return c_register_set{ m_bits | o.m_bits };
        }

        [[nodiscard]] constexpr c_register_set operator&( const c_register_set o ) const noexcept {
            return c_register_set{ m_bits & o.m_bits };
        }

        [[nodiscard]] constexpr c_register_set operator-( const c_register_set o ) const noexcept {
            return c_register_set{ m_bits & ~o.m_bits };
        }

        constexpr c_register_set& operator|=( const c_register_set o ) noexcept { return *this = *this | o; }

        constexpr c_register_set& operator&=( const c_register_set o ) noexcept { return *this = *this & o; }

        [[nodiscard]] constexpr bool operator==( const c_register_set& ) const noexcept = default;

        /// @brief for logs: bit i is gpr i, bit 16 + i is xmm i
        [[nodiscard]] constexpr std::uint32_t bits( ) const noexcept { return m_bits; }

    private:
        constexpr explicit c_register_set( const std::uint32_t bits ) noexcept : m_bits{ bits } {}

        std::uint32_t m_bits{ };
    };

} // namespace devmp::arch
