#pragma once

#include <cstdint>
#include <optional>

#include "arch/x64/instruction.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/operations.hpp"
#include "symbolic/expr/value.hpp"

namespace devmp::arch::x64 {

    // bit numbers in the flags register
    inline constexpr int k_cf_bit{ 0 };
    inline constexpr int k_pf_bit{ 2 };
    inline constexpr int k_af_bit{ 4 };
    inline constexpr int k_zf_bit{ 6 };
    inline constexpr int k_sf_bit{ 7 };
    inline constexpr int k_of_bit{ 11 };

    /// @brief CF, like the flags below as 0 or 1 in one byte. @p f has to be known; what it does not store is derived
    ///        from the result
    [[nodiscard]] symbolic::c_value carry_flag( symbolic::c_arena& a, const flags_t& f );

    [[nodiscard]] symbolic::c_value overflow_flag( symbolic::c_arena& a, const flags_t& f );

    [[nodiscard]] symbolic::c_value zero_flag( symbolic::c_arena& a, const flags_t& f );

    [[nodiscard]] symbolic::c_value sign_flag( symbolic::c_arena& a, const flags_t& f );

    [[nodiscard]] symbolic::c_value parity_flag( symbolic::c_arena& a, const flags_t& f );

    /// @brief unknown if there are neither the flag nor the operands to derive it from
    [[nodiscard]] symbolic::c_value adjust_flag( symbolic::c_arena& a, const flags_t& f );

    /// @brief the value pushfq stores: the flags of @p f, which has to be known, and the bits of @p others
    [[nodiscard]] symbolic::c_value flags_word( symbolic::c_arena& a, const flags_t& f, std::uint64_t others );

    /// @brief the flags popfq takes from @p word, all explicit, because there is no result to derive them from
    [[nodiscard]] flags_t flags_in( symbolic::c_value word );

    /// @brief @p cond as 0 or 1 in one byte, none if the flags are unknown
    [[nodiscard]] std::optional< symbolic::c_value > condition(
        symbolic::c_arena& a, const flags_t& f, e_condition cond );

    /// @brief flags of a result with this CF and OF. AF is 0: undefined in the manual after a shift, a multiplication
    ///        or a logic instruction, and cleared by QEMU
    [[nodiscard]] flags_t flags_of( symbolic::c_value res, symbolic::c_value cf, symbolic::c_value of );

    /// @brief flags of the sum or difference @p res of @p a and @p b, with any carry already in it. AF is the carry
    ///        into bit 4
    [[nodiscard]] flags_t flags_sum(
        symbolic::c_value a, symbolic::c_value b, symbolic::c_value res, symbolic::c_value cf, symbolic::c_value of );

    /// @brief flags of and, or, xor and test
    [[nodiscard]] flags_t flags_logic( symbolic::c_value res );

    /// @brief flags of add, adc and xadd. @p cin is the carry adc adds
    [[nodiscard]] flags_t flags_add(
        symbolic::c_value a, symbolic::c_value b, symbolic::c_value res, std::optional< symbolic::c_value > cin = { } );

    /// @brief flags of sub, sbb and cmp. @p cin is the borrow sbb subtracts
    [[nodiscard]] flags_t flags_sub(
        symbolic::c_value a, symbolic::c_value b, symbolic::c_value res, std::optional< symbolic::c_value > cin = { } );

    /// @brief CF and OF say that the lower half alone is not the product, the other flags follow the lower half as in
    ///        QEMU
    [[nodiscard]] flags_t flags_mul( const wide_t& product, bool is_signed );

    /// @brief @p after if @p happens is 1, else @p before: a shift by 0 leaves the flags alone
    [[nodiscard]] flags_t flags_if( symbolic::c_value happens, const flags_t& after, const flags_t& before );

    /// @brief for instructions that do not touch CF
    [[nodiscard]] symbolic::c_value carry_or_unknown( symbolic::c_arena& a, const flags_t& f );

} // namespace devmp::arch::x64
