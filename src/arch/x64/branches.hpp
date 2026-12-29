#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>

#include "arch/x64/encoder.hpp"
#include "binary/address.hpp"
#include "binary/bytes.hpp"

namespace devmp::arch::x64 {

    struct branch_t {
        binary::c_rva                  m_at{ };
        bool                           m_call{ };   ///< otherwise a jmp
        std::optional< binary::c_rva > m_target{ }; ///< may lie outside the code; empty if it leaves the image
    };

    /// @brief every byte position in @p code that reads as call rel32 or jmp rel32, @p first being the rva of the first
    ///        byte
    /// @note also finds bytes in the middle of other instructions; the caller has to judge by the target
    [[nodiscard]] inline auto direct_branches( const std::span< const std::uint8_t > code, const binary::c_rva first ) {
        const auto places{ code.size( ) < k_branch_size ? 0 : code.size( ) - k_branch_size + 1 };

        return std::views::iota( std::size_t{ }, places )
             | std::views::filter(
                   [ code ]( const std::size_t i ) { return code[ i ] == k_call || code[ i ] == k_jump; } )
             | std::views::transform( [ code, first ]( const std::size_t i ) {
                   const auto target{ binary::read_target( code, i + 1 ).value_or( 0 ) };

                   return branch_t{ .m_at     = first + static_cast< std::uint32_t >( i ),
                                    .m_call   = code[ i ] == k_call,
                                    .m_target = binary::c_rva::from( first.value( ) + target ) };
               } );
    }

    /// @brief every place in the image that something in @p code reading as lea r64, [rip + x] takes the address of,
    ///        with the same reservation
    [[nodiscard]] inline auto addresses_taken_in(
        const std::span< const std::uint8_t > code, const binary::c_rva first ) {
        constexpr std::size_t k_size{ 7 };
        constexpr std::size_t k_distance_at{ 3 };

        const auto places{ code.size( ) < k_size ? 0 : code.size( ) - k_size + 1 };

        return std::views::iota( std::size_t{ }, places )
             | std::views::filter( [ code ]( const std::size_t i ) {
                   constexpr std::uint8_t k_rex_w{ 0x48 };
                   constexpr std::uint8_t k_rex_r{ 0x04 };
                   constexpr std::uint8_t k_lea{ 0x8D };
                   constexpr std::uint8_t k_rip{ 0x05 };     // mod 00, r/m 101
                   constexpr std::uint8_t k_to_mask{ 0x38 }; // the register it writes

                   return ( code[ i ] & ~k_rex_r ) == k_rex_w
                       && code[ i + 1 ] == k_lea
                       && ( code[ i + 2 ] & ~k_to_mask ) == k_rip;
               } )
             | std::views::transform( [ code, first ]( const std::size_t i ) {
                   const auto to{ binary::read_target( code, i + k_distance_at ) };
                   return to ? binary::c_rva::from( first.value( ) + *to ) : std::nullopt;
               } );
    }

} // namespace devmp::arch::x64
