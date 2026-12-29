#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "binary/windows/pe.hpp"
#include "built_function.hpp"

namespace devmp::tests {

    inline constexpr std::uint32_t k_thread_index{ k_data + 0x40 }; ///< which of a thread's copies is the program's
    inline constexpr std::uint32_t k_thread_values{ k_imports + 0x900 }; ///< what one starts with

    /// @brief thread variables: two words with a value, and zeros
    [[nodiscard]] inline binary::windows::pe_thread_directory64_t thread_directory( ) {
        const auto at{ []( const std::uint32_t rva ) { return ( k_base + rva ).value( ); } };

        return { .m_begin  = at( k_thread_values ),
                 .m_end    = at( k_thread_values + 8 ),
                 .m_index  = at( k_thread_index ),
                 .m_zeroes = 0x10 };
    }

    /// @brief a program with a function that compares its argument with the second variable
    /// @param told the description of the variables
    [[nodiscard]] inline bytes_t with_thread_variables( const binary::windows::pe_thread_directory64_t& told ) {
        constexpr std::uint32_t k_told{ k_imports + 0x800 };

        bytes_t code{ };

        to( code, { 0x8B, 0x05 }, k_thread_index );                              // mov eax, [ index ]
        plain( code, { 0x65, 0x48, 0x8B, 0x0C, 0x25, 0x58, 0x00, 0x00, 0x00 } ); // mov rcx, gs:[ 58h ]
        plain( code, { 0x48, 0x8B, 0x04, 0xC1, 0x8B, 0x40, 0x04 } ); // mov rax, [ rcx + rax * 8 ]; mov eax, [ rax + 4 ]
        plain( code, { 0x3B, 0xC2, 0x75, 0x02, 0x33, 0xC0, 0xC3 } ); // cmp eax, edx; jne over; xor eax, eax; over: ret

        auto out{ called( code ) };

        put( out,
             0x80
                 + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories )
                 + 9 * sizeof( binary::windows::pe_data_directory_t ),
             std::array{ k_told, static_cast< std::uint32_t >( sizeof( told ) ) } );
        put( out, k_told, told );
        put( out, k_thread_index, std::uint32_t{ 3 } );
        put( out, k_thread_values, std::array< std::uint32_t, 2 >{ 0x11, 0x22 } );

        return out;
    }

} // namespace devmp::tests
