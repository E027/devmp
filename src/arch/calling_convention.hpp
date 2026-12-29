#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

#include "arch/registers.hpp"

namespace devmp::arch {

    /// @brief where a function gets its arguments, where it leaves the result and what it may destroy. arguments are
    ///        numbered from 0 no matter how they are passed
    /// @note stack places are distances from rsp at the callee's first instruction, where it points at the return
    ///       address
    class c_calling_convention {
    public:
        static constexpr std::size_t k_registers{ 4 };                  ///< arguments passed in registers
        static constexpr std::size_t k_slot{ sizeof( std::uint64_t ) }; ///< size of a stack argument

        /// the shadow space starts right above the return address
        static constexpr std::uint64_t k_home_begin{ k_slot };

        static constexpr std::uint64_t k_stack_alignment{ 16 }; ///< of rsp at the call instruction

        constexpr c_calling_convention(
            const std::array< e_gpr, k_registers >& registers,
            const std::size_t                       home_slots,
            const e_gpr                             result,
            const e_gpr                             second_result,
            const c_register_set                    volatiles ) noexcept
            : m_home_slots{ home_slots },
              m_result{ number_of( result ) },
              m_second_result{ number_of( second_result ) },
              m_volatiles{ volatiles } {
            std::ranges::transform( registers, m_registers.begin( ), number_of );
            std::ranges::transform( m_registers, m_names.begin( ), []( const std::size_t r ) {
                return k_gpr_names[ r ];
            } );
        }

        /// @brief only for the first k_registers arguments
        [[nodiscard]] constexpr std::size_t register_of( const std::size_t index ) const noexcept {
            return m_registers[ index ];
        }

        [[nodiscard]] constexpr const std::array< const char*, k_registers >& register_names( ) const noexcept {
            return m_names;
        }

        /// @brief which argument the register carries, if any
        [[nodiscard]] constexpr std::optional< std::size_t > argument_in( const std::string_view name ) const noexcept {
            const auto at{
                std::ranges::find( m_names, name, []( const char* const n ) { return std::string_view{ n }; } ) };

            return at != m_names.end( ) ? std::optional{ static_cast< std::size_t >( at - m_names.begin( ) ) }
                                        : std::nullopt;
        }

        /// @brief the register's name, or "arg_5" and up for stack arguments
        [[nodiscard]] std::string name_of( const std::size_t index ) const {
            return index < k_registers ? std::string{ m_names[ index ] } : std::format( "arg_{}", index + 1 );
        }

        /// @brief shadow space of the register arguments, in slots
        [[nodiscard]] constexpr std::size_t home_slots( ) const noexcept { return m_home_slots; }

        /// @brief only for arguments past the registers
        [[nodiscard]] constexpr std::uint64_t stack_place( const std::size_t index ) const noexcept {
            return ( 1 + m_home_slots + index - k_registers ) * k_slot;
        }

        [[nodiscard]] constexpr std::uint64_t stack_begin( ) const noexcept { return stack_place( k_registers ); }

        /// @brief the inverse of stack_place
        [[nodiscard]] constexpr std::size_t argument_at( const std::uint64_t place ) const noexcept {
            return k_registers + ( place - stack_begin( ) ) / k_slot;
        }

        /// @brief how many arguments a call has at most if its stack area ends at @p place, register arguments included
        [[nodiscard]] constexpr std::size_t arguments_up_to( const std::uint64_t place ) const noexcept {
            return argument_at( std::max( place, stack_begin( ) ) );
        }

        [[nodiscard]] constexpr std::size_t result( ) const noexcept { return m_result; }

        /// @brief not part of the Windows ABI. rustc returns pairs in rax:rdx
        [[nodiscard]] constexpr std::size_t second_result( ) const noexcept { return m_second_result; }

        [[nodiscard]] constexpr c_register_set volatiles( ) const noexcept { return m_volatiles; }

        [[nodiscard]] constexpr c_register_set volatile_gprs( ) const noexcept {
            return m_volatiles & c_register_set::every_gpr( );
        }

    private:
        [[nodiscard]] static constexpr std::size_t number_of( const e_gpr r ) noexcept {
            return static_cast< std::size_t >( r );
        }

        std::array< std::size_t, k_registers > m_registers{ };
        std::array< const char*, k_registers > m_names{ };
        std::size_t                            m_home_slots{ };
        std::size_t                            m_result{ };
        std::size_t                            m_second_result{ };
        c_register_set                         m_volatiles{ };
    };

    /// @brief one value per register argument
    template < typename Value >
    using register_arguments_t = std::array< Value, c_calling_convention::k_registers >;

    /// @brief rax, rcx, rdx, r8-r11 and xmm0-xmm5
    inline constexpr c_register_set k_windows_volatiles{ [] {
        c_register_set out{ };

        for ( const auto r : { e_gpr::a, e_gpr::c, e_gpr::d, e_gpr::r8, e_gpr::r9, e_gpr::r10, e_gpr::r11 } )
            out |= c_register_set::of( r );

        for ( std::size_t i{ }; i < 6; ++i )
            out |= c_register_set::xmm( i );

        return out;
    }( ) };

    inline constexpr c_calling_convention k_win64{
        { e_gpr::c, e_gpr::d, e_gpr::r8, e_gpr::r9 }, 4, e_gpr::a, e_gpr::d, k_windows_volatiles };

    /// @brief syscall overwrites rcx with the return address, so the first argument travels in r10
    inline constexpr c_calling_convention k_windows_syscall{
        { e_gpr::r10, e_gpr::d, e_gpr::r8, e_gpr::r9 }, 4, e_gpr::a, e_gpr::d, k_windows_volatiles };

    /// @brief __vectorcall passes whole vectors in up to six registers. the decorated name gives it away: "name@@16" in
    ///        C, "?name@...@@YQ..." in C++
    /// @note tells nothing about functions exported under a plain name
    [[nodiscard]] constexpr bool is_vectorcall( const std::string_view name ) noexcept {
        constexpr std::string_view k_ends{ "@@" };
        constexpr std::string_view k_static{ "CDKLSTY" }; ///< static members by access, and free functions
        constexpr std::string_view k_of_object{ "ABEFIJMNQRUV" };
        constexpr std::size_t      k_convention{ 3 }; ///< at this distance behind an "E" and the cv letter

        const auto is_digit{ []( const char c ) { return c >= '0' && c <= '9'; } };

        // the first "@@" may sit inside template arguments
        for ( auto at{ name.find( k_ends ) }; at != std::string_view::npos; at = name.find( k_ends, at + 1 ) ) {
            const auto type{ name.substr( at + k_ends.size( ) ) };

            if ( !name.starts_with( '?' ) ) {
                if ( !type.empty( ) && std::ranges::all_of( type, is_digit ) )
                    return true;
            }
            else if ( ( type.size( ) > 1 && k_static.contains( type[ 0 ] ) && type[ 1 ] == 'Q' )
                      || ( type.size( ) > k_convention
                           && k_of_object.contains( type[ 0 ] )
                           && type[ 1 ] == 'E'
                           && type[ k_convention ] == 'Q' ) ) {
                return true;
            }
        }

        return false;
    }

} // namespace devmp::arch
