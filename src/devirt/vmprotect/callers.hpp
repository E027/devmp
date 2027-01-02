#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief what the callers of a function take as its result
    enum class e_result : std::uint8_t {
        unknown,        ///< there are no callers, or none shows it
        integer,        ///< one reads rax behind the call
        floating_point, ///< one reads xmm0 behind the call
    };

    /// @brief finds out what a function returns by what the program's own code reads behind the direct calls of it
    class c_callers {
    public:
        /// the program is only searched the first time
        explicit c_callers( const emulation::c_program& image );

        /// @brief the result that callers of @p rva take
        /// @note one caller is enough. if a function returns in xmm0 there is nothing in rax, and no compiler reads it,
        ///       and the other way round. ways that end in another call, in the VM or in an unknown instruction do not
        ///       count
        [[nodiscard]] e_result result_taken( binary::c_rva rva ) const;

        /// @brief whether a caller of @p rva, or of a function that ends in a jump to it, reads @p reg behind the call
        ///        without having written it. so it is another result, like the one in
        ///        c_calling_convention::second_result
        /// @note it may also be a value of the caller, kept over the call of a function known to leave it alone, see
        ///       kept_by
        [[nodiscard]] bool is_read_behind( binary::c_rva rva, arch::c_register_set reg ) const;

        /// @brief the xmm register besides xmm0 that a function returns something in, if @p rva is one that does. rustc
        ///        returns two numbers like that, and __vectorcall up to four vectors
        /// @param kept registers that it does not change
        [[nodiscard]] std::optional< std::size_t > other_xmm_result(
            binary::c_rva rva, arch::c_register_set kept ) const;

        /// @brief the places where @p rva, or a function that ends in a jump to it, returns to in the program's code
        [[nodiscard]] std::vector< binary::c_rva > places_behind( binary::c_rva rva ) const;

        /// @brief whether the function at @p rva itself reads its argument @p reg. storing it does not count
        [[nodiscard]] bool takes( binary::c_rva rva, arch::c_register_set reg ) const;

        /// @brief whether the compiler of the program returns second results at all: more functions have callers that
        ///        read one than there would be by chance. any function may have one then, even if no caller shows it
        [[nodiscard]] bool gives_seconds( ) const noexcept { return m_known->m_gives_seconds; }

    private:
        struct branch_t {
            binary::c_rva m_target{ };
            binary::c_rva m_at{ };
            bool          m_call{ }; ///< otherwise a jmp

            [[nodiscard]] auto operator<=>( const branch_t& ) const = default;
        };

        struct known_t {
            std::vector< branch_t > m_branches{ }; ///< sorted
            bool                    m_gives_seconds{ };
        };

        /// @brief a place behind a call that rax still has the result at
        struct place_t {
            binary::c_rva m_rva{ };
            bool          m_xmm0{ }; ///< and xmm0 too

            [[nodiscard]] auto operator<=>( const place_t& ) const = default;
        };

        c_callers( const emulation::c_program& image, std::shared_ptr< const known_t > known ) noexcept
            : m_image{ image },
              m_known{ std::move( known ) } {}

        [[nodiscard]] static known_t look( const emulation::c_program& image );

        /// @brief where the direct calls of @p rva are, or with @p calls false the direct jumps to it
        [[nodiscard]] std::vector< binary::c_rva > branches_to( bool calls, binary::c_rva rva ) const;

        /// @brief decides gives_seconds
        [[nodiscard]] bool enough_read_seconds( ) const;

        [[nodiscard]] e_result taken_at( binary::c_rva rva ) const;

        /// @brief whether the code at @p rva reads @p reg before writing it, or the first function it calls does
        [[nodiscard]] bool reads( binary::c_rva rva, arch::c_register_set reg ) const;

        /// @brief the places @p i at @p at goes on to, none behind a call or a return. what the protector has put where
        ///        a function was does not count, it uses all registers
        [[nodiscard]] std::vector< binary::c_rva > after( const arch::x64::instruction_t& i, binary::c_rva at ) const;

        const emulation::c_program&      m_image;
        std::shared_ptr< const known_t > m_known{ };
    };

} // namespace devmp::devirt::vmprotect
