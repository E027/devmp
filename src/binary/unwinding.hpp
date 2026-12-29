#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "binary/address.hpp"

namespace devmp::binary {

    /// @brief code that runs while an exception passes: a destructor or a __finally block
    struct destructor_t {
        enum class e_given : std::uint8_t {
            frame,          ///< the frame, as second argument
            object,         ///< the address frame + m_offset
            pointer,        ///< the pointer stored at frame + m_offset
            one_and_frame,  ///< 1 for AbnormalTermination, then the frame
            frame_register, ///< the function's rbp, as first argument
            caught,         ///< no call: the handler itself destroys what was caught before
        };

        c_rva         m_code{ };
        e_given       m_given{ };
        std::uint32_t m_offset{ };

        /// @brief whether it is a piece of the function that works on its variables, not a function of its own
        [[nodiscard]] constexpr bool is_part( ) const noexcept {
            return m_code != c_rva{ }
                && ( m_given == e_given::frame
                     || m_given == e_given::one_and_frame
                     || m_given == e_given::frame_register );
        }

        /// @brief whether there is anything to do
        [[nodiscard]] constexpr bool is_there( ) const noexcept {
            return m_code != c_rva{ } || m_given == e_given::caught;
        }

        [[nodiscard]] auto operator<=>( const destructor_t& ) const noexcept = default;
    };

    enum class e_exception : std::uint8_t {
        thrown, ///< a throw, out of a call
        raised, ///< a failing instruction of the program, like a bad access or a division by 0
    };

    /// @brief a catch handler: a function that gets the frame as second argument and returns where to go on, as an
    ///        address or as an index into m_places. with m_in_function it is an __except instead
    struct catch_t {
        static constexpr std::uint32_t k_by_reference{ 0x08 }; ///< of m_how
        static constexpr std::uint32_t k_any_thrown{ 0x40 };   ///< of m_how: anything thrown, nothing raised

        c_rva         m_code{ };
        c_rva         m_type{ };   ///< its type descriptor, 0 for any type
        std::uint32_t m_how{ };    ///< how it is caught, bits of the compiler
        std::uint32_t m_object{ }; ///< where in the frame the object or its address goes, 0 for nowhere

        std::array< c_rva, 2 > m_places{ }; ///< indexed by what the handler returns; all 0 if it returns an address

        /// the function itself goes on at m_code, with the exception code or the object in rax
        bool  m_in_function{ };
        bool  m_gives_object{ };
        c_rva m_filter{ }; ///< a function that decides if it is caught, 0 if it always is

        /// @brief where the function goes on if the handler returns @p returned, none if that is not one of its places
        [[nodiscard]] constexpr std::optional< c_address > goes_on_at(
            const std::uint64_t returned, const c_address base ) const noexcept {
            if ( m_places.front( ) == c_rva{ } )
                return c_address{ returned };

            if ( returned >= m_places.size( ) || m_places[ returned ] == c_rva{ } )
                return std::nullopt;

            return base + m_places[ returned ];
        }

        /// @brief what decides if it is caught, a filter or a class. 0 if nothing does, or for a handler that is no
        ///        __except
        [[nodiscard]] constexpr c_rva condition( ) const noexcept {
            if ( !m_in_function )
                return { };

            return m_filter != c_rva{ } ? m_filter : m_type;
        }

        /// @brief whether no exception gets past it
        [[nodiscard]] constexpr bool takes_all( ) const noexcept { return m_in_function && condition( ) == c_rva{ }; }

        /// @brief whether it can catch @p what at all
        [[nodiscard]] constexpr bool takes( const e_exception what ) const noexcept {
            return what == e_exception::thrown
                || m_in_function
                || ( m_type == c_rva{ } && ( m_how & k_any_thrown ) == 0 );
        }

        [[nodiscard]] auto operator<=>( const catch_t& ) const noexcept = default;
    };

    /// @brief names a try block
    struct try_t {
        c_rva         m_table{ };    ///< the table that describes the function
        c_rva         m_function{ }; ///< start of the function if the table counts from there, else 0
        std::uint32_t m_index{ };

        [[nodiscard]] auto operator<=>( const try_t& ) const noexcept = default;
    };

    /// @brief one step of an exception on its way out of the function: a destructor to run, or a try block whose
    ///        handlers are asked
    struct unwinding_t {
        destructor_t           m_destructor{ }; ///< not there: this is a try block
        try_t                  m_try{ };
        std::vector< catch_t > m_catches{ };

        /// how many handlers of this function it is nested in
        std::size_t m_depth{ };

        [[nodiscard]] auto operator<=>( const unwinding_t& ) const = default;
    };

    /// @brief everything a function does with an exception that comes out of a call or an instruction
    struct passage_t {
        std::vector< unwinding_t > m_steps{ };
        bool m_ends{ }; ///< what nobody here catches ends the program instead of leaving the function

        /// how far into the frame rbp points in all of the code, if the compiler is known to keep it there
        std::optional< std::uint32_t > m_frame_register{ };

        /// @brief whether the exception just passes through
        [[nodiscard]] constexpr bool does_nothing( ) const noexcept { return m_steps.empty( ) && !m_ends; }

        [[nodiscard]] bool operator==( const passage_t& ) const = default;
    };

} // namespace devmp::binary
