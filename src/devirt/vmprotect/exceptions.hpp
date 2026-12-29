#pragma once

#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/call_sites.hpp"
#include "binary/unwinding.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief what the exception handler is for that a function is listed with
    enum class e_handling : std::uint8_t {
        none,       ///< no handler, or one that only checks a stack cookie
        call_sites, ///< its tables say for each call what happens, see binary::pe::c_call_sites
        steps,      ///< its tables name everything that is done on the way of an exception, see unwinder_t
        other,      ///< its tables are of an unknown kind, or have something that is not supported
    };

    [[nodiscard]] e_handling handling_of( const emulation::c_program& image, binary::c_rva rva );

    /// @brief what happens to an exception out of any call of one function if the VM makes the calls and they return to
    ///        @p places. none if it depends on the call or is unknown
    /// @note the VM's code is listed with tables of its own. if the protector wrote one that leads nowhere, no
    ///       exception gets out of the function
    [[nodiscard]] std::optional< binary::pe::e_passing > after_calls(
        const emulation::c_program& image, const std::set< binary::c_address >& places );

    /// @brief the handler of a function with e_handling::steps, and what it does for the function
    struct unwinder_t {
        enum class e_of : std::uint8_t {
            cxx_third,  ///< MSVC's for C++, with tables of version 3
            cxx_fourth, ///< the same, version 4
            c,          ///< __C_specific_handler. from here on the tables are binary::pe::c_scope_table
            delphi,
            free_pascal,
        };

        e_of m_of{ };
        bool m_asynchronous{ }; ///< it runs destructors for every exception, not only for a throw. __finally always is
        bool m_ends{ };         ///< a throw that is not caught ends the program
        bool m_catches{ };

        [[nodiscard]] constexpr bool goes_by_scopes( ) const noexcept {
            return m_of == e_of::c || m_of == e_of::delphi || m_of == e_of::free_pascal;
        }

        /// @brief whether it runs any code of the function. a throw that ends the program runs no destructors before
        [[nodiscard]] constexpr bool acts( ) const noexcept { return m_asynchronous || !m_ends || m_catches; }

        [[nodiscard]] bool operator==( const unwinder_t& ) const noexcept = default;
    };

    /// @brief none if the function at @p rva does not have e_handling::steps
    [[nodiscard]] std::optional< unwinder_t > unwinder_of( const emulation::c_program& image, binary::c_rva rva );

    /// @brief whether the code of the VM at @p places, where calls return to, has the same @p unwinder
    [[nodiscard]] bool unwound_alike(
        const emulation::c_program& image, const unwinder_t& unwinder, const std::set< binary::c_address >& places );

    /// @brief what an exception goes through in a function with e_handling::steps. it comes out of the call that
    ///        returns to @p place, or of the instruction there
    /// @param inside the try blocks whose handlers the call is made in, the outermost one first
    /// @return none if the code at @p place has no such table itself
    [[nodiscard]] std::optional< std::vector< binary::unwinding_t > > unwinding_after(
        const emulation::c_program&      image,
        binary::c_address                place,
        std::span< const binary::try_t > inside,
        binary::e_exception              what );

    /// @brief the same for a function with any handling or without one, outside of its handlers. none if it is unknown
    [[nodiscard]] std::optional< binary::passage_t > passage_at(
        const emulation::c_program& image, binary::c_address place, binary::e_exception what );

    /// @brief how far rbp points into the frame, for a function of Free Pascal at @p at with a table: it points to
    ///        where rbp was saved, and the handler passes it on. none for any other function
    /// @note for an instruction of the VM that fails the system gets the rbp of the caller instead
    [[nodiscard]] std::optional< std::uint32_t > frame_register_of(
        const emulation::c_program& image, binary::c_rva at );

    /// @brief whether the function listed at @p rva is a catch block, or was one before the protector took its code
    ///        away
    [[nodiscard]] bool is_a_handler( const emulation::c_program& image, binary::c_rva rva );

    /// @brief whether it was one: it is still listed, but no table names it any more and nothing runs what is there now
    [[nodiscard]] bool was_a_handler( const emulation::c_program& image, binary::c_rva rva );

    /// @brief whether it is a catch block of a function that runs natively. it is called like any other function then
    ///        and must not become a part of the new code of that one
    [[nodiscard]] bool is_handler_of_native( const emulation::c_program& image, binary::c_rva rva );

    /// @brief every place in code that the exception tables of @p f name. what is not in the function itself runs only
    ///        for exceptions, like a catch block or a filter
    [[nodiscard]] std::vector< binary::c_rva > named_by_tables_of(
        const emulation::c_program& image, const binary::pe::function_t& f );

    /// @brief whether only exceptions run the code at @p at: it is in a catch block, in a __finally, or in a function
    ///        that the compiler made to call a destructor for something in the frame
    [[nodiscard]] bool is_run_by_exceptions( const emulation::c_program& image, binary::c_rva at );

    /// @brief the code of unwinder_of, without the check of the stack cookie that the compiler may have put before it.
    ///        none if that is unclear
    [[nodiscard]] std::optional< binary::c_rva > unwinder_code( const emulation::c_program& image, binary::c_rva rva );

} // namespace devmp::devirt::vmprotect
