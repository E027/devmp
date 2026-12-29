#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::function {

    /// @brief memory that the function reaches through a pointer, in a page of its own of the emulator's scratch
    struct object_t {
        std::size_t                        m_argument{ }; ///< which argument is the pointer, from 0
        std::optional< binary::c_address > m_cell{ };     ///< or the word of another object that contains it
        binary::c_address                  m_address{ };  ///< where it points, in the scratch
        bool                               m_null{ }; ///< the pointer is null in this analysis, so there is no memory

        bool m_used{ };    ///< some trace follows the pointer
        bool m_written{ }; ///< some trace writes there

        /// the condition for following it, as in codegen::buffer_argument_t
        std::vector< symbolic::id_t > m_followed{ };
        std::vector< symbolic::id_t > m_ignored{ };

        /// @brief whether @p address is in its page
        [[nodiscard]] bool has( binary::c_address address ) const noexcept;

        /// @brief whether argument @p index is the pointer
        [[nodiscard]] bool is_argument( const std::size_t index ) const noexcept {
            return !m_cell && m_argument == index;
        }

        /// @brief a name for the place of the pointer: a register, "arg_5" and so on for the stack, or a word of an
        ///        object
        [[nodiscard]] std::string pointer( ) const;
    };

    /// @brief whether the @p size bytes at @p address overlap a word that contains a pointer to one of @p objects
    [[nodiscard]] bool holds_pointer(
        std::span< const object_t > objects, binary::c_address address, std::uint8_t size ) noexcept;

    /// @brief writes @p value to @p address in the scratch @p page. does nothing if the page is too short
    void put_at(
        std::span< std::uint8_t > page,
        binary::c_address         address,
        std::uint64_t             value,
        std::size_t               size = sizeof( std::uint64_t ) );

    /// @brief the arguments of a call by number, as many as a call can have
    using arguments_t = std::array< std::uint64_t, emulation::c_emulator::k_max_arguments >;

    /// @brief a small first value for argument @p index, which keeps the first trace short
    [[nodiscard]] constexpr std::uint64_t small_value( const std::size_t index ) noexcept {
        return 3 + 2 * index;
    }

    /// @brief the contents of the memory in a first call. with anything but words the arguments are small as well
    enum class e_fill : std::uint8_t {
        words, ///< all different and none of them zero
        zeros, ///< right for a count or an index
        ones,  ///< a 1 in every eight bytes
    };

    struct first_call_t {
        /// steps for this call and for any other that is run to learn what the function reads
        static constexpr std::uint64_t k_steps{ 50'000'000 };

        std::vector< std::uint64_t > m_arguments{ };
        std::vector< std::uint8_t >  m_page{ };
        std::vector< object_t >      m_objects{ };
        e_fill                       m_fill{ }; ///< of the objects added to it

        /// @brief a call with @p arguments and no pointers yet. what looks like a pointer to discovery only becomes one
        ///        if the call follows it
        [[nodiscard]] static first_call_t with( std::vector< std::uint64_t > arguments, e_fill fill );

        [[nodiscard]] bool some_null( ) const;

        /// @brief whether there is no page left for another object
        [[nodiscard]] bool full( ) const { return next_page( ) == emulation::c_emulator::k_scratch_pages; }

        /// @brief puts @p value where the pointer to @p from is kept
        void point( const object_t& from, std::uint64_t value );

        /// @brief gives the pointer to @p o a page of its own
        void add( object_t o );

        /// @brief keeps the objects marked in @p used. the other pointers become small numbers. false if all of them
        ///        are used
        bool drop_unused( const std::vector< bool >& used );

    private:
        [[nodiscard]] std::size_t next_page( ) const;
    };

    /// @brief adds memory to @p first for every pointer that the call follows, until the function at @p rva returns
    /// @return an error that says how the call ended if it does not return
    [[nodiscard]] std::expected< first_call_t, std::string > returning(
        emulation::c_emulator& emulator, binary::c_rva rva, first_call_t first, diagnostics::c_journal& log );

} // namespace devmp::devirt::function
