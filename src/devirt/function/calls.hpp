#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/function/arguments.hpp"
#include "devirt/model/function_model.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::function {

    /// @brief bytes of the image's variables, by address
    using data_t = std::vector< std::pair< binary::c_address, std::uint8_t > >;

    /// @brief patches that put @p data into the image for one call. @p data has to outlive them
    [[nodiscard]] std::vector< emulation::image_patch_t > patches_of( const data_t& data );

    /// @brief arguments with @p registers in the registers and numbers made from @p seed on the stack, which few
    ///        functions use
    [[nodiscard]] arguments_t arguments_of(
        const arch::register_arguments_t< std::uint64_t >& registers, std::uint64_t seed );

    /// @brief whether @p m is an argument on the caller's stack
    [[nodiscard]] bool on_stack( const model::memory_input_t& m ) noexcept;

    /// @brief the number of the argument @p m, one on the stack
    [[nodiscard]] std::size_t argument_index( const model::memory_input_t& m ) noexcept;

    /// @brief the inputs of @p e that are variables of the program
    [[nodiscard]] std::vector< model::memory_input_t > globals_of( const analysis_t& e );

    /// @brief the bytes of @p globals with @p values that differ from the image, in order
    [[nodiscard]] data_t variables_of(
        const emulation::c_program&              image,
        std::span< const model::memory_input_t > globals,
        std::span< const std::uint64_t >         values );

    /// @brief where a pointer points in a call for the judge
    enum class e_points : std::uint8_t {
        page, ///< into its page, as in the exploration
        null,
        nowhere,  ///< to no memory, which is fine if the function does not follow it
        first,    ///< to the same place as the first pointer argument
        beside,   ///< a little further, overlapping the same words
        moved,    ///< into its page, but with the object shifted
        variable, ///< to a variable of the program that the function uses (input_t::m_variable)
    };

    /// @brief one call that the judge compares two functions on
    struct input_t {
        arguments_t                  m_arguments{ };
        std::vector< std::uint8_t >  m_page{ };    ///< the memory behind its pointers
        std::vector< std::uint64_t > m_globals{ }; ///< each variable's value (globals_of)
        std::uint64_t                m_junk{ };    ///< for registers that carry no argument

        /// for each object of the analysis. empty if all are as in the exploration
        std::vector< e_points > m_points{ };
        std::size_t             m_variable{ }; ///< which of globals_of, for e_points::variable
        std::size_t             m_shift{ };    ///< how far the page is shifted for the code that is judged

        [[nodiscard]] bool usual( ) const { return m_points.empty( ); }

        /// @brief whether two pointers lead into the same object. the function may then read a word with a pointer in
        ///        it as a number
        [[nodiscard]] bool overlaps( ) const;

        /// @brief whether a pointer leads to a variable of the program
        [[nodiscard]] bool into_variables( ) const;
    };

    /// @brief the traced inputs of @p e as calls, so that every path that was found gets judged at least once, however
    ///        rare
    [[nodiscard]] std::vector< input_t > traced_inputs( const analysis_t& e );

    /// @brief a call ready to be made, with its arguments and memory
    struct placed_t {
        arguments_t                 m_arguments{ };
        std::vector< std::uint8_t > m_page{ };
    };

    /// @brief the index of the first object of @p e whose pointer is not null
    [[nodiscard]] std::size_t first_pointer( const analysis_t& e );

    /// @brief prepares the call @p input with its memory at @p base. numbers that are addresses in that memory, like
    ///        the end of a buffer, move with it
    /// @param image_moved how far the variables of the image are from their place in the analysis
    [[nodiscard]] placed_t call_with(
        const analysis_t& e,
        const input_t&    input,
        binary::c_address base        = emulation::c_emulator::k_scratch,
        std::uint64_t     image_moved = 0 );

    /// @brief translates a pointer into the emulator's page to one into the page at @p there. other values stay
    /// @note only this direction is safe for inputs. a page at a low address may have the same address as an ordinary
    ///       number, like -1 in four bytes, and the emulator's page does not
    [[nodiscard]] std::uint64_t moved_to( std::uint64_t value, binary::c_address there ) noexcept;

    /// @brief the same for every pointer in @p page
    [[nodiscard]] std::vector< std::uint8_t > moved_to( std::vector< std::uint8_t > page, binary::c_address there );

    /// @brief the reverse of moved_to, for a value that the new code left: a pointer into the page at @p here becomes
    ///        one into the emulator's page
    /// @note the new code cannot know the address of the emulator's page. if @p value lies there, it is replaced
    [[nodiscard]] std::uint64_t in_emulator( std::uint64_t value, binary::c_address here ) noexcept;

    /// @brief the same for every pointer in @p page
    void in_emulator( std::vector< std::uint8_t >& page, binary::c_address here );

} // namespace devmp::devirt::function
