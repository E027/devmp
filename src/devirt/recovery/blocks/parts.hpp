#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <vector>

#include "binary/address.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "symbolic/expr/demanded.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/known_bits.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief both halves of @p l, a part of the stack
    [[nodiscard]] std::array< location_t, 2 > halves_of( const location_t& l );

    /// @brief works out what the paths to one place have in common, and what is a variable there
    class c_parts {
    public:
        /// @param halved words that are never one part, see c_separation::halved
        c_parts( symbolic::c_arena& arena, c_static_machine& machine, const std::set< location_t >& halved )
            : m_arena{ arena },
              m_machine{ machine },
              m_halved{ halved },
              m_demanded{ arena },
              m_bits{ arena, k_max_looked_at } {}

        /// @brief @p e as a number, none if it is something else
        [[nodiscard]] std::optional< std::uint64_t > number( symbolic::id_t e ) const;

        [[nodiscard]] std::optional< std::uint64_t > number_at( const state_t& state, const location_t& l );

        [[nodiscard]] bool is_garbage_value( symbolic::id_t e ) const;

        /// @brief the value of @p l in @p state. k_none if it is garbage
        [[nodiscard]] symbolic::id_t value_at( const state_t& state, const location_t& l );

        /// @brief the same, but garbage is given as its symbol. copies of the same garbage stay equal this way
        [[nodiscard]] symbolic::id_t held_or_garbage( const state_t& state, const location_t& l );

        /// @brief every piece of @p state that is not garbage and not below rsp
        [[nodiscard]] std::vector< part_t > parts_of( const state_t& state );

        /// @brief one more path comes to @p block, with @p state. gives what has to be run again because of that, none
        ///        if nothing has changed
        [[nodiscard]] std::optional< e_news > absorb( block_t& block, const state_t& state );

        /// @brief the state that @p block is run from: what is known there, with the rsp of @p like
        [[nodiscard]] state_t entry_of( const block_t& block, const state_t& like );

        /// @brief a register that calls preserve, but that is different when the function returns with @p state
        [[nodiscard]] std::optional< std::size_t > not_restored( const state_t& state );

    private:
        static constexpr std::size_t k_max_looked_at{ 4096 }; ///< nodes that are looked at for the bits of one value

        /// @brief whether @p e means the same everywhere in the function: a number, or something the function was given
        [[nodiscard]] bool is_fixed( symbolic::id_t e ) const;

        /// @brief whether @p v is a value of the program, see c_static_machine::is_foreign. @p state is where it is
        ///        found
        [[nodiscard]] bool is_foreign( symbolic::id_t v, const state_t& state ) const;

        /// @brief see held_or_garbage. k_none if nothing is known about it
        [[nodiscard]] symbolic::id_t held_at( const state_t& state, const location_t& l );

        /// @brief @p v without its lowest @p bytes
        [[nodiscard]] symbolic::id_t above( symbolic::id_t v, std::uint8_t bytes );

        /// @brief part_t::m_bytes for the value @p v of @p state. k_none can be anything
        [[nodiscard]] std::uint8_t bytes_in( symbolic::id_t v, const state_t& state );

        /// @brief adds @p l to @p out with its value in @p state, unless that is garbage
        void add_part( std::vector< part_t >& out, const location_t& l, const state_t& state );

        /// @brief the same for the word at @p word in the stack. it is one part if it is one value, otherwise halves,
        ///        down to bytes
        void add_word( std::vector< part_t >& out, binary::c_address word, const state_t& state );

        /// @brief whether the bytes at @p l, all of which are known, are one value. two values side by side are two
        ///        parts
        [[nodiscard]] bool is_one( const location_t& l, const state_t& state );

        /// @brief a path comes with @p v for @p p. true if that may be an address in the stack below those known so far
        [[nodiscard]] bool point( part_t& p, symbolic::id_t v, const state_t& state );

        /// @brief the same for everything known about a variable. true if less is known now
        [[nodiscard]] bool know_less( part_t& p, symbolic::id_t v, const state_t& state );

        /// @brief whether @p l is in the part of the stack that is shared at @p block. it is read from memory there
        ///        when needed
        [[nodiscard]] static bool is_in_memory( const block_t& block, const location_t& l );

        /// @brief whether @p state has some of the bytes at @p l but not all of them
        [[nodiscard]] static bool is_held_in_part( const state_t& state, const location_t& l );

        /// @brief puts part @p k of a join into @p s: its value, or a variable with everything known about it
        void put_part( state_t& s, std::size_t k, const part_t& p );

        /// @brief whether @p v is the size of the memory that @p state has taken
        [[nodiscard]] bool is_taken( symbolic::id_t v, const state_t& state );

        /// @brief absorb for part @p k of @p block
        [[nodiscard]] std::optional< e_news > absorb_part( block_t& block, std::size_t k, const state_t& state );

        /// @brief adds parts for what was garbage on all the paths before, but is a value in @p state. true if there
        ///        are any
        [[nodiscard]] bool add_parts( block_t& block, const state_t& state );

        symbolic::c_arena&            m_arena;
        c_static_machine&             m_machine;
        const std::set< location_t >& m_halved;
        symbolic::c_demanded          m_demanded;
        symbolic::c_known_bits        m_bits;
    };

} // namespace devmp::devirt::recovery::blocks
