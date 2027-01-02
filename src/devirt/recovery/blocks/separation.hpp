#pragma once

#include <cstddef>
#include <set>
#include <span>
#include <utility>
#include <vector>

#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/parts.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief finds the paths that must not join, because the code behind needs a number that each of them has but the
    ///        join would lose
    class c_separation {
    public:
        /// @param separators found in earlier attempts
        c_separation(
            const symbolic::c_arena& arena,
            const c_static_machine&  machine,
            c_parts&                 parts,
            const blocks_t&          blocks,
            separators_t             separators )
            : m_arena{ arena },
              m_machine{ machine },
              m_parts{ parts },
              m_blocks{ blocks },
              m_separators{ std::move( separators ) } {}

        [[nodiscard]] const separators_t& separators( ) const noexcept { return m_separators; }

        /// @brief words of the stack in which some path had a number in one half and something else in the other. the
        ///        VM packs its key together with garbage. as one part such a word loses the number at a join
        [[nodiscard]] const std::set< location_t >& halved( ) const noexcept { return m_halved; }

        /// @brief @p e had to be a number in the code from @p b on. goes back to the joins where every path had brought
        ///        one, and makes these locations separators. false if there are no such joins
        bool separate_paths( symbolic::id_t e, block_index_t b );

    private:
        using part_at_t = std::pair< block_index_t, std::size_t >;

        /// @brief keeps the paths with different numbers for @p part apart on the whole way to @p b. if only the join
        ///        itself did that, they would join again at the next place
        void keep_apart( part_at_t part, block_index_t b );

        /// @brief the parts at the last join before @p b that @p e depends on, directly or by the address that
        ///        something was read from. empty if it comes from somewhere else
        [[nodiscard]] std::vector< part_at_t > parts_in( symbolic::id_t e, block_index_t b ) const;

        /// @brief everything that @p from was made of, back through the joins before. empty if there is a part for
        ///        which some path brings a value of the program and no path brings a number
        [[nodiscard]] std::vector< part_at_t > made_of( part_at_t from ) const;

        /// @brief the values that the paths to the place of @p q have at @p l, with the blocks they come from
        [[nodiscard]] std::vector< std::pair< block_index_t, symbolic::id_t > > arrivals(
            block_index_t q, const location_t& l ) const;

        /// @brief looks for halves with numbers in @p from and in the words it was copied from at earlier joins
        void halve( part_at_t from );

        /// @brief whether @p v, which depends on the parts @p of, is a number on each path. 0 does not count, it is
        ///        above any smaller value
        [[nodiscard]] bool is_made_of_numbers( symbolic::id_t v, std::span< const part_at_t > of ) const;

        const symbolic::c_arena& m_arena;
        const c_static_machine&  m_machine;
        c_parts&                 m_parts;
        const blocks_t&          m_blocks;
        separators_t             m_separators;
        std::set< location_t >   m_halved{ };
    };

} // namespace devmp::devirt::recovery::blocks
