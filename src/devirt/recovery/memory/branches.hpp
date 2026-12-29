#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "devirt/model/native_function.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::devirt::recovery {

    /// @brief one of the conditions that all have to hold for a branch
    struct term_t {
        symbolic::id_t m_id{ };
        bool           m_is_reach{ }; ///< it only says that a pointer the branch follows is at one of the cells
    };

    /// @brief a branch whose conditions are not plain yet
    struct draft_t {
        std::vector< term_t >  m_terms{ };
        model::native_branch_t m_branch{ }; ///< without its m_terms
    };

    /// @brief whether both do the same if they are taken
    [[nodiscard]] bool same_outcome( const model::native_branch_t& a, const model::native_branch_t& b );

    /// @brief makes the branches of a block plain. every step is proven, and a load may have any value in the proofs
    class c_branch_simplifier {
    public:
        /// @param proof_nodes what the proofs may still cost, in nodes of their diagrams. the blocks of a function
        ///        share it
        c_branch_simplifier( symbolic::c_arena& arena, std::size_t& proof_nodes )
            : m_arena{ arena },
              m_proof_nodes{ proof_nodes },
              m_random{ arena.size( ) } {}

        /// @brief leaves only the conditions that are needed, as plain comparisons where possible
        /// @return whether it is proven that one of the branches is always taken
        [[nodiscard]] bool simplify( std::vector< draft_t >& branches );

        /// @brief @p e with every sign extension that was put together from bytes as a single operation
        [[nodiscard]] symbolic::id_t value( symbolic::id_t e );

    private:
        /// @brief drops the conditions that a pointer is at a cell, if no two branches can be taken at once without
        ///        them. the function has no such decision: its other side would be among the branches
        void drop_reach( draft_t& branch, const std::vector< draft_t >& all );

        /// @brief drops the conditions that follow from the others
        void drop_implied( std::vector< term_t >& terms );

        [[nodiscard]] bool cover_everything( const std::vector< draft_t >& branches );

        [[nodiscard]] symbolic::id_t plain( symbolic::id_t e );

        /// @brief @p e without the symbols in it that change nothing. the virtual machine carries flags from one
        ///        operation to the next and masks them out where they are tested
        [[nodiscard]] symbolic::id_t without_idle_symbols( symbolic::id_t e );

        [[nodiscard]] std::optional< symbolic::id_t > comparison( symbolic::id_t e );

        /// @brief the condition @p e as the sign of a value that is computed in it, as after "j - 1"
        [[nodiscard]] std::optional< symbolic::id_t > sign_test( symbolic::id_t e );

        /// @brief whether @p e is a sign extension from 32 bits. it is in m_extended then
        [[nodiscard]] bool find_extension( symbolic::id_t e );

        /// @brief the smallest parts of @p e that are @p least to @p most bytes wide
        [[nodiscard]] std::vector< symbolic::id_t > parts_of(
            symbolic::id_t e, std::uint8_t least, std::uint8_t most ) const;

        /// @brief the parts whose sign extension is the value of @p whole on some samples
        [[nodiscard]] std::vector< symbolic::id_t > may_extend_to(
            symbolic::id_t whole, const std::vector< symbolic::id_t >& parts );

        /// @brief @p e with a variable in place of every load that is in no other one's address
        [[nodiscard]] symbolic::id_t without_loads( symbolic::id_t e );
        [[nodiscard]] symbolic::id_t with_loads( symbolic::id_t e );

        [[nodiscard]] symbolic::symbols_t symbols_of( symbolic::id_t e ) const;

        /// @brief whether it is proven that @p e is always 0
        [[nodiscard]] bool never( symbolic::id_t e );

        /// @brief what a condition says as a single bit, and the opposite
        [[nodiscard]] symbolic::id_t bit_of( symbolic::id_t e );
        [[nodiscard]] symbolic::id_t negated( symbolic::id_t e );

        /// @brief whether all of @p terms hold
        [[nodiscard]] symbolic::id_t conjunction( const std::vector< term_t >& terms );

        /// @brief anything, or a number near 0
        [[nodiscard]] std::uint64_t sample( const bool near_zero ) {
            return near_zero ? m_random( ) % 8 - 4 : m_random( );
        }

        /// @brief how large the next diagram may get
        [[nodiscard]] std::size_t max_nodes( ) const noexcept;

        /// @brief takes a finished proof from the budget
        /// @param too_large counts those that had no answer
        void count( const symbolic::solver::c_bit_blaster& proof, std::size_t& too_large );

        using memo_t = std::unordered_map< symbolic::id_t, symbolic::id_t >;

        symbolic::c_arena&                   m_arena;
        std::size_t&                         m_proof_nodes;
        std::mt19937_64                      m_random;      ///< the same samples for the same function
        memo_t                               m_extended{ }; ///< values, and the sign extensions they are
        std::unordered_set< symbolic::id_t > m_no_extension{ };
        memo_t                               m_symbol_of{ }; ///< loads, and the variables that stand for them
        symbolic::replacements_t             m_load_of{ };
        memo_t                               m_plain{ };
        std::size_t                          m_too_large{ };
        std::size_t                          m_comparisons_too_large{ };
    };

} // namespace devmp::devirt::recovery
