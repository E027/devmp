#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::symbolic::solver {

    /// @brief finds the short form of what a virtual machine computes the long way: x + y may come out of it as ( x ^ y
    ///        ) + 2 * ( x & y )
    /// @note a form is chosen by its values on a few samples and taken only if a diagram proves it equal
    class c_synthesizer {
    public:
        static constexpr std::uint64_t k_usual_work{ 60'000'000 }; ///< about 5 s on a fast machine

        /// @param symbols all that may occur in the expressions
        /// @param budget operations on diagrams, after them every expression stays as it is. no time limit, so that a
        ///        slow machine writes the same code
        c_synthesizer( c_arena& arena, symbols_t symbols, std::uint64_t budget = k_usual_work );

        /// @brief a shorter expression equal to @p id, if one is found
        [[nodiscard]] std::optional< id_t > synthesize( id_t id );

        /// @brief @p id with a short form in place of every part that has one, the largest parts first
        [[nodiscard]] id_t simplify( id_t id );

        [[nodiscard]] std::size_t rewrites( ) const noexcept { return m_rewrites; }

        /// @brief how many were tried, whatever came out
        [[nodiscard]] std::size_t proofs( ) const noexcept { return m_proofs; }

        /// @brief how many candidates were right on all samples but not proven
        [[nodiscard]] std::size_t unproven( ) const noexcept { return m_unproven; }

        [[nodiscard]] bool out_of_work( ) const noexcept { return m_out_of_work; }

        /// @brief operations on diagrams so far
        [[nodiscard]] std::uint64_t work( ) const noexcept { return m_dropped_work + m_blaster->bdd( ).operations( ); }

    private:
        /// @brief one select of two short expressions, where several selects in @p id hang on the same condition. a
        ///        value that was put together byte by byte has such
        [[nodiscard]] std::optional< id_t > by_condition( id_t id );

        /// @brief what simplify( ) does with an expression it has not seen
        [[nodiscard]] id_t shortened( id_t id );

        /// @brief whether @p candidate is shorter than @p id and proven equal to it
        [[nodiscard]] bool is_short_form( id_t candidate, id_t id );

        [[nodiscard]] bool is_proven_equal( id_t id, id_t candidate );

        /// @brief whether the budget is spent
        [[nodiscard]] bool has_no_work_left( );

        /// @brief the symbols in @p id by name, ascending. of more than k_max_inputs only one more
        [[nodiscard]] const std::vector< std::string >& names_in( id_t id );

        /// @brief the number of nodes as a reader meets them, a shared one each time
        [[nodiscard]] std::size_t length( id_t id );

        /// @brief operands down to three levels under @p id, the shortest first
        [[nodiscard]] std::vector< id_t > parts_of( id_t id );

        /// @brief the values of @p id on the samples, none if it has no value on one of them
        [[nodiscard]] std::optional< std::vector< std::uint64_t > > values( id_t id );

        /// @brief goes on with an empty diagram
        void restart( );

        static constexpr std::size_t k_max_inputs{ 3 };

        c_arena&                            m_arena;
        symbols_t                           m_symbols{ };
        std::unique_ptr< c_bit_blaster >    m_blaster{ };
        std::vector< bindings_t >           m_samples{ };
        std::vector< c_arena::eval_memo_t > m_memos{ }; ///< per sample

        std::unordered_map< id_t, std::vector< std::string > > m_names{ };
        std::unordered_map< id_t, std::size_t >                m_lengths{ };
        std::unordered_map< id_t, id_t >                       m_simplified{ };
        std::unordered_set< id_t >                             m_too_large{ }; ///< even for an empty diagram

        std::uint64_t m_budget{ };
        std::uint64_t m_dropped_work{ }; ///< in diagrams that are gone
        bool          m_out_of_work{ };
        std::size_t   m_depth{ };  ///< calls of simplify( ) in each other
        std::size_t   m_splits{ }; ///< the same of by_condition( )

        std::size_t m_rewrites{ };
        std::size_t m_proofs{ };
        std::size_t m_unproven{ };
    };

} // namespace devmp::symbolic::solver
