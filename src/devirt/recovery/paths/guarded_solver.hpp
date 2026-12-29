#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::devirt::recovery {

    /// @brief questions about the inputs that a guard admits: those that take the decisions on the way to some place
    /// @note there is no answer where no diagram has room for the conditions
    class c_guarded_solver {
    public:
        /// @param symbols the inputs
        c_guarded_solver( symbolic::c_arena& arena, symbolic::symbols_t symbols )
            : m_arena{ arena },
              m_symbols{ std::move( symbols ) } {}

        [[nodiscard]] const symbolic::symbols_t& symbols( ) const noexcept { return m_symbols; }

        /// @brief an input of a recorded call. such inputs are tried before anything has to be proven
        void add_recorded( symbolic::bindings_t input ) { m_recorded.push_back( std::move( input ) ); }

        /// @brief whether @p c holds for every input that @p guard admits
        [[nodiscard]] std::optional< bool > implied( symbolic::id_t guard, symbolic::id_t c );

        /// @brief how many of @p conditions, from the first, hold for every input that @p guard admits. 0 if that
        ///        cannot be told, or if asking about each of them is as quick
        /// @note nearly all of them do, and there are thousands: every pointer of a call is one. so they are asked
        ///       about by halves
        [[nodiscard]] std::size_t implied_prefix( symbolic::id_t guard, std::span< const symbolic::id_t > conditions );

        /// @brief whether @p c holds for all inputs because of the operations near its top. false says nothing
        /// @note for the opaque branches of the VM: a few operations on flags, on top of arithmetic that no diagram has
        ///       room for
        [[nodiscard]] bool holds_by_its_top( symbolic::id_t c );

        /// @brief the values that @p e has for the inputs that @p guard admits. it stops at @p most of them
        [[nodiscard]] std::optional< std::vector< std::uint64_t > > values_of(
            symbolic::id_t guard, symbolic::id_t e, std::size_t most );

        /// @brief an input that @p guard admits and that @p c holds for. bits that do not matter are as in @p near
        [[nodiscard]] std::optional< symbolic::bindings_t > solve(
            symbolic::id_t guard, symbolic::id_t c, const symbolic::bindings_t& near );

        /// @brief the same by trying the recorded inputs and random ones, for conditions that have no diagram
        [[nodiscard]] std::optional< symbolic::bindings_t > solve_by_trying( symbolic::id_t guard, symbolic::id_t c );

    private:
        /// @brief what @p query answers with a diagram for all inputs or, if that gets too large, with one for the
        ///        inputs that @p guard admits
        /// @param goal what @p query is about. without the guard it may have no diagram at all: a read at an address
        ///        that comes from a table
        template < class Query >
        [[nodiscard]] auto ask( symbolic::id_t guard, symbolic::id_t goal, const Query& query )
            -> std::invoke_result_t< const Query&, symbolic::solver::c_bit_blaster& >;

        /// @brief lets @p blaster care about the inputs that @p guard admits and no others. false if there is no room
        [[nodiscard]] bool restrict_to( symbolic::solver::c_bit_blaster& blaster, symbolic::id_t guard );

        /// @brief whether @p e contains one of m_too_large
        [[nodiscard]] bool is_too_large( symbolic::id_t e ) const;

        [[nodiscard]] std::optional< bool > prove_implied( symbolic::id_t guard, symbolic::id_t c );

        [[nodiscard]] bool holds_for_random( symbolic::id_t c ) const;

        [[nodiscard]] symbolic::bindings_t random_input( std::mt19937_64& random ) const;

        symbolic::c_arena&                  m_arena;
        symbolic::symbols_t                 m_symbols{ };
        std::vector< symbolic::bindings_t > m_recorded{ };

        std::unordered_map< std::uint64_t, std::optional< bool > > m_implied{ }; ///< by guard and condition

        /// kept from one question to the next, so that a guard is blasted once
        std::unique_ptr< symbolic::solver::c_bit_blaster > m_blaster{ };

        /// guards without a diagram. whatever contains one has none either, and later guards contain the earlier ones
        std::set< symbolic::id_t > m_too_large{ };
    };

} // namespace devmp::devirt::recovery
