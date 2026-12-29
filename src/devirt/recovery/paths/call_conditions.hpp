#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/table_values.hpp"

namespace devmp::devirt::recovery {

    /// @brief questions to the solver about the conditions of a run, each with a limited amount of work
    class c_call_conditions {
    public:
        struct limits_t {
            std::size_t   m_diagram{ }; ///< diagram nodes for one question. a harder one stays unanswered
            std::uint64_t m_plain{ };   ///< diagram operations for all calls of plain together
        };

        c_call_conditions( symbolic::c_arena& arena, const limits_t& limits ) : m_arena{ arena }, m_limits{ limits } {}

        /// @brief the 0/1 condition @p c as a plain comparison if it is proven to be one, else as it is
        [[nodiscard]] symbolic::id_t plain( symbolic::id_t c );

        [[nodiscard]] symbolic::id_t negation( symbolic::id_t c );

        /// @brief values that make all of @p conditions hold, as close to @p defaults as possible. none if there are
        ///        none, an error if the solver gave up
        [[nodiscard]] std::expected< std::optional< symbolic::bindings_t >, std::string > solve(
            const std::vector< symbolic::id_t >& conditions, const symbolic::bindings_t& defaults );

        /// @brief several such answers, best first. best keeps @p pointers as they are, second best keeps them in their
        ///        pages: the contents of lent memory do not move along with a pointer
        [[nodiscard]] std::expected< std::vector< symbolic::bindings_t >, std::string > solve_near(
            const std::vector< symbolic::id_t >&          conditions,
            const symbolic::bindings_t&                   defaults,
            const std::map< std::string, std::uint64_t >& pointers );

        /// @brief whether no input makes all of @p conditions hold, none if that is not known
        [[nodiscard]] std::optional< bool > impossible( const std::vector< symbolic::id_t >& conditions );

        [[nodiscard]] std::optional< bool > never_both( symbolic::id_t a, symbolic::id_t b );

        /// @brief the last of @p conditions and all that are connected to it by common symbols, directly or not
        [[nodiscard]] std::vector< symbolic::id_t > related_to_last( const std::vector< symbolic::id_t >& conditions );

    private:
        using names_t = std::set< std::string >;

        /// @brief the symbols of @p e, remembered
        [[nodiscard]] const names_t& symbols_of( symbolic::id_t e );

        /// @brief @p conditions with a fresh symbol for every read of constant memory. if they cannot hold for any
        ///        values there, they cannot hold at all
        [[nodiscard]] std::vector< symbolic::id_t > without_loads( std::vector< symbolic::id_t > conditions );

        symbolic::c_arena& m_arena;
        limits_t           m_limits{ };

        std::unordered_map< symbolic::id_t, names_t >                                  m_symbols{ };
        std::unordered_map< symbolic::id_t, symbolic::id_t >                           m_plain{ };
        std::map< std::pair< symbolic::id_t, symbolic::id_t >, std::optional< bool > > m_apart{ };
        std::uint64_t                                                                  m_work{ }; ///< of plain

        /// for all questions
        std::shared_ptr< symbolic::solver::c_table_values > m_table_values{
            std::make_shared< symbolic::solver::c_table_values >( m_arena ) };
    };

} // namespace devmp::devirt::recovery
