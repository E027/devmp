#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <unordered_map>
#include <vector>

#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic::solver {

    /// @brief the values of expressions over one table read, for every entry of the table
    /// @note they are kept from one question to the next. the questions of an exploration are about the same few reads
    ///       and share nearly all the steps after them, like those that decrypt the target of a jump
    class c_table_values {
    public:
        /// @param max_values when so many have gathered, 16 bytes each, those that were not used lately are dropped. it
        ///        changes nothing but the time
        explicit c_table_values( const c_arena& arena, const std::size_t max_values = 4'000'000 ) noexcept
            : m_arena{ arena },
              m_max_values{ max_values } {}

        /// @param id made of constants and of what @p load reads
        /// @param addresses the entries that @p load may read, at least one
        /// @return a value for each of the entries. good until the next call
        [[nodiscard]] const values_t& of( id_t id, id_t load, std::span< const std::uint64_t > addresses );

    private:
        /// a single question may fill this part of the room. several take turns: those about one condition with other
        /// inputs have steps of their own
        static constexpr std::size_t k_part_of_question{ 8 };

        using rows_t = std::unordered_map< id_t, values_t >; ///< by expression, a value per entry

        struct table_t {
            id_t                         m_load{ };
            std::vector< std::uint64_t > m_addresses{ };
            values_t                     m_read{ };  ///< what the load gives
            rows_t                       m_rows{ };  ///< used since the last time there were too many
            rows_t                       m_older{ }; ///< not since then
        };

        [[nodiscard]] table_t& table( id_t load, std::span< const std::uint64_t > addresses );

        [[nodiscard]] const values_t* find( table_t& t, id_t id );

        /// @brief computes the row of @p id and of everything below it that has none
        const values_t& add( table_t& t, id_t id );

        const c_arena&                      m_arena;
        std::size_t                         m_max_values{ };
        std::size_t                         m_used{ };   ///< values in the m_rows of all tables
        std::unordered_map< id_t, table_t > m_tables{ }; ///< by load
    };

} // namespace devmp::symbolic::solver
