#pragma once

#include <cstdint>
#include <memory>
#include <optional>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/table_values.hpp"

namespace devmp::symbolic::solver {

    /// @brief the 0/1 condition @p c without the arithmetic that does not reach its only bit
    [[nodiscard]] id_t needed_condition( c_arena& arena, id_t c );

    /// @brief the 0/1 condition @p a where @p c holds, elsewhere @p b. two comparisons of one kind become a single one
    ///        of chosen operands
    [[nodiscard]] id_t either_condition( c_arena& arena, id_t c, id_t a, id_t b );

    /// @brief the 0/1 condition @p c as it may have been in the source: one comparison of inputs, or one of a value it
    ///        is computed from ("the remainder is not 0"). if it is neither, needed_condition( )
    /// @param work grows by the operations on diagrams that were made
    /// @param table_values see c_bit_blaster
    [[nodiscard]] id_t readable_condition(
        c_arena&                                 arena,
        const symbols_t&                         symbols,
        id_t                                     c,
        std::uint64_t&                           work,
        const std::shared_ptr< c_table_values >& table_values = nullptr );

    /// @brief one comparison that equals @p c. a value that a select in it chose counts as an input ("the larger of a
    ///        and b is above c")
    [[nodiscard]] std::optional< id_t > simple_condition_of_choices( c_arena& arena, const symbols_t& symbols, id_t c );

} // namespace devmp::symbolic::solver
