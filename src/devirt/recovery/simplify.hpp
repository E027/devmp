#pragma once

#include <cstdint>
#include <string>

#include "devirt/model/function_model.hpp"
#include "diagnostics/journal.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief writes conditions over the same symbols as plain comparisons, where that is proven to be equal
    class c_readable {
    public:
        /// @param work what the proofs have cost so far. it is counted on, and past a limit conditions stay as they are
        c_readable( symbolic::c_arena& arena, symbolic::symbols_t symbols, std::uint64_t& work );

        /// @param c a 0/1 condition. each part of a conjunction is looked at on its own
        [[nodiscard]] symbolic::id_t of( symbolic::id_t c );

    private:
        [[nodiscard]] symbolic::id_t part_of( symbolic::id_t e );

        symbolic::c_arena&  m_arena;
        symbolic::symbols_t m_symbols{ };
        std::uint64_t&      m_work;

        /// the conditions of one state have most of their parts in common
        std::unordered_map< symbolic::id_t, symbolic::id_t > m_done{ };
    };

    /// @brief makes the conditions of loops and machines readable, and joins the paths that then differ in a single
    ///        decision (join_equal_exits)
    /// @param work see c_readable
    /// @note only after all traces were pooled, because that compares paths by the conditions they were built with
    void make_readable( symbolic::c_arena& arena, model::function_model_t& fm, std::uint64_t& work );

    /// @brief writes what a straight path computes from a jump table case by case (symbolic::solver::by_cases)
    void split_by_cases( symbolic::c_arena& arena, model::function_model_t& fm, diagnostics::c_journal& log );

    /// @brief lets the optimizer of LLVM shorten the expressions, all of them in one go. one is only taken if it is
    ///        smaller and symbolic::solver::equality proves it
    /// @param loop_conditions those of loops as well. their code gets longer by that
    /// @return what came out of it, for the journal. empty if there was nothing to do
    std::string optimize( symbolic::c_arena& arena, model::function_model_t& fm, bool loop_conditions );

    /// @brief replaces expressions, and parts of them, by the shortest ones that are found and proven to be equal. the
    ///        conditions of loops stay as make_readable left them
    /// @param inputs registers and memory
    void shorten(
        symbolic::c_arena&         arena,
        model::function_model_t&   fm,
        const symbolic::symbols_t& inputs,
        diagnostics::c_journal&    log );

} // namespace devmp::devirt::recovery
