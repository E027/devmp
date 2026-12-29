#pragma once

#include <cstdint>
#include <string>

#include "diagnostics/profile.hpp"
#include "symbolic/expr/statistics.hpp"
#include "symbolic/solver/statistics.hpp"

namespace devmp::devirt::recovery {

    /// @brief what an analysis has cost. every thread counts for itself
    struct measured_t {
        diagnostics::profile::data_t   m_profile{ };
        symbolic::statistics_t         m_expressions{ };
        symbolic::solver::statistics_t m_solver{ };
    };

    /// @brief what this thread has counted since it began, or since reset_measured( )
    [[nodiscard]] measured_t measured( );

    void reset_measured( );

    /// @brief adds what another thread counted while it worked for this one
    void absorb( const measured_t& other );

    /// @brief how much this thread has done, in units of about 10 ns on a fast machine
    /// @note budgets are given in this and not in seconds, or a slow machine would find less than a fast one. these
    ///       three counters take most of the time of an exploration, the factors were fitted to three test programs
    [[nodiscard]] inline std::uint64_t work( ) noexcept {
        return 16 * symbolic::g_statistics.m_intern_calls
             + symbolic::g_statistics.m_eval_nodes
             + 10 * symbolic::solver::g_statistics.m_ite;
    }

    /// @brief all of it as a table for people
    [[nodiscard]] std::string measured_report( );

} // namespace devmp::devirt::recovery
