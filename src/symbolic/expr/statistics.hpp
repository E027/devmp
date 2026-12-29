#pragma once

#include <cstdint>

namespace devmp::symbolic {

    /// @brief what the arenas of a thread did. it is the same on every machine, so budgets are counted in it and not in
    ///        seconds
    struct statistics_t {
        std::uint64_t m_intern_calls{ };
        std::uint64_t m_intern_hits{ }; ///< the node was there already
        std::uint64_t m_nodes_created{ };
        std::uint64_t m_eval_calls{ }; ///< whole expressions, m_eval_nodes has the nodes
        std::uint64_t m_eval_nodes{ };
        std::uint64_t m_eval_memo_hits{ };

        statistics_t& operator+=( const statistics_t& other ) noexcept {
            m_intern_calls += other.m_intern_calls;
            m_intern_hits += other.m_intern_hits;
            m_nodes_created += other.m_nodes_created;
            m_eval_calls += other.m_eval_calls;
            m_eval_nodes += other.m_eval_nodes;
            m_eval_memo_hits += other.m_eval_memo_hits;

            return *this;
        }
    };

    extern constinit thread_local statistics_t g_statistics;

} // namespace devmp::symbolic
