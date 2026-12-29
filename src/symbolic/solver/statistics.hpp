#pragma once

#include <chrono>
#include <cstdint>

namespace devmp::symbolic::solver {

    struct timed_t {
        std::uint64_t m_calls{ };
        std::uint64_t m_ns{ }; ///< with the time of calls inside of them

        timed_t& operator+=( const timed_t& other ) noexcept {
            m_calls += other.m_calls;
            m_ns += other.m_ns;

            return *this;
        }
    };

    /// @brief what diagrams and proofs cost
    struct statistics_t {
        std::uint64_t m_ite{ };      ///< calls of c_bdd::ite that had something to do
        std::uint64_t m_ite_hits{ }; ///< how many of them were computed before
        std::uint64_t m_nodes{ };
        timed_t       m_blasts{ };
        timed_t       m_proofs{ };   ///< of two expressions being equal
        timed_t       m_readable{ }; ///< conditions looked at for a plain comparison

        statistics_t& operator+=( const statistics_t& other ) noexcept {
            m_ite += other.m_ite;
            m_ite_hits += other.m_ite_hits;
            m_nodes += other.m_nodes;
            m_blasts += other.m_blasts;
            m_proofs += other.m_proofs;
            m_readable += other.m_readable;

            return *this;
        }
    };

    /// @brief those of this thread. a plain variable, because it is counted up millions of times
    extern constinit thread_local statistics_t g_statistics;

    /// @brief counts a call and the time until the end of the scope
    class c_timed {
    public:
        explicit c_timed( timed_t& into ) noexcept : m_into{ into } {}

        ~c_timed( ) {
            const std::chrono::nanoseconds passed{ std::chrono::steady_clock::now( ) - m_start };

            ++m_into.m_calls;
            m_into.m_ns += static_cast< std::uint64_t >( passed.count( ) );
        }

        c_timed( const c_timed& )            = delete;
        c_timed& operator=( const c_timed& ) = delete;

    private:
        timed_t&                              m_into;
        std::chrono::steady_clock::time_point m_start{ std::chrono::steady_clock::now( ) };
    };

} // namespace devmp::symbolic::solver
