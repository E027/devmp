#include "measure.hpp"

#include <format>
#include <string_view>

namespace devmp::devirt::recovery {

    measured_t measured( ) {
        return { diagnostics::profile::g_data, symbolic::g_statistics, symbolic::solver::g_statistics };
    }

    void reset_measured( ) {
        diagnostics::profile::reset( );
        symbolic::g_statistics         = { };
        symbolic::solver::g_statistics = { };
    }

    void absorb( const measured_t& other ) {
        diagnostics::profile::absorb( other.m_profile );

        symbolic::g_statistics += other.m_expressions;
        symbolic::solver::g_statistics += other.m_solver;
    }

    std::string measured_report( ) {
        auto        out{ diagnostics::profile::report( ) };
        const auto& e{ symbolic::g_statistics };
        const auto& s{ symbolic::solver::g_statistics };
        const auto  count{ [ &out ]( const std::string_view name, const std::uint64_t value ) {
            out += std::format( "  {:<26} {:>12}\n", name, value );
        } };
        const auto  timed{ [ &out ]( const std::string_view name, const symbolic::solver::timed_t& t ) {
            out += std::format( "  {:<26} {:>10.1f} {:>12}\n", name, static_cast< double >( t.m_ns ) / 1e6, t.m_calls );
        } };

        count( "intern calls", e.m_intern_calls );
        count( "intern hits", e.m_intern_hits );
        count( "nodes created", e.m_nodes_created );
        count( "evaluate calls", e.m_eval_calls );
        count( "eval nodes computed", e.m_eval_nodes );
        count( "eval memo hits", e.m_eval_memo_hits );
        count( "bdd ite calls", s.m_ite );
        count( "bdd ite cache hits", s.m_ite_hits );
        count( "bdd nodes created", s.m_nodes );

        out += "  solver                       ms        calls\n";

        timed( "bdd blast", s.m_blasts );
        timed( "proofs", s.m_proofs );
        timed( "readable conditions", s.m_readable );

        return out;
    }

} // namespace devmp::devirt::recovery
