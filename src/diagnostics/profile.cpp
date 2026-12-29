#include "profile.hpp"

#include <algorithm>
#include <format>
#include <functional>

namespace devmp::diagnostics::profile {

    namespace {

        constexpr const char* k_stage_names[]{ "trace parsing",
                                               "loop detection",
                                               "state build",
                                               "replay init",
                                               "replay (execute, incl.)",
                                               "  decode",
                                               "  access lookup",
                                               "  semantics+expr build",
                                               "  register sync check",
                                               "  memory sync",
                                               "  path condition",
                                               "section outputs",
                                               "self-check",
                                               "liveness",
                                               "coverage",
                                               "model run",
                                               "  store verify",
                                               "emulate (record a trace)",
                                               "merge (incl.)",
                                               "synthesis",
                                               "sampling off_path",
                                               "pool loop paths",
                                               "  merge: implied",
                                               "  merge: pointer values",
                                               "  merge: solve other arm",
                                               "vm registers" };
        constexpr const char* k_counter_names[]{ "steps replayed",      "verify reg evals",     "sections",
                                                 "sections reused",     "section steps reused", "sampling runs",
                                                 "sampling iterations", "sampling finds" };
        static_assert( std::size( k_stage_names ) == static_cast< std::size_t >( e_stage::count_ ) );
        static_assert( std::size( k_counter_names ) == static_cast< std::size_t >( e_counter::count_ ) );

    } // namespace

    constinit thread_local data_t g_data{ };

    void reset( ) noexcept {
        g_data = { };
    }

    void absorb( const data_t& other ) noexcept {
        const auto add_all{
            []( auto& to, const auto& from ) { std::ranges::transform( to, from, to.begin( ), std::plus{ } ); } };

        add_all( g_data.m_ns, other.m_ns );
        add_all( g_data.m_calls, other.m_calls );
        add_all( g_data.m_count, other.m_count );
    }

    std::string report( ) {
        const auto& d{ g_data };
        std::string out{ "  stage                        ms        calls\n" };

        for ( std::size_t i{ }; i < d.m_ns.size( ); ++i )
            if ( d.m_calls[ i ] != 0 )
                out += std::format(
                    "  {:<26} {:>10.1f} {:>12}\n", k_stage_names[ i ], static_cast< double >( d.m_ns[ i ] ) / 1e6,
                    d.m_calls[ i ] );

        out += "  counter                         value\n";

        for ( std::size_t i{ }; i < d.m_count.size( ); ++i )
            out += std::format( "  {:<26} {:>12}\n", k_counter_names[ i ], d.m_count[ i ] );

        return out;
    }

} // namespace devmp::diagnostics::profile
