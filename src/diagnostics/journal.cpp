#include "journal.hpp"

#include <chrono>
#include <iostream>
#include <syncstream>

#include "diagnostics/environment.hpp"

namespace devmp::diagnostics {

    void c_journal::keep( line_t line ) {
        static const auto s_echo{ environment_has( "DEVMP_ECHO" ) };
        static const auto s_begun{ std::chrono::steady_clock::now( ) };

        if ( s_echo )
            std::osyncstream{ std::cerr } << std::format(
                "{:7.2f} {}\n", std::chrono::duration< double >( std::chrono::steady_clock::now( ) - s_begun ).count( ),
                line.m_text );

        m_lines.push_back( std::move( line ) );
    }

} // namespace devmp::diagnostics
