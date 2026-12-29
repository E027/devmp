#pragma once

#include <format>
#include <iostream>
#include <string>

namespace devmp::tests {

    inline constexpr auto k_printed_failures{ 20 }; ///< beyond this many, failures are only counted

    inline int g_checks{ };   ///< checks made
    inline int g_failures{ }; ///< checks failed

    /// @brief count a check of @p value; a false one fails with @p label
    inline void expect_true( const std::string& label, const bool value ) {
        ++g_checks;

        if ( value )
            return;

        if ( ++g_failures <= k_printed_failures )
            std::cerr << std::format( "FAIL {}\n", label );
    }

    /// @brief count a check that @p got is @p want; a mismatch fails with @p label and both texts
    inline void expect_equal( const std::string& label, const std::string& got, const std::string& want ) {
        ++g_checks;

        if ( got == want )
            return;

        if ( ++g_failures <= k_printed_failures )
            std::cerr << std::format( "FAIL {}: got {}, want {}\n", label, got, want );
    }

    /// @brief prints how many checks were made and how many failed
    /// @return the exit code of the test
    [[nodiscard]] inline int summary( ) {
        std::cout << std::format( "{} checks, {} failed\n", g_checks, g_failures );

        return g_failures == 0 ? 0 : 1;
    }

} // namespace devmp::tests
