#pragma once

#include <cstdlib>
#include <memory>
#include <optional>
#include <string>

namespace devmp::diagnostics {

    /// @brief the value of an environment variable, if it is set
    /// @note _dupenv_s because getenv hands out memory another thread may free with putenv
    [[nodiscard]] inline std::optional< std::string > environment( const char* const name ) {
        char*       raw{ };
        std::size_t length{ };

        if ( _dupenv_s( &raw, &length, name ) != 0 || raw == nullptr )
            return std::nullopt;

        const std::unique_ptr< char, decltype( &std::free ) > owner{ raw, &std::free };
        return std::string{ raw };
    }

    [[nodiscard]] inline bool environment_has( const char* const name ) {
        return environment( name ).has_value( );
    }

} // namespace devmp::diagnostics
