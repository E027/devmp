#pragma once

#include <cstdint>
#include <format>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devmp::diagnostics {

    enum class e_level : std::uint8_t {
        trace,   ///< every step of a walk, for following one by hand
        debug,   ///< how a result came to be: traces, merges, proofs
        info,    ///< what was done
        warning, ///< something was given up, the result is smaller for it
        error,   ///< the task did not finish
    };

    [[nodiscard]] constexpr std::string_view name_of( const e_level level ) noexcept {
        constexpr std::string_view k_names[]{ "trace", "debug", "info", "warning", "error" };
        return k_names[ static_cast< std::uint8_t >( level ) ];
    }

    struct line_t {
        e_level     m_level{ };
        std::string m_text{ };
    };

    /// @brief the log of one task. tasks run in parallel, so a line is not printed when it is made: the program writes
    ///        the whole journal out once the task is over
    /// @note a line below the threshold is not even formatted
    class c_journal {
    public:
        c_journal( ) = default;

        explicit c_journal( const e_level threshold ) noexcept : m_threshold{ threshold } {}

        /// @brief ask first when the text itself is expensive to build
        [[nodiscard]] bool enabled( const e_level level ) const noexcept { return level >= m_threshold; }

        template < class... Args >
        void write( const e_level level, std::format_string< Args... > format, Args&&... args ) {
            if ( enabled( level ) )
                keep( { level, std::format( format, std::forward< Args >( args )... ) } );
        }

        template < class... Args >
        void trace( std::format_string< Args... > format, Args&&... args ) {
            write( e_level::trace, format, std::forward< Args >( args )... );
        }

        template < class... Args >
        void debug( std::format_string< Args... > format, Args&&... args ) {
            write( e_level::debug, format, std::forward< Args >( args )... );
        }

        template < class... Args >
        void info( std::format_string< Args... > format, Args&&... args ) {
            write( e_level::info, format, std::forward< Args >( args )... );
        }

        template < class... Args >
        void warning( std::format_string< Args... > format, Args&&... args ) {
            write( e_level::warning, format, std::forward< Args >( args )... );
        }

        template < class... Args >
        void error( std::format_string< Args... > format, Args&&... args ) {
            write( e_level::error, format, std::forward< Args >( args )... );
        }

        /// @brief for text that already exists, like an error a callee returned
        void add( const e_level level, std::string text ) {
            if ( enabled( level ) )
                keep( { level, std::move( text ) } );
        }

        /// @brief takes over the lines of a sub-task
        void append( c_journal&& other ) {
            auto taken{ std::move( other ).m_lines };

            for ( auto& line : taken )
                if ( enabled( line.m_level ) )
                    m_lines.push_back( std::move( line ) );
        }

        [[nodiscard]] std::span< const line_t > lines( ) const noexcept { return m_lines; }

        [[nodiscard]] e_level threshold( ) const noexcept { return m_threshold; }

        [[nodiscard]] bool empty( ) const noexcept { return m_lines.empty( ); }

    private:
        /// @note with DEVMP_ECHO set the line also goes to stderr right away: a run that hangs never gets to write its
        ///       journal
        void keep( line_t line );

        e_level               m_threshold{ e_level::debug };
        std::vector< line_t > m_lines{ };
    };

} // namespace devmp::diagnostics
