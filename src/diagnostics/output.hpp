#pragma once

#include <cstddef>
#include <expected>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include "diagnostics/journal.hpp"

namespace devmp::diagnostics {

    class c_sink {
    public:
        c_sink( )                          = default;
        c_sink( const c_sink& )            = delete;
        c_sink& operator=( const c_sink& ) = delete;
        virtual ~c_sink( )                 = default;

        virtual void write( std::string_view heading, const line_t& line ) = 0;

        /// @brief called at the end of every journal, so that a crash later on loses nothing
        virtual void flush( ) {}
    };

    using sink_t = std::unique_ptr< c_sink >;

    /// @brief a new file with one "heading level text" per line
    [[nodiscard]] std::expected< sink_t, std::string > file_sink( const std::filesystem::path& path );

    /// @brief stdout, without the heading: the program prints that itself
    [[nodiscard]] sink_t console_sink( std::string indent = { } );

    /// @brief cuts the middle out of a long text. a reason says at its start what failed and at its end why
    [[nodiscard]] std::string brief( std::string_view text, std::size_t most = 160 );

    class c_output {
    public:
        /// @brief sends lines from @p least up to @p sink as well
        void add( sink_t sink, e_level least );

        /// @brief writes a whole journal at once, so journals of parallel tasks do not mix
        void write( std::string_view heading, const c_journal& journal );

    private:
        struct entry_t {
            sink_t  m_sink{ };
            e_level m_least{ };
        };

        std::mutex             m_mutex{ };
        std::vector< entry_t > m_sinks{ };
    };

} // namespace devmp::diagnostics
