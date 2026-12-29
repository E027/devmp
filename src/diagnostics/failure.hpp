#pragma once

#include <string_view>

namespace devmp::diagnostics {

    /// @brief names what the calling thread works on, for as long as it lives. report_failures puts it in its message
    /// @note one at a time in a thread
    class c_task {
    public:
        explicit c_task( std::string_view name ) noexcept;
        ~c_task( );

        c_task( const c_task& )            = delete;
        c_task& operator=( const c_task& ) = delete;
    };

    /// @brief what the calling thread works on, for the threads that work for it. empty if nobody has named it
    [[nodiscard]] std::string_view current_task( ) noexcept;

    /// @brief from now on a crash of the program itself is said on the console: a wrong access to memory, a full stack,
    ///        an exception nobody catches
    void report_failures( ) noexcept;

} // namespace devmp::diagnostics
