#include "failure.hpp"

#include <algorithm>
#include <array>
#include <csignal>
#include <cstdint>
#include <format>
#include <windows.h>

namespace devmp::diagnostics {

    namespace {

        constexpr std::uint32_t k_aborted{ 0x4000'0015 }; ///< STATUS_FATAL_APP_EXIT, what windows calls it

        /// the message needs some stack too, after a recursion has used up the rest
        constexpr ULONG k_stack_for_message{ 0x10000 };

        /// ends with a zero. no string, because the heap may be what is broken
        thread_local std::array< char, 32 > g_task{ };

        void report( const std::uint32_t code ) noexcept {
            std::array< char, 256 > line{ };

            const auto size{ static_cast< std::ptrdiff_t >( line.size( ) ) };
            const auto task{ current_task( ) };

            const auto* const end{
                task.empty( )
                    ? std::format_to_n( line.data( ), size, "devmp: crashed ({:#x}). please report it\n", code ).out
                    : std::format_to_n(
                          line.data( ), size,
                          "devmp: crashed ({:#x}) while working on {}. run it again with --skip {}, and please report "
                          "it\n",
                          code, task, task )
                          .out };

            DWORD written{ };

            WriteFile(
                GetStdHandle( STD_ERROR_HANDLE ), line.data( ), static_cast< DWORD >( end - line.data( ) ), &written,
                nullptr );
        }

        LONG WINAPI on_exception( EXCEPTION_POINTERS* const what ) {
            report( what->ExceptionRecord->ExceptionCode );

            return EXCEPTION_EXECUTE_HANDLER; // the program ends with this code, and windows shows no window
        }

        void on_abort( int ) {
            report( k_aborted );
        }

    } // namespace

    c_task::c_task( const std::string_view name ) noexcept {
        std::ranges::copy( name.substr( 0, g_task.size( ) - 1 ), g_task.begin( ) );

        auto left{ k_stack_for_message };

        SetThreadStackGuarantee( &left );
    }

    c_task::~c_task( ) {
        g_task.fill( { } );
    }

    std::string_view current_task( ) noexcept {
        return g_task.data( );
    }

    void report_failures( ) noexcept {
        SetUnhandledExceptionFilter( on_exception );

        // an exception nobody catches ends in abort, and so does a failed check inside LLVM
        std::signal( SIGABRT, on_abort );
    }

} // namespace devmp::diagnostics
