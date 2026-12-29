#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <process.h>
#include <string>
#include <string_view>
#include <thread>
#include <windows.h>

#include "check.hpp"
#include "diagnostics/failure.hpp"

namespace devmp::tests {

    namespace {

        [[nodiscard]] int go_deeper( int from );

        /// a call through it could go anywhere, so the compiler makes no loop of the recursion
        int ( *volatile g_go_deeper )( int ){ go_deeper };

        int go_deeper( const int from ) {
            std::array< volatile int, 64 > used{ };

            used[ static_cast< std::size_t >( from ) % used.size( ) ] = from;

            return g_go_deeper( from + 1 ) + used[ 0 ];
        }

        [[nodiscard]] int fail( const std::string_view how ) {
            if ( how == "stack" )
                return go_deeper( 1 );

            if ( how == "exception" )
                std::terminate( );

            // reserved only, so there is no memory to read
            return *static_cast< const volatile int* >( VirtualAlloc( nullptr, 1, MEM_RESERVE, PAGE_NOACCESS ) );
        }

        /// @brief what this program does when it is run by said( )
        /// @param to a file that takes the place of the console
        [[nodiscard]] int crash( const std::string_view how, const char* const to ) {
            SetStdHandle(
                STD_ERROR_HANDLE,
                CreateFileA(
                    to, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr ) );

            diagnostics::report_failures( );

            const diagnostics::c_task of_this_thread{ "0x4000" };

            int out{ };

            std::jthread{ [ & ] {
                {
                    const diagnostics::c_task before{ "a longer name" };
                }

                if ( how == "nothing" )
                    out = fail( how );

                const diagnostics::c_task task{ "0x1230" };

                out = fail( how );
            } }.join( );

            return out;
        }

        /// @brief what this program, @p self, says when it crashes in the way @p how says
        [[nodiscard]] std::string said( const std::string& self, const char* const how ) {
            const auto file{
                ( std::filesystem::temp_directory_path( ) / std::format( "failure_{}.txt", GetCurrentProcessId( ) ) )
                    .string( ) };
            const auto       program{ std::format( R"("{}")", self ) };
            const auto       to{ std::format( R"("{}")", file ) };
            const std::array arguments{ program.c_str( ), how, to.c_str( ), static_cast< const char* >( nullptr ) };

            expect_true(
                std::format( "{}: it ends with an error", how ),
                _spawnv( _P_WAIT, self.c_str( ), arguments.data( ) ) != 0 );

            std::string line{ };

            std::getline( std::ifstream{ file }, line );
            std::filesystem::remove( file );

            return line;
        }

    } // namespace

    static int run( const std::string& self ) {
        constexpr std::string_view k_at{
            " while working on 0x1230. run it again with --skip 0x1230, and please report it" };

        expect_equal( "a wrong address", said( self, "read" ), std::format( "devmp: crashed (0xc0000005){}", k_at ) );
        expect_equal( "a full stack", said( self, "stack" ), std::format( "devmp: crashed (0xc00000fd){}", k_at ) );
        expect_equal(
            "an exception nobody catches", said( self, "exception" ),
            std::format( "devmp: crashed (0x40000015){}", k_at ) );
        expect_equal( "after its work", said( self, "nothing" ), "devmp: crashed (0xc0000005). please report it" );

        return summary( );
    }

} // namespace devmp::tests

int main( const int argc, const char* const* const argv ) {
    return argc == 3 ? devmp::tests::crash( argv[ 1 ], argv[ 2 ] ) : devmp::tests::run( argv[ 0 ] );
}
