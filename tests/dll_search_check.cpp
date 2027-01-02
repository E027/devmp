#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>
#include <utility>

#include "binary/windows/dll_search.hpp"
#include "check.hpp"

namespace {

    using namespace devmp;

    using tests::expect_equal;
    using tests::expect_true;

    /// @brief "own" for a file next to the program, "windows" for any other, "none"
    [[nodiscard]] std::string place_of( const std::filesystem::path& program, const std::string& name ) {
        const auto found{ binary::windows::dll_path( program, name ) };

        if ( !found )
            return "none";

        return found->parent_path( ) == program.parent_path( ) ? "own" : "windows";
    }

    /// @brief the whole path in small letters, empty if nothing is found
    [[nodiscard]] std::string path_of( const std::filesystem::path& program, const std::string& name ) {
        auto text{ binary::windows::dll_path( program, name ).value_or( std::filesystem::path{ } ).string( ) };

        std::ranges::transform( text, text.begin( ), []( const unsigned char c ) {
            return static_cast< char >( std::tolower( c ) );
        } );

        return text;
    }

    /// @brief a folder of this test with files of these names, which hold nothing
    class c_folder {
    public:
        explicit c_folder( std::filesystem::path path ) : m_path{ std::move( path ) } {
            std::filesystem::create_directories( m_path );

            for ( const auto* const name :
                  { "devmp_own.dll", "version.dll", "comctl32.dll", "api-ms-win-core-heap-l1-1-0.dll" } )
                std::ofstream{ m_path / name };
        }

        ~c_folder( ) {
            std::error_code failed{ };
            std::filesystem::remove_all( m_path, failed );
        }

        c_folder( const c_folder& )            = delete;
        c_folder( c_folder&& )                 = delete;
        c_folder& operator=( const c_folder& ) = delete;
        c_folder& operator=( c_folder&& )      = delete;

        [[nodiscard]] std::filesystem::path path( ) const { return m_path; }

    private:
        std::filesystem::path m_path;
    };

} // namespace

/// @brief this program has a manifest that asks for version 6 of comctl32.dll
int main( const int count, const char* const* const arguments ) {
    if ( count < 1 )
        return 2;

    const auto     self{ std::filesystem::absolute( *arguments ) };
    const c_folder folder{ self.parent_path( ) / "dll_search_files" };
    const auto     with_manifest{ folder.path( ) / "with.exe" };
    const auto     without{ folder.path( ) / "without.exe" };

    std::filesystem::copy_file( self, with_manifest, std::filesystem::copy_options::overwrite_existing );

    expect_equal( "its own DLL", place_of( without, "devmp_own.dll" ), "own" );
    expect_equal( "its own one before that of windows", place_of( without, "version.dll" ), "own" );
    expect_true( "a DLL of windows", path_of( without, "kernel32.dll" ).ends_with( R"(\system32\kernel32.dll)" ) );
    expect_equal( "a DLL that is nowhere", place_of( without, "devmp_nowhere.dll" ), "none" );
    expect_equal( "nothing is next to an unknown program", place_of( { }, "devmp_own.dll" ), "none" );

    // no file has the name of an API set, windows itself knows the DLL behind it
    expect_equal( "an API set", place_of( without, "api-ms-win-core-heap-l1-1-0.dll" ), "windows" );
    expect_true( "the DLL behind it", path_of( without, "api-ms-win-core-heap-l1-1-0.dll" ).ends_with( "base.dll" ) );

    expect_equal( "comctl32 without a manifest", place_of( without, "comctl32.dll" ), "own" );
    expect_equal( "comctl32 with one", place_of( with_manifest, "comctl32.dll" ), "windows" );
    expect_true( "the version it asks for", path_of( with_manifest, "comctl32.dll" ).contains( "common-controls_" ) );
    expect_equal( "the manifest names no other DLL", place_of( with_manifest, "version.dll" ), "own" );

    return tests::summary( );
}
