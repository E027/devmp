#include "image_check.hpp"

#include <atomic>
#include <filesystem>
#include <format>
#include <fstream>
#include <memory>
#include <system_error>
#include <type_traits>
#include <windows.h>

namespace devmp::binary::windows {

    namespace {

        struct close_t {
            void operator( )( HANDLE h ) const noexcept { CloseHandle( h ); }
        };

        using handle_t = std::unique_ptr< std::remove_pointer_t< HANDLE >, close_t >;

        class c_temporary_file {
        public:
            explicit c_temporary_file( const std::span< const std::uint8_t > bytes ) {
                static std::atomic< unsigned > g_count{ };

                std::error_code failed{ };
                m_path = std::filesystem::temp_directory_path( failed )
                       / std::format( "devmp_{}_{}.tmp", GetCurrentProcessId( ), g_count++ );

                std::ofstream out{ m_path, std::ios::binary };

                out.write(
                    reinterpret_cast< const char* >( bytes.data( ) ), static_cast< std::streamsize >( bytes.size( ) ) );
                out.close( );

                m_written = !out.fail( );
            }

            ~c_temporary_file( ) {
                std::error_code failed{ };
                std::filesystem::remove( m_path, failed );
            }

            c_temporary_file( const c_temporary_file& )            = delete;
            c_temporary_file( c_temporary_file&& )                 = delete;
            c_temporary_file& operator=( const c_temporary_file& ) = delete;
            c_temporary_file& operator=( c_temporary_file&& )      = delete;

            [[nodiscard]] bool written( ) const noexcept { return m_written; }

            [[nodiscard]] const std::filesystem::path& path( ) const noexcept { return m_path; }

        private:
            std::filesystem::path m_path{ };
            bool                  m_written{ };
        };

    } // namespace

    std::optional< std::uint32_t > loading_error( const std::span< const std::uint8_t > file ) {
        const c_temporary_file copy{ file };

        if ( !copy.written( ) )
            return std::nullopt;

        auto* const opened{ CreateFileW(
            copy.path( ).c_str( ), GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0,
            nullptr ) };

        if ( opened == INVALID_HANDLE_VALUE )
            return std::nullopt;

        const handle_t handle{ opened };
        const handle_t image{
            CreateFileMappingW( handle.get( ), nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr ) };

        return image ? std::nullopt : std::optional< std::uint32_t >{ GetLastError( ) };
    }

} // namespace devmp::binary::windows
