#include "dll_search.hpp"

#include <array>
#include <memory>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <windows.h>

namespace devmp::binary::windows {

    namespace {

        /// @brief makes the manifest of a program count for this thread. without one, nothing changes
        class c_manifest {
        public:
            explicit c_manifest( const std::filesystem::path& program )
                : m_context{ context_of( program ) },
                  m_active{ m_context != INVALID_HANDLE_VALUE && ActivateActCtx( m_context, &m_cookie ) != FALSE } {}

            ~c_manifest( ) {
                if ( m_active )
                    DeactivateActCtx( 0, m_cookie );

                if ( m_context != INVALID_HANDLE_VALUE )
                    ReleaseActCtx( m_context );
            }

            c_manifest( const c_manifest& )            = delete;
            c_manifest( c_manifest&& )                 = delete;
            c_manifest& operator=( const c_manifest& ) = delete;
            c_manifest& operator=( c_manifest&& )      = delete;

            /// @brief whether it says which version of the DLL is meant
            [[nodiscard]] bool names( const std::filesystem::path& dll ) const {
                ACTCTX_SECTION_KEYED_DATA found{ .cbSize = sizeof( found ) };

                return m_active
                    && FindActCtxSectionStringW(
                           0, nullptr, ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION, dll.c_str( ), &found )
                           != FALSE;
            }

        private:
            [[nodiscard]] static HANDLE context_of( const std::filesystem::path& program ) {
                // the numbers windows looks for, in this order: of a program and of a DLL
                for ( const auto number : { 1, 2 } ) {
                    const ACTCTXW what{ .cbSize         = sizeof( ACTCTXW ),
                                        .dwFlags        = ACTCTX_FLAG_RESOURCE_NAME_VALID,
                                        .lpSource       = program.c_str( ),
                                        .lpResourceName = MAKEINTRESOURCEW( number ) };

                    if ( auto* const context{ CreateActCtxW( &what ) }; context != INVALID_HANDLE_VALUE )
                        return context;
                }

                return INVALID_HANDLE_VALUE;
            }

            HANDLE    m_context{ INVALID_HANDLE_VALUE };
            ULONG_PTR m_cookie{ };
            bool      m_active{ };
        };

        struct unload_t {
            void operator( )( HMODULE m ) const noexcept { FreeLibrary( m ); }
        };

        using module_t = std::unique_ptr< std::remove_pointer_t< HMODULE >, unload_t >;

        /// @brief the DLL of this computer
        [[nodiscard]] std::optional< std::filesystem::path > found_by_windows( const std::filesystem::path& name ) {
            const module_t module{
                LoadLibraryExW( name.c_str( ), nullptr, DONT_RESOLVE_DLL_REFERENCES | LOAD_LIBRARY_SEARCH_SYSTEM32 ) };

            std::array< wchar_t, 0x1000 > path{ };

            const auto size{
                module ? GetModuleFileNameW( module.get( ), path.data( ), static_cast< DWORD >( path.size( ) ) )
                       : DWORD{ } };

            return size != 0 && size < path.size( ) ? std::optional{ std::filesystem::path{ path.data( ) } }
                                                    : std::nullopt;
        }

        [[nodiscard]] bool is_api_set( const std::string_view name ) {
            return name.starts_with( "api-" ) || name.starts_with( "ext-" );
        }

    } // namespace

    std::optional< std::filesystem::path > dll_path( const std::filesystem::path& program, const std::string& name ) {
        const std::filesystem::path dll{ name };
        const c_manifest            manifest{ program };

        if ( auto own{ std::filesystem::path{ program }.replace_filename( dll ) };
             !program.empty( ) && !is_api_set( name ) && !manifest.names( dll ) ) {
            std::error_code failed{ };

            if ( std::filesystem::is_regular_file( own, failed ) )
                return own;
        }

        return found_by_windows( dll );
    }

} // namespace devmp::binary::windows
