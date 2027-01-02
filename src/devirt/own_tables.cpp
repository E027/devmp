#include "own_tables.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "binary/address.hpp"
#include "binary/windows/pe.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt {

    namespace {

        using binary::pe::directory_t;
        using binary::pe::e_directory;
        using binary::windows::pe_delayed_import_t;
        using binary::windows::pe_thread_directory64_t;

        class c_tables {
        public:
            c_tables( const binary::pe::c_file& file, const emulation::c_program& image )
                : m_file{ file },
                  m_image{ image } {}

            /// @brief where the headers say @p which is, if that is in a section of the protector
            [[nodiscard]] std::optional< binary::c_rva > taken( const e_directory which ) const {
                const auto table{ m_file.directory( which ) };

                return table.m_size != 0 && is_protectors( table.m_rva ) ? std::optional{ table.m_rva } : std::nullopt;
            }

            /// @brief the table of thread variables that says the same as the one at @p copy, but does not name the
            ///        loader
            [[nodiscard]] std::optional< directory_t > thread_table( const binary::c_rva copy ) const {
                const auto wanted{ m_image.read< pe_thread_directory64_t >( copy ) };

                if ( !wanted )
                    return std::nullopt;

                auto called{ callbacks( *wanted ) };

                std::erase_if( called, [ this ]( const std::uint64_t to ) {
                    const auto rva{ m_image.rva_of( binary::c_address{ to } ) };
                    return rva && is_protectors( *rva );
                } );

                return find( sizeof( *wanted ), [ & ]( const binary::c_rva at ) {
                    const auto t{ m_image.read< pe_thread_directory64_t >( at ) };

                    return t
                        && t->m_begin == wanted->m_begin
                        && t->m_end == wanted->m_end
                        && t->m_index == wanted->m_index
                        && t->m_zeroes == wanted->m_zeroes
                        && t->m_characteristics == wanted->m_characteristics
                        && callbacks( *t ) == called;
                } );
            }

            /// @brief the table of delayed imports that the one at @p copy was made from. the copy has names of its own
            [[nodiscard]] std::optional< directory_t > delayed_imports( const binary::c_rva copy ) const {
                const auto wanted{ delayed( copy ) };

                if ( wanted.empty( ) )
                    return std::nullopt;

                // an empty one ends it
                const auto size{
                    static_cast< std::uint32_t >( ( wanted.size( ) + 1 ) * sizeof( pe_delayed_import_t ) ) };

                return find( size, [ & ]( const binary::c_rva at ) {
                    // most places fail here
                    const auto first{ m_image.read< pe_delayed_import_t >( at ) };

                    return first
                        && is_same_dll( *first, wanted.front( ) )
                        && std::ranges::equal( delayed( at ), wanted, is_same_dll );
                } );
            }

        private:
            [[nodiscard]] bool is_protectors( const binary::c_rva at ) const {
                const auto* const s{ m_image.section_at( at ) };

                return s != nullptr && vmprotect::is_of_protector( m_image, *s );
            }

            [[nodiscard]] static bool is_same_dll( const pe_delayed_import_t& a, const pe_delayed_import_t& b ) {
                return a.m_attributes == b.m_attributes && a.m_handle == b.m_handle && a.m_slots == b.m_slots;
            }

            /// @brief what windows calls for every thread, in order
            [[nodiscard]] std::vector< std::uint64_t > callbacks( const pe_thread_directory64_t& table ) const {
                constexpr std::size_t k_max_callbacks{ 256 };

                std::vector< std::uint64_t > out{ };

                if ( const auto first{ m_image.rva_of( binary::c_address{ table.m_callbacks } ) } )
                    for ( auto at{ *first }; out.size( ) < k_max_callbacks; at += sizeof( std::uint64_t ) ) {
                        const auto to{ m_image.read< std::uint64_t >( at ) };

                        if ( !to || *to == 0 )
                            break;

                        out.push_back( *to );
                    }

                return out;
            }

            [[nodiscard]] std::vector< pe_delayed_import_t > delayed( binary::c_rva at ) const {
                constexpr std::size_t k_max_dlls{ 1024 };

                std::vector< pe_delayed_import_t > out{ };

                for ( ; out.size( ) < k_max_dlls; at += sizeof( pe_delayed_import_t ) ) {
                    const auto dll{ m_image.read< pe_delayed_import_t >( at ) };

                    if ( !dll || dll->m_name == 0 )
                        break;

                    out.push_back( *dll );
                }

                return out;
            }

            /// @brief the first place for a table of @p size bytes in the program's own sections that @p is_it accepts
            [[nodiscard]] std::optional< directory_t > find( const std::uint32_t size, const auto& is_it ) const {
                constexpr std::uint32_t k_aligned{ alignof( pe_delayed_import_t ) };

                for ( const auto& s : m_image.sections( ) ) {
                    if ( vmprotect::is_of_protector( m_image, s ) )
                        continue;

                    for ( auto at{ s.m_rva }; s.contains( at, size ); at += k_aligned )
                        if ( is_it( at ) )
                            return directory_t{ .m_rva = at, .m_size = size };
                }

                return std::nullopt;
            }

            const binary::pe::c_file&   m_file;
            const emulation::c_program& m_image;
        };

    } // namespace

    std::expected< decltype( emulation::loader_t::m_tables ), std::string > own_tables(
        const binary::pe::c_file& file, const emulation::c_program& image ) {
        const c_tables                            tables{ file, image };
        decltype( emulation::loader_t::m_tables ) out{ };

        if ( const auto copy{ tables.taken( e_directory::tls ) } ) {
            const auto own{ tables.thread_table( *copy ) };

            if ( !own )
                return std::unexpected( "the program's own table of thread variables is not in the file" );

            out.emplace_back( e_directory::tls, *own );
        }

        // windows reads nothing in there, so the copy may as well stay
        if ( const auto copy{ tables.taken( e_directory::delayed_imports ) } )
            if ( const auto own{ tables.delayed_imports( *copy ) } )
                out.emplace_back( e_directory::delayed_imports, *own );

        return out;
    }

} // namespace devmp::devirt
