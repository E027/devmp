#include "editor.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstring>
#include <format>
#include <iterator>
#include <ranges>
#include <tuple>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::binary::pe {

    namespace {

        using namespace binary::windows;

        constexpr std::uint32_t k_slot{ sizeof( std::uint64_t ) }; ///< of an imported function

        using slot_t = std::array< std::uint8_t, k_slot >;

        constexpr std::uint32_t k_max_file_alignment{ 0x10000 }; ///< the largest the format allows

        /// @brief whether the place behind the section table is unused: zeros, or the header of a removed section,
        ///        which strip tools leave there
        [[nodiscard]] bool is_free( const std::span< const std::uint8_t > bytes, const std::uint32_t alignment ) {
            constexpr std::uint32_t k_contents{ k_code | k_initialized | k_uninitialized };

            if ( std::ranges::all_of( bytes, []( const auto b ) { return b == 0; } ) )
                return true;

            const auto h{ read< pe_section_header_t >( bytes, 0 ) };

            return h
                && h->m_name[ 0 ] != '\0'
                && h->m_virtual_size != 0
                && h->m_virtual_address != 0
                && h->m_virtual_address % alignment == 0
                && h->m_relocation_count == 0
                && h->m_line_number_count == 0
                && ( h->m_characteristics & k_contents ) != 0;
        }

        /// @brief the NT headers, which c_file::parse has already checked
        [[nodiscard]] pe_nt_headers64_t headers_of( const c_file& file, const std::span< const std::uint8_t > bytes ) {
            return *read< pe_nt_headers64_t >( bytes, file.headers_at( ) );
        }

        /// @brief adds @p distance to the places in the file that the debug directory of @p file names
        void move_debug_data( const c_file& file, std::vector< std::uint8_t >& bytes, const std::uint32_t distance ) {
            const auto place{ file.directory( e_directory::debug ) };
            const auto at{ place ? file.offset_of( place.m_rva, place.m_size ) : std::nullopt };

            if ( !at )
                return;

            for ( std::size_t i{ }; i < place.m_size / sizeof( pe_debug_entry_t ); ++i ) {
                const auto field{ *at + i * sizeof( pe_debug_entry_t ) + offsetof( pe_debug_entry_t, m_raw_pointer ) };

                if ( const auto held{ read< std::uint32_t >( bytes, field ) }; held && *held != 0 )
                    std::ignore = binary::write( bytes, field, *held + distance );
            }
        }

    } // namespace

    std::expected< c_file, error_t > with_header_room( const c_file& file, const std::size_t sections ) {
        constexpr auto k_header{ sizeof( pe_section_header_t ) };
        constexpr auto k_page{ 0x1000U };

        const auto& own{ file.sections( ) };
        const auto  end{ file.section_table_at( ) + k_header * ( own.size( ) + sections ) };

        if ( end <= file.headers_size( ) || own.empty( ) )
            return file;

        auto bytes{ file.bytes( ) };
        auto nt{ headers_of( file, bytes ) };

        const auto alignment{ std::max( nt.m_optional.m_file_alignment, 1U ) };
        const auto size{ static_cast< std::uint32_t >( align_up( end, alignment ) ) };

        // with a smaller alignment every section has the same place in the file and in memory
        if ( size > std::ranges::min( own, { }, &section_t::m_rva ).m_rva.value( )
             || nt.m_optional.m_section_alignment < k_page )
            return std::unexpected( "no room in the headers for one more section" );

        auto in_file{ own
                      | std::views::filter( []( const section_t& s ) { return s.m_raw_size != 0; } )
                      | std::views::transform( &section_t::m_raw_offset ) };

        const auto first{ in_file.empty( ) ? static_cast< std::uint32_t >( bytes.size( ) )
                                           : std::ranges::min( in_file ) };
        const auto distance{ first < size ? static_cast< std::uint32_t >( align_up( size - first, alignment ) ) : 0U };

        move_debug_data( file, bytes, distance );

        for ( std::size_t i{ }; i < own.size( ); ++i )
            if ( own[ i ].m_raw_offset != 0 )
                std::ignore = binary::write(
                    bytes, file.section_table_at( ) + i * k_header + offsetof( pe_section_header_t, m_raw_pointer ),
                    own[ i ].m_raw_offset + distance );

        nt.m_optional.m_headers_size = size;

        if ( nt.m_file.m_symbol_table != 0 )
            nt.m_file.m_symbol_table += distance;

        // the only directory with a place in the file instead of an rva
        if ( file.directory( e_directory::signature ) )
            nt.m_optional.m_directories[ std::to_underlying( e_directory::signature ) ].m_virtual_address += distance;

        std::ignore = binary::write( bytes, file.headers_at( ), nt );

        bytes.insert( bytes.begin( ) + static_cast< std::ptrdiff_t >( first ), distance, 0 );

        return c_file::parse( std::move( bytes ) );
    }

    c_editor::c_editor( c_file file, const std::uint8_t filler )
        : m_file{ std::move( file ) },
          m_bytes{ m_file.bytes( ) },
          m_entry{ m_file.entry( ) },
          m_filler{ filler } {
        const auto nt{ headers_of( m_file, m_bytes ) };

        m_section_alignment = std::max( nt.m_optional.m_section_alignment, 1U );
        m_file_alignment    = std::max( nt.m_optional.m_file_alignment, 1U );
    }

    std::expected< void, error_t > c_editor::write( const c_rva rva, const std::span< const std::uint8_t > bytes ) {
        const auto at{ m_file.offset_of( rva, bytes.size( ) ) };

        if ( !at )
            return std::unexpected( std::format( "the file does not hold {} bytes at {:#x}", bytes.size( ), rva ) );

        std::ranges::copy( bytes, m_bytes.begin( ) + static_cast< std::ptrdiff_t >( *at ) );
        return { };
    }

    std::expected< void, error_t > c_editor::fill(
        const c_rva rva, const std::uint32_t size, const std::uint8_t value ) {
        const auto at{ m_file.offset_of( rva, size ) };

        if ( !at )
            return std::unexpected( std::format( "the file does not hold {} bytes at {:#x}", size, rva ) );

        std::fill_n( m_bytes.begin( ) + static_cast< std::ptrdiff_t >( *at ), size, value );
        return { };
    }

    std::expected< void, error_t > c_editor::set_directory( const e_directory which, const directory_t place ) {
        if ( m_file.directories( ) <= std::to_underlying( which ) )
            return std::unexpected(
                std::format( "the headers have no data directory {}", std::to_underlying( which ) ) );

        m_directories[ which ] = place;

        return { };
    }

    std::expected< void, error_t > c_editor::rebase( const c_address base ) {
        if ( !m_file.has_relocations( ) )
            return std::unexpected( "it can be nowhere else: it was linked without relocations" );

        const auto fields{ c_image::map( m_file ).relocations( ) };

        if ( !fields )
            return std::unexpected( fields.error( ) );

        const auto distance{ base - m_file.base( ) };

        for ( const auto rva : *fields ) {
            const auto at{ m_file.offset_of( rva, sizeof( std::uint64_t ) ) };
            const auto address{ at ? read< std::uint64_t >( m_bytes, *at ) : std::nullopt };

            if ( !address )
                return std::unexpected( std::format( "the file does not hold the address at {:#x}", rva ) );

            std::ignore = binary::write( m_bytes, *at, *address + distance );
        }

        auto nt{ headers_of( m_file, m_bytes ) };

        nt.m_optional.m_image_base = base.value( );

        std::ignore = binary::write( m_bytes, m_file.headers_at( ), nt );

        return { };
    }

    std::uint64_t c_editor::end( ) const {
        std::uint64_t out{ m_file.headers_size( ) };

        // the loader goes by the virtual size and refuses a gap before the next section
        for ( const auto& s : m_file.sections( ) )
            out = std::max(
                out, std::uint64_t{ s.m_rva.value( ) } + ( s.m_virtual_size != 0 ? s.m_virtual_size : s.m_raw_size ) );

        for ( const auto& s : m_added )
            out = std::max( out, std::uint64_t{ s.m_rva.value( ) } + s.m_bytes.size( ) );

        return align_up( out, m_section_alignment );
    }

    std::expected< c_rva, error_t > c_editor::append_section(
        const std::string_view name, std::vector< std::uint8_t > bytes, const std::uint32_t characteristics ) {
        constexpr auto k_header{ sizeof( pe_section_header_t ) };
        const auto header{ m_file.section_table_at( ) + k_header * ( m_file.sections( ).size( ) + m_added.size( ) ) };
        const std::size_t room{ std::min< std::size_t >( m_file.headers_size( ), m_bytes.size( ) ) };

        if ( !fits( header, k_header, room )
             || !is_free( std::span{ m_bytes }.subspan( header, k_header ), m_section_alignment ) )
            return std::unexpected( "no room in the headers for one more section" );

        if ( m_file_alignment > k_max_file_alignment )
            return std::unexpected( std::format( "a file alignment of {:#x}", m_file_alignment ) );

        const auto rva{ next_section( ) };

        if ( !fits( end( ), align_up( bytes.size( ), m_section_alignment ), k_max_image_size ) )
            return std::unexpected( "the image becomes too large" );

        m_added.push_back(
            { std::string{ name.substr( 0, k_pe_section_name_size ) }, rva, characteristics, std::move( bytes ) } );

        return rva;
    }

    std::expected< directory_t, error_t > c_editor::append_table( const std::span< const std::uint8_t > table ) {
        constexpr std::size_t k_alignment{ 16 };

        if ( m_added.empty( ) )
            return std::unexpected( "no section was added to hold a table" );

        auto& section{ m_added.back( ) };
        auto& bytes{ section.m_bytes };

        if ( !fits( end( ), align_up( table.size( ) + k_alignment, m_section_alignment ), k_max_image_size ) )
            return std::unexpected( "the image becomes too large" );

        bytes.resize( align_up( bytes.size( ), k_alignment ), padding( section.m_characteristics ) );

        const directory_t out{ section.m_rva + static_cast< std::uint32_t >( bytes.size( ) ),
                               static_cast< std::uint32_t >( table.size( ) ) };

        bytes.append_range( table );

        return out;
    }

    std::expected< directory_t, error_t > c_editor::replace_exception_table(
        const std::span< const function_t > table ) {
        const std::span bytes{ reinterpret_cast< const std::uint8_t* >( table.data( ) ), table.size_bytes( ) };

        return append_table( bytes ).and_then( [ & ]( const directory_t place ) {
            return set_directory( e_directory::exceptions, place ).transform( [ place ] { return place; } );
        } );
    }

    namespace {

        /// @brief whether the slots of @p a and @p b can share an entry of the import table
        [[nodiscard]] bool are_neighbours( const import_t& a, const import_t& b ) {
            return a.m_dll == b.m_dll && a.m_slot_rva + k_slot == b.m_slot_rva;
        }

        /// @brief an import table and what it refers to, in one piece
        class c_import_table {
        public:
            /// @param at where the piece will be
            /// @param kept entries to begin with
            c_import_table(
                const c_rva                                     at,
                const std::span< const pe_import_descriptor_t > kept,
                const std::span< const import_t >               imports )
                : m_at{ at },
                  m_entries{ std::from_range, kept } {
                auto        dlls{ imports | std::views::chunk_by( are_neighbours ) };
                std::size_t count{ kept.size( ) + 1 }; // the last one is empty

                count += static_cast< std::size_t >( std::ranges::distance( dlls ) );
                m_bytes.resize( count * sizeof( pe_import_descriptor_t ) );

                for ( const auto& of_dll : dlls )
                    add( of_dll );

                std::memcpy( m_bytes.data( ), m_entries.data( ), std::span{ m_entries }.size_bytes( ) );

                m_size = static_cast< std::uint32_t >( count * sizeof( pe_import_descriptor_t ) );
            }

            [[nodiscard]] const std::vector< std::uint8_t >& bytes( ) const noexcept { return m_bytes; }

            /// @brief what goes into the slots before windows puts the addresses there: the same as in the lookup
            ///        table. windows passes over an entry whose first slot is zero
            [[nodiscard]] const std::vector< std::uint64_t >& slots( ) const noexcept { return m_slots; }

            /// @brief of the entries alone
            [[nodiscard]] std::uint32_t size( ) const noexcept { return m_size; }

        private:
            [[nodiscard]] std::uint32_t next( ) const {
                return m_at.value( ) + static_cast< std::uint32_t >( m_bytes.size( ) );
            }

            std::uint32_t add_name( const std::string& name ) {
                const auto at{ next( ) };

                m_bytes.append_range( name );
                m_bytes.push_back( 0 );
                m_bytes.resize( align_up( m_bytes.size( ), 2 ) );

                return at;
            }

            void add( const auto& of_dll ) {
                std::vector< std::uint64_t > lookup{ };

                for ( const import_t& i : of_dll ) {
                    if ( const auto number{ i.ordinal( ) } ) {
                        lookup.push_back( k_by_number | *number );
                        continue;
                    }

                    lookup.push_back( next( ) );

                    m_bytes.resize( m_bytes.size( ) + sizeof( std::uint16_t ) ); // the hint, which may be wrong

                    add_name( i.m_name );
                }

                m_slots.append_range( lookup );
                lookup.push_back( 0 );

                const auto& first{ *std::ranges::begin( of_dll ) };
                const auto  name{ add_name( first.m_dll ) };

                m_bytes.resize( align_up( m_bytes.size( ), k_slot ) );

                m_entries.push_back(
                    { .m_lookup = next( ), .m_name = name, .m_address_table = first.m_slot_rva.value( ) } );

                const auto at{ m_bytes.size( ) };

                m_bytes.resize( at + std::span{ lookup }.size_bytes( ) );

                std::memcpy( &m_bytes[ at ], lookup.data( ), std::span{ lookup }.size_bytes( ) );
            }

            static constexpr std::uint64_t k_by_number{ 1ULL << 63U };

            c_rva                                 m_at;
            std::vector< pe_import_descriptor_t > m_entries;
            std::vector< std::uint8_t >           m_bytes{ };
            std::vector< std::uint64_t >          m_slots{ };
            std::uint32_t                         m_size{ };
        };

    } // namespace

    std::expected< void, error_t > c_editor::write_imports(
        const std::span< const import_t > imports, const bool keep ) {
        std::vector< pe_import_descriptor_t > kept{ };

        if ( const auto now{ directory( e_directory::imports ) }; keep && now ) {
            const auto at{ m_file.offset_of( now.m_rva, now.m_size ) };

            if ( !at )
                return std::unexpected( "the file does not hold its import table" );

            kept = read_table< pe_import_descriptor_t >( m_bytes, *at, now.m_size / sizeof( pe_import_descriptor_t ) )
                       .value_or( std::vector< pe_import_descriptor_t >{ } );

            kept.erase( std::ranges::find( kept, 0U, &pe_import_descriptor_t::m_address_table ), kept.end( ) );
        }

        // the names are found by their addresses, so the place has to be known first
        return append_table( { } ).and_then( [ & ]( const directory_t place ) {
            const c_import_table table{ place.m_rva, kept, imports };

            return append_table( table.bytes( ) )
                .and_then( [ & ]( const directory_t written ) {
                    return set_directory( e_directory::imports, { written.m_rva, table.size( ) } );
                } )
                .and_then( [ & ]( ) -> std::expected< void, error_t > {
                    for ( const auto& [ import, held ] : std::views::zip( imports, table.slots( ) ) )
                        if ( const auto done{ write( import.m_slot_rva, std::bit_cast< slot_t >( held ) ) }; !done )
                            return done;

                    return { };
                } );
        } );
    }

    void c_editor::shorten_last_section( const c_rva end ) {
        const auto& last{ *std::ranges::max_element( m_file.sections( ), { }, &section_t::m_raw_offset ) };

        m_last_size = static_cast< std::uint32_t >( align_up( end - last.m_rva, m_file_alignment ) );
    }

    void c_editor::apply_last_size( ) {
        const auto& sections{ m_file.sections( ) };
        const auto  last{ std::ranges::max_element( sections, { }, &section_t::m_raw_offset ) };

        if ( !m_last_size || *m_last_size >= last->m_raw_size )
            return;

        m_bytes.resize( std::size_t{ last->m_raw_offset } + *m_last_size );

        const auto header{ m_file.section_table_at( )
                           + sizeof( pe_section_header_t ) * static_cast< std::size_t >( last - sections.begin( ) ) };

        std::ignore = binary::write( m_bytes, header + offsetof( pe_section_header_t, m_raw_size ), *m_last_size );
    }

    std::vector< std::uint8_t > c_editor::take_appended( ) {
        std::size_t end{ m_file.headers_size( ) };

        for ( const auto& s : m_file.sections( ) )
            if ( s.m_raw_size != 0 )
                end = std::max( end, std::size_t{ s.m_raw_offset } + s.m_raw_size );

        if ( end >= m_bytes.size( ) )
            return { };

        const auto                  from{ m_bytes.begin( ) + static_cast< std::ptrdiff_t >( end ) };
        std::vector< std::uint8_t > out{ from, m_bytes.end( ) };

        m_bytes.erase( from, m_bytes.end( ) );

        return out;
    }

    bool c_editor::may_change(
        const std::span< const std::uint8_t > image, const c_rva rva, const std::uint32_t size ) {
        const auto dos{ read< pe_dos_header_t >( image, 0 ) };
        const auto at{ dos ? static_cast< std::uint32_t >( dos->m_nt_offset ) : 0U };
        const auto nt{ read< pe_nt_headers64_t >( image, at ) };

        if ( !nt )
            return false;

        struct field_t {
            std::uint64_t m_at{ }; ///< from the NT headers on
            std::uint64_t m_size{ };
        };

        constexpr auto k_file{ offsetof( pe_nt_headers64_t, m_file ) };
        constexpr auto k_optional{ offsetof( pe_nt_headers64_t, m_optional ) };
        constexpr auto k_table{ sizeof( pe_data_directory_t ) };
        constexpr auto k_tables{ k_optional + offsetof( pe_optional_header64_t, m_directories ) };

        constexpr std::array k_fields{
            field_t{ k_file + offsetof( pe_file_header_t, m_section_count ),
                     sizeof( pe_file_header_t::m_section_count ) },
            field_t{ k_file + offsetof( pe_file_header_t, m_symbol_table ),
                     sizeof( pe_file_header_t::m_symbol_table ) },
            field_t{ k_optional + offsetof( pe_optional_header64_t, m_entry_point ),
                     sizeof( pe_optional_header64_t::m_entry_point ) },
            field_t{ k_optional + offsetof( pe_optional_header64_t, m_image_size ),
                     sizeof( pe_optional_header64_t::m_image_size ) },
            field_t{ k_optional + offsetof( pe_optional_header64_t, m_checksum ),
                     sizeof( pe_optional_header64_t::m_checksum ) },
            field_t{ k_tables + std::to_underlying( e_directory::imports ) * k_table, k_table },
            field_t{ k_tables + std::to_underlying( e_directory::exceptions ) * k_table, k_table },
            field_t{ k_tables + std::to_underlying( e_directory::signature ) * k_table, k_table },
            field_t{ k_tables + std::to_underlying( e_directory::slots ) * k_table, k_table },
        };

        const std::uint64_t begin{ rva.value( ) };
        const auto          sections_end{ at
                                          + k_optional
                                          + nt->m_file.m_optional_header_size
                                          + nt->m_file.m_section_count * sizeof( pe_section_header_t ) };

        return begin + size > sections_end || std::ranges::any_of( k_fields, [ begin, size, at ]( const field_t f ) {
                   return begin < at + f.m_at + f.m_size && at + f.m_at < begin + size;
               } );
    }

    std::vector< std::uint8_t > c_editor::finish( ) && {
        // programs find data appended to their file from its end or behind the last section, so it has to stay last
        const auto appended{ m_added.empty( ) ? std::vector< std::uint8_t >{ } : take_appended( ) };
        const auto appended_at{ m_bytes.size( ) };

        apply_last_size( );

        std::vector< pe_section_header_t > headers{ };

        for ( const auto& s : m_added ) {
            const auto raw{ align_up( m_bytes.size( ), m_file_alignment ) };
            const auto raw_size{ align_up( s.m_bytes.size( ), m_file_alignment ) };

            auto& header{ headers.emplace_back( ) };

            std::ranges::copy( s.m_name, header.m_name );

            header.m_virtual_size    = static_cast< std::uint32_t >( s.m_bytes.size( ) );
            header.m_virtual_address = s.m_rva.value( );
            header.m_raw_size        = static_cast< std::uint32_t >( raw_size );
            header.m_raw_pointer     = static_cast< std::uint32_t >( raw );
            header.m_characteristics = s.m_characteristics;

            m_bytes.resize( raw );
            m_bytes.append_range( s.m_bytes );
            m_bytes.resize( raw + raw_size, padding( s.m_characteristics ) );
        }

        auto  nt{ headers_of( m_file, m_bytes ) };
        auto& directories{ nt.m_optional.m_directories };

        nt.m_optional.m_entry_point = m_entry.value( );

        for ( const auto& [ which, place ] : m_directories )
            directories[ std::to_underlying( which ) ] = { place.m_rva.value( ), place.m_size };

        if ( !m_added.empty( ) ) {
            nt.m_file.m_section_count  = static_cast< std::uint16_t >( nt.m_file.m_section_count + m_added.size( ) );
            nt.m_optional.m_image_size = std::max( nt.m_optional.m_image_size, next_section( ).value( ) );

            if ( constexpr auto k_signature{ std::to_underlying( e_directory::signature ) };
                 m_file.directories( ) > k_signature )
                directories[ k_signature ] = { };

            if ( auto& symbols{ nt.m_file.m_symbol_table }; symbols >= appended_at )
                symbols += static_cast< std::uint32_t >( m_bytes.size( ) - appended_at );
        }

        // the section headers go last: a short optional header leaves the end of nt lying over the section table
        const auto at{ m_file.headers_at( ) };
        std::ignore = binary::write( m_bytes, at, nt );

        for ( auto place{ m_file.section_table_at( ) + sizeof( pe_section_header_t ) * m_file.sections( ).size( ) };
              const auto& header : headers ) {
            std::ignore = binary::write( m_bytes, place, header );

            place += sizeof( header );
        }

        m_bytes.append_range( appended );

        // a file without a checksum gets none: only drivers need one
        if ( nt.m_optional.m_checksum != 0 ) {
            constexpr auto k_field{ offsetof( pe_nt_headers64_t, m_optional )
                                    + offsetof( pe_optional_header64_t, m_checksum ) };

            std::ignore = binary::write( m_bytes, at + k_field, checksum( m_bytes, at + k_field ) );
        }

        return std::move( m_bytes );
    }

} // namespace devmp::binary::pe
