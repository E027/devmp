#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/x64/encoder.hpp"
#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/editor.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"
#include "binary/windows/pe.hpp"
#include "built_image.hpp"
#include "check.hpp"

namespace devmp::tests {

    namespace {

        using binary::c_address;
        using binary::c_rva;

        constexpr std::uint8_t  k_ret{ 0xC3 };
        constexpr std::uint32_t k_function{ 0x20 };

        [[nodiscard]] bytes_t plain_file( ) {
            return file_of( bytes_t( k_function, k_ret ), k_function, { 1, 2, 3 } );
        }

        /// @brief the checksum of @p file, wherever its headers keep it
        [[nodiscard]] std::uint32_t checksum_of( const bytes_t& file ) {
            constexpr std::uint64_t k_field{ 0x18 + 0x40 }; // from the PE signature

            std::uint32_t nt{ };
            std::memcpy( &nt, &file[ 0x3C ], sizeof( nt ) );

            return binary::pe::checksum( file, nt + k_field );
        }

        /// @brief compares with the checksums in the files of the system
        void checksums( ) {
            for ( const auto* const name : { "kernel32.dll", "ntdll.dll", "user32.dll" } ) {
                std::ifstream in{ std::filesystem::path{ R"(C:\Windows\System32)" } / name, std::ios::binary };
                const bytes_t file{ std::istreambuf_iterator< char >{ in }, { } };

                std::ignore = with_headers( file, [ & ]( const auto& nt ) {
                    expect_equal(
                        std::format( "the checksum of {}", name ), std::format( "{:X}", checksum_of( file ) ),
                        std::format( "{:X}", nt.m_optional.m_checksum ) );
                } );
            }

            // an odd length, and a file that has none
            expect_true( "an odd byte is a low one", binary::pe::checksum( bytes_t{ 1, 0, 2 }, 8 ) == 3 + 3 );

            const auto file{ binary::pe::c_file::parse( plain_file( ) ) };

            if ( !file )
                return;

            binary::pe::c_editor edit{ *file, arch::x64::k_int3 };
            expect_true( "a change", edit.fill( c_rva{ k_other }, 1, 9 ).has_value( ) );

            std::ignore = with_headers( std::move( edit ).finish( ), []( const auto& nt ) {
                expect_true( "none stays none", nt.m_optional.m_checksum == 0 );
            } );
        }

        void headers( ) {
            const auto file{ binary::pe::c_file::parse( plain_file( ) ) };
            expect_true( "a small file parses", file.has_value( ) );

            if ( !file )
                return;

            expect_equal( "its sections", std::to_string( file->sections( ).size( ) ), "3" );
            expect_true( "bytes the file holds", file->offset_of( c_rva{ k_other + 1 }, 2 ) == k_other + 1 );
            expect_true( "up to the section's end", file->offset_of( c_rva{ k_other }, k_section_size ) == k_other );
            expect_true( "one byte past it", !file->offset_of( c_rva{ k_other }, k_section_size + 1 ) );
            expect_true( "the headers are in no section", !file->offset_of( c_rva{ }, 1 ) );
            expect_true(
                "the exception table", file->directory( binary::pe::e_directory::exceptions ).m_rva == c_rva{ k_pdata }
                                           && file->directory( binary::pe::e_directory::exceptions ).m_size == 12 );
            expect_true( "no such table", !file->directory( 99 ) );
            expect_true( "a size alone is no table", !binary::pe::directory_t{ .m_size = 8 } );
            expect_true( "nor is a place alone", !binary::pe::directory_t{ .m_rva = c_rva{ 8 } } );

            // a count of tables that ends before the exceptions: what stands there is no table
            const auto fewer{ binary::pe::c_file::parse(
                with_headers( plain_file( ), []( auto& nt ) { nt.m_optional.m_directory_count = 3; } ) ) };
            expect_true(
                "a table past the count is not read",
                fewer && fewer->directories( ) == 3 && !fewer->directory( binary::pe::e_directory::exceptions ) );

            // the last section's bytes end with the file
            auto cut{ plain_file( ) };

            cut.resize( cut.size( ) - 1 );

            const auto shorter{ binary::pe::c_file::parse( cut ) };
            expect_true(
                "a section cut short is not in the file", shorter && !shorter->offset_of( c_rva{ k_other }, 1 ) );
            const auto image{
                shorter ? binary::pe::c_image::map( *shorter ).read_number( c_address{ 0x1'4000'0000 + k_other }, 4 )
                        : std::nullopt };
            expect_true( "but mapped as far as it goes", image == 0x0003'0201 );
        }

        void edits( ) {
            const auto original{ plain_file( ) };
            const auto file{ binary::pe::c_file::parse( original ) };

            if ( !file )
                return;

            expect_true(
                "no change: the same bytes", binary::pe::c_editor{ *file, arch::x64::k_int3 }.finish( ) == original );

            constexpr std::array< std::uint8_t, 2 > k_two{ 0xAA, 0xBB };

            binary::pe::c_editor refused{ *file, arch::x64::k_int3 };
            expect_true( "a write past the section", !refused.write( c_rva{ k_other + k_section_size - 1 }, k_two ) );
            expect_true( "a fill outside every section", !refused.fill( c_rva{ 0x10 }, 4, 0 ) );
            expect_true( "a table without a section for it", !refused.replace_exception_table( { } ) );
            expect_true( "a refused change changes nothing", std::move( refused ).finish( ) == original );

            // signed, which a changed file is not, and with a checksum, which follows and a byte after its sections:
            // the next one starts aligned all the same, and the byte stays the last
            constexpr std::uint8_t k_appended{ 0x5C };
            auto                   longer{ original };

            longer.push_back( k_appended );

            const auto signed_file{ binary::pe::c_file::parse( with_headers( longer, [ & ]( auto& nt ) {
                nt.m_optional.m_section_alignment = 0x1000;
                nt.m_optional.m_file_alignment    = 0x200;
                nt.m_optional.m_checksum          = 0x1234;
                nt.m_file.m_symbol_table          = static_cast< std::uint32_t >( original.size( ) );
                nt.m_optional.m_directories[ 4 ]  = { 0x3000, 8 };
            } ) ) };

            if ( !signed_file )
                return;

            const std::array< binary::pe::function_t, 2 > table{
                { { c_rva{ k_text }, c_rva{ k_text + 8 }, c_rva{ k_pdata } },
                  { c_rva{ 0x4000 }, c_rva{ 0x4003 }, c_rva{ 0x4010 } } } };

            binary::pe::c_editor edit{ *signed_file, arch::x64::k_int3 };
            const auto           next{ edit.next_section( ) };
            const auto           data{
                edit.append_section( ".longname", bytes_t( 0x1001, 7 ), binary::pe::k_read | binary::pe::k_write ) };
            const auto code{
                edit.append_section( ".code", { k_ret, k_ret, k_ret }, binary::pe::k_code | binary::pe::k_execute ) };
            const auto functions{ edit.replace_exception_table( table ) };
            expect_true( "bytes in place", edit.write( c_rva{ k_other }, k_two ).has_value( ) );
            expect_true( "bytes filled", edit.fill( c_rva{ k_other + 0x10 }, 3, 0x11 ).has_value( ) );

            const auto made{ binary::pe::c_file::parse( std::move( edit ).finish( ) ) };

            if ( !made || !data || !code || !functions ) {
                expect_equal( "the changed file parses", made ? "" : made.error( ), "" );
                expect_true( "sections and a table are added", data && code && functions );
                return;
            }

            const auto was{ binary::pe::c_image::map( *signed_file ) };
            const auto may_change{ [ & ]( const std::uint32_t at ) {
                return binary::pe::c_editor::may_change( was.mapped( ), c_rva{ at }, 1 );
            } };
            auto       told{ true };

            for ( std::uint32_t at{ }; at < was.headers( ).size( ); ++at )
                told = told && ( was.mapped( )[ at ] == made->bytes( )[ at ] || may_change( at ) );

            expect_true( "every change of the headers is one that may be", told );
            expect_true( "where they are is none", !may_change( 0x3C ) );
            expect_true(
                "nor is a section's header", !may_change( static_cast< std::uint32_t >( file->section_table_at( ) ) ) );

            const auto  image{ binary::pe::c_image::map( *made ) };
            const auto  read{ [ & ]( const c_rva rva, const std::uint8_t size ) {
                return image.read_number( image.address_of( rva ), size ).value_or( ~0ULL );
            } };
            const auto& last{ made->sections( ).back( ) };
            const auto& first{ made->sections( )[ 3 ] };

            expect_true(
                "aligned in the file", first.m_raw_offset % 0x200 == 0
                                           && last.m_raw_offset % 0x200 == 0
                                           && made->bytes( ).size( ) % 0x200 == 1 );
            expect_true( "what is appended stays so", made->bytes( ).back( ) == k_appended );
            std::ignore = with_headers( made->bytes( ), [ & ]( const auto& nt ) {
                expect_true( "and is found where it is", nt.m_file.m_symbol_table == made->bytes( ).size( ) - 1 );
            } );
            expect_true( "the address known before", *data == next && first.m_rva == next );
            expect_true( "the next one after it", *code == next + 0x2000 );
            expect_equal( "a name of eight characters", first.m_name, ".longnam" );
            expect_true( "what a section is for", first.writable( ) && !first.executable( ) && last.executable( ) );
            expect_true( "their bytes", read( *data + 0x1000, 1 ) == 7 && read( *code, 4 ) == 0xCCC3'C3C3 );
            expect_true(
                "the old sections stay",
                read( c_rva{ k_text }, 1 ) == k_ret && read( c_rva{ k_other }, 4 ) == 0x0003'BBAA );
            expect_true( "filled, no further", read( c_rva{ k_other + 0xF }, 5 ) == 0x1111'1100 );
            expect_true(
                "the table is where the directory points", functions->m_rva == *code + 16 && functions->m_size == 24 );
            expect_true( "and is the image's", image.functions( ) == std::vector( table.begin( ), table.end( ) ) );
            expect_true(
                "the image ends after the last section",
                image.size( ) == made->image_size( ) && last.m_rva + last.m_virtual_size <= c_rva{ image.size( ) } );
            expect_true( "no signature", made->directory( binary::pe::e_directory::signature ).m_size == 0 );
            std::ignore = with_headers( made->bytes( ), [ & ]( const auto& nt ) {
                expect_true(
                    "a checksum of the new contents", nt.m_optional.m_checksum == checksum_of( made->bytes( ) ) );
            } );
        }

        /// @brief a section longer in the file than in memory: the next one follows it without a gap, which the system
        ///        does not load
        void longer_in_file( ) {
            auto file{ plain_file( ) };

            constexpr std::uint32_t k_twice{ 2 * k_section_size };

            file.resize( file.size( ) + k_section_size );

            std::uint32_t nt{ };
            std::memcpy( &nt, &file[ 0x3C ], sizeof( nt ) );

            const auto last{ nt
                             + sizeof( binary::windows::pe_nt_headers64_t )
                             + 2 * sizeof( binary::windows::pe_section_header_t ) };

            put( file,
                 static_cast< std::uint32_t >( last + offsetof( binary::windows::pe_section_header_t, m_raw_size ) ),
                 k_twice );

            const auto parsed{ binary::pe::c_file::parse( file ) };

            expect_true( "a section longer in the file parses", parsed.has_value( ) );

            if ( !parsed )
                return;

            const auto& s{ parsed->sections( ).back( ) };

            expect_true( "and is", s.m_raw_size == k_twice && s.m_virtual_size < k_twice );
            expect_true(
                "the next follows its memory",
                binary::pe::c_editor{ *parsed, arch::x64::k_int3 }.next_section( ).value( )
                    == binary::align_up( ( s.m_rva + s.m_virtual_size ).value( ), k_section_size ) );
        }

        /// @brief a file without directories. its section table begins inside of what a full optional header takes up,
        ///        so the end of the headers must not be written over the new entry
        void short_headers( ) {
            using binary::windows::pe_nt_headers64_t;
            using binary::windows::pe_optional_header64_t;
            using binary::windows::pe_section_header_t;

            constexpr std::uint16_t k_sections{ 2 };
            constexpr std::uint16_t k_optional{ offsetof( pe_optional_header64_t, m_directories ) };

            const auto full{ binary::pe::c_file::parse( plain_file( ) ) };

            if ( !full )
                return;

            auto bytes{ with_headers( full->bytes( ), []( auto& nt ) {
                nt.m_file.m_section_count        = k_sections;
                nt.m_file.m_optional_header_size = k_optional;
                nt.m_optional.m_directory_count  = 0;
                nt.m_optional.m_checksum         = 1; // there is one, so it is made anew
            } ) };

            const auto nt{ bytes.begin( ) + static_cast< std::ptrdiff_t >( full->headers_at( ) ) };

            std::copy_n(
                nt + sizeof( pe_nt_headers64_t ), k_sections * sizeof( pe_section_header_t ),
                nt + offsetof( pe_nt_headers64_t, m_optional ) + k_optional );

            bytes.resize( k_other );

            const auto file{ binary::pe::c_file::parse( std::move( bytes ) ) };

            expect_true( "a file without directories parses", file && file->directories( ) == 0 );

            if ( !file )
                return;

            binary::pe::c_editor edit{ *file, arch::x64::k_int3 };
            const auto           added{ edit.append_section( ".new", { k_ret }, binary::pe::k_code ) };
            const auto           made{ binary::pe::c_file::parse( std::move( edit ).finish( ) ) };

            expect_true( "a section is added to it", added && made && made->sections( ).size( ) == k_sections + 1U );

            if ( !added || !made || made->sections( ).size( ) != k_sections + 1U )
                return;

            expect_equal( "the first one keeps its name", made->sections( ).front( ).m_name, ".text" );

            const auto& last{ made->sections( ).back( ) };

            expect_equal( "the new one has its own", last.m_name, ".new" );
            expect_true( "it is where it was put", last.m_rva == *added && made->offset_of( *added, 1 ).has_value( ) );
        }

        template < class A, class B >
        concept can_add = requires( const A a, const B b ) { a + b; };

        // addresses, distances and numbers are different types
        static_assert( can_add< c_address, c_rva > && can_add< c_address, std::uint64_t > );
        static_assert( !can_add< c_address, c_address > && !can_add< c_rva, c_rva > && !can_add< c_rva, c_address > );
        static_assert(
            !std::is_convertible_v< std::uint32_t, c_rva > && !std::is_convertible_v< c_rva, std::uint32_t > );
        static_assert( !std::is_convertible_v< std::uint64_t, c_address > );
        static_assert( !std::is_constructible_v< c_rva, c_address > && !std::is_constructible_v< c_address, c_rva > );

        /// @brief addresses and RVAs by themselves
        void address_types( ) {
            constexpr std::uint32_t k_max{ std::numeric_limits< std::uint32_t >::max( ) };

            expect_true( "an RVA from a distance", c_rva::from( 0x1234 ) == c_rva{ 0x1234 } );
            expect_true( "the largest", c_rva::from( k_max ) == c_rva{ k_max } );
            expect_true( "one more is not cut to 0", !c_rva::from( std::int64_t{ k_max } + 1 ) );
            expect_true( "before the image there is none", !c_rva::from( -1 ) );
            expect_true( "a distance ahead", c_rva{ 0x30 } - c_rva{ 0x10 } == 0x20 );
            expect_true( "a distance back", c_rva{ 0x10 } - c_rva{ 0x30 } == -0x20 );
            expect_true( "the longest back", c_rva{ } - c_rva{ k_max } == -std::int64_t{ k_max } );
            expect_true( "further on", c_rva{ 0x10 } + 0x20 == c_rva{ 0x30 } );

            // the base's upper half stays, and an RVA is not taken for a negative number
            expect_true(
                "an address", c_address{ 0x1'4000'0000 } + c_rva{ 0x8000'0000 } == c_address{ 0x1'C000'0000 } );
            expect_true( "how far it is", c_address{ 0x2'0000'0010 } - c_address{ 0x10 } == 0x2'0000'0000 );
            expect_true( "before one", c_address{ 0x1'0000'0008 } - 0x10U == c_address{ 0xFFFF'FFF8 } );

            c_address moving{ 0x1'0000'0008 };

            moving -= 0x10;

            expect_true( "moved back", moving == c_address{ 0xFFFF'FFF8 } );

            moving += 0x18;

            expect_true( "and on", moving == c_address{ 0x1'0000'0010 } );

            constexpr c_address k_inside{ 0x7FF0'3000'1FFF };

            expect_true( "the start of its page", k_inside.align_down( 0x1000 ) == c_address{ 0x7FF0'3000'1000 } );
            expect_true(
                "which is its own",
                k_inside.align_down( 0x1000 ).align_down( 0x1000 ) == k_inside.align_down( 0x1000 ) );

            // the bytes of four at the end of a 32-bit space go on past it
            expect_true(
                "every byte's address", std::ranges::equal(
                                            binary::bytes_at( c_address{ 0xFFFF'FFFE }, 4 ),
                                            std::array{ c_address{ 0xFFFF'FFFE }, c_address{ 0xFFFF'FFFF },
                                                        c_address{ 0x1'0000'0000 }, c_address{ 0x1'0000'0001 } } ) );
            expect_true( "none of none", std::ranges::empty( binary::bytes_at( k_inside, 0 ) ) );

            // a table keyed by addresses is walked in the order the numbers would give
            expect_true(
                "hashed as the number",
                std::hash< c_address >{ }( k_inside ) == std::hash< std::uint64_t >{ }( k_inside.value( ) ) );
            expect_equal(
                "as text", std::format( "{:#x} 0x{:X}", c_rva{ 0xAB }, c_address{ 0x1'4000'00AB } ),
                "0xab 0x1400000AB" );
        }

        /// @brief what is an address of the image, what is a distance from its base, and what is neither
        void addresses( ) {
            const auto base_at{ []( const std::uint64_t base ) {
                return binary::pe::c_image::map( *binary::pe::c_file::parse(
                    with_headers( plain_file( ), [ base ]( auto& nt ) { nt.m_optional.m_image_base = base; } ) ) );
            } };

            const auto  image{ base_at( 0x1'4000'0000 ) };
            const auto& text{ image.sections( ).front( ) };
            const auto  first{ image.address_of( text.m_rva ) };

            expect_true( "an address and back", image.rva_of( first ) == text.m_rva );
            expect_true( "the last byte is inside", image.contains( image.base( ) + ( image.size( ) - 1 ) ) );
            expect_true( "one past it is not", !image.contains( image.base( ) + image.size( ) ) );
            expect_true( "nor is one before the base", !image.rva_of( c_address{ image.base( ).value( ) - 1 } ) );
            expect_true( "the section of an address", image.section_of( first ) == &text );

            // the low 32 bits of the distance are an RVA of the section, the distance is not
            constexpr std::uint64_t k_wrapped{ std::uint64_t{ 1 } << 32U };

            expect_true( "an address 4 GiB on is in no section", image.section_of( first + k_wrapped ) == nullptr );
            expect_true( "a range up to the section's end", text.contains( text.m_rva, text.m_virtual_size ) );
            expect_true( "a range past it", !text.contains( text.m_rva + 1, text.m_virtual_size ) );
            expect_true(
                "the section's bytes", image.bytes_of( text ).data( ) == &image.mapped( )[ text.m_rva.value( ) ] );

            expect_true( "a number", image.read_number( first, 2 ) == 0xC3C3 );
            expect_true( "the same by its RVA", image.read< std::uint16_t >( text.m_rva ) == 0xC3C3 );
            expect_true( "a number across the end", !image.read_number( image.base( ) + ( image.size( ) - 1 ), 2 ) );

            // with the image at 0 the end of the last number in the address space is 4 past the image's start
            expect_true(
                "a number at the end of all addresses",
                !base_at( 0 ).read_number( c_address{ ~std::uint64_t{ 3 } }, 8 ) );

            // and with one at the end of them, the first addresses are before it, not 4 KiB into it
            const auto high{ base_at( ~std::uint64_t{ 0xFFF } ) };

            expect_true( "address 8 is not in an image at the end", !high.rva_of( c_address{ 8 } ) );
            expect_true( "nor is it read there", !high.read_number( c_address{ 8 }, 4 ) );
        }

        /// @brief distances in code: from the end of their field, 32 bits, nothing else
        void distances( ) {
            bytes_t code( 16 );

            expect_true( "a target ahead", binary::write_target( code, 4, 0x100 ) );
            expect_true( "it is a distance from the field's end", binary::read< std::int32_t >( code, 4 ) == 0xF8 );
            expect_true( "it reads back", binary::read_target( code, 4 ) == 0x100 );
            expect_true( "a target behind", binary::write_target( code, 4, -9 ) );
            expect_true( "it reads back too", binary::read_target( code, 4 ) == -9 );
            expect_true( "the farthest", binary::write_target( code, 4, std::int64_t{ 0x7FFF'FFFF } + 8 ) );
            expect_true( "one more is too far", !binary::write_target( code, 4, std::int64_t{ 0x8000'0000 } + 8 ) );
            expect_true( "and changes nothing", binary::read_target( code, 4 ) == std::int64_t{ 0x7FFF'FFFF } + 8 );
            expect_true( "a field across the end", !binary::write_target( code, 13, 0 ) );
            expect_true( "nor is it read", !binary::read_target( code, 13 ) );

            expect_true( "three bytes", binary::write_number( code, 0, 0x1122'3344, 3 ) && code[ 3 ] == 0 );
            expect_true( "three bytes back", binary::read_number( code, 0, 3 ) == 0x223344 );
            expect_true( "nine are no number", !binary::read_number( code, 0, 9 ) );
        }

        /// @brief an address may stand at any byte: the relocation's twelve bits are its place in the page
        void address_at_an_odd_place( ) {
            constexpr std::uint32_t k_at{ k_other + 0x123 };
            constexpr std::uint64_t k_address{ 0x1'4000'1000 };
            auto                    bytes{ with_headers( plain_file( ), []( auto& nt ) {
                nt.m_optional.m_dll_characteristics = 0x40;
                nt.m_optional.m_directories[ 5 ]    = { k_other + 0x200, 12 };
            } ) };

            put( bytes, k_at, k_address );
            put( bytes, k_other + 0x200, k_other );
            put( bytes, k_other + 0x204, std::uint32_t{ 12 } );
            put( bytes, k_other + 0x208, static_cast< std::uint16_t >( 10U << 12U | ( k_at - k_other ) ) );

            const auto file{ binary::pe::c_file::parse( bytes ) };
            const auto moved{ file ? binary::pe::c_image::map( *file ).moved_by( 0x10000 ) : std::nullopt };
            expect_true(
                "an address at an odd place",
                moved && moved->read_number( moved->address_of( c_rva{ k_at } ), 8 ) == k_address + 0x10000 );

            if ( !file )
                return;

            binary::pe::c_editor edit{ *file, 0xCC };

            expect_true(
                "its base is another", edit.rebase( c_address{ k_address & ~0xFFFFULL } + 0x10000 ).has_value( ) );

            const auto other{ binary::pe::c_file::parse( std::move( edit ).finish( ) ) };

            expect_true(
                "and so are the headers and the address",
                other
                    && other->base( ) == file->base( ) + 0x10000
                    && binary::read< std::uint64_t >( other->bytes( ), k_at ) == k_address + 0x10000 );

            // the first section has nothing in the file
            constexpr std::size_t k_first_section{ 0x80 + sizeof( binary::windows::pe_nt_headers64_t ) };

            put( bytes, k_other + 0x200, k_text );
            put( bytes, k_first_section + offsetof( binary::windows::pe_section_header_t, m_raw_size ),
                 std::uint32_t{ } );

            const auto empty{ binary::pe::c_file::parse( bytes ) };

            expect_true(
                "an address the file does not hold",
                empty && !binary::pe::c_editor{ *empty, 0xCC }.rebase( c_address{ 0x1'5000'0000 } ) );

            put( bytes, k_other + 0x200, k_section_size * 3 + k_other );

            const auto outside{ binary::pe::c_file::parse( bytes ) };

            expect_true(
                "an address outside the file",
                outside && !binary::pe::c_editor{ *outside, 0xCC }.rebase( c_address{ 0x1'5000'0000 } ) );

            // a protector gives a program linked without relocations a table of its own
            const auto fixed{ binary::pe::c_file::parse(
                with_headers( file->bytes( ), []( auto& nt ) { nt.m_file.m_characteristics |= 1U; } ) ) };

            expect_true( "a program that can be moved", file->may_move( ) && file->has_relocations( ) );
            expect_true(
                "one linked without relocations",
                fixed
                    && !fixed->may_move( )
                    && !binary::pe::c_image::map( *fixed ).may_be_moved( )
                    && !binary::pe::c_editor{ *fixed, 0xCC }.rebase( c_address{ 0x1'5000'0000 } ) );
        }

        /// @brief a table of imports ends where its directory does, also without the empty entry; a name at the end of
        ///        32 bits is outside the image, not at its start
        void imports( ) {
            constexpr std::uint32_t k_dll{ k_other + 0x100 };
            constexpr std::uint32_t k_lookup{ k_other + 0x200 };
            constexpr std::uint32_t k_slots{ k_other + 0x300 };
            constexpr std::uint32_t k_name{ k_other + 0x400 };
            constexpr std::uint32_t k_one{ sizeof( binary::windows::pe_import_descriptor_t ) };

            const auto imported{
                [ & ]( const std::uint32_t size, const std::uint64_t second, const std::string_view name = "one" ) {
                    auto bytes{ with_headers( plain_file( ), [ size ]( auto& nt ) {
                        nt.m_optional.m_directories[ 1 ] = { k_other, size };
                    } ) };

                    for ( const auto at : { k_other, k_other + k_one } )
                        put( bytes, at,
                             binary::windows::pe_import_descriptor_t{ .m_lookup          = k_lookup,
                                                                      .m_time_stamp      = 0,
                                                                      .m_forwarder_chain = 0,
                                                                      .m_name            = k_dll,
                                                                      .m_address_table   = k_slots } );

                    std::ranges::copy( std::string_view{ "a.dll" }, bytes.begin( ) + k_dll );
                    std::ranges::copy( name, bytes.begin( ) + k_name + 2 );

                    put( bytes, k_lookup, std::uint64_t{ k_name } );
                    put( bytes, k_lookup + 8, second );

                    return binary::pe::c_image::map( *binary::pe::c_file::parse( bytes ) ).imports( );
                } };

            const binary::pe::import_t first{ "a.dll", "one", c_rva{ k_slots } };
            const binary::pe::import_t second{ "a.dll", "#7", c_rva{ k_slots + 8 } };
            const std::vector          both{ first, second };

            const auto ordinal{ std::uint64_t{ 1 } << 63U | 7U };

            expect_true( "imports by name and by ordinal", imported( k_one, ordinal ) == both );
            expect_true( "less than one entry more", imported( k_one * 2 - 1, ordinal ) == both );
            expect_true( "two entries", imported( k_one * 2, ordinal ).value_or( both ).size( ) == 4 );

            const std::string long_one( 300, 'a' );
            const auto        of_long{ imported( k_one, ordinal, long_one ) };

            expect_true( "a long name, as those of C++ are", of_long && of_long->front( ).m_name == long_one );
            expect_true( "a name past 32 bits is not at the image's start", !imported( k_one, 0xFFFF'FFFF ) );
        }

        /// @brief a table written by the editor reads like one that a linker has made
        void import_table( ) {
            constexpr std::uint32_t k_slot{ sizeof( std::uint64_t ) };
            constexpr std::uint32_t k_start{ k_text + 1 };

            const auto file{ binary::pe::c_file::parse( plain_file( ) ) };

            if ( !file )
                return;

            binary::pe::c_editor before{ *file, arch::x64::k_int3 };
            const auto           slots{ before.next_section( ) };

            expect_true(
                "a section for the slots",
                before.append_section( ".idata", bytes_t( 8UZ * k_slot ), binary::pe::k_read ).has_value( ) );

            binary::pe::c_editor edit{ *binary::pe::c_file::parse( std::move( before ).finish( ) ), arch::x64::k_int3 };

            expect_true(
                "a section for the table", edit.append_section( ".table", { 1 }, binary::pe::k_read ).has_value( ) );

            // one DLL comes twice, because its slots are not in one row
            const std::vector< binary::pe::import_t > first{ { "a.dll", "one", slots },
                                                             { "a.dll", "#7", slots + k_slot },
                                                             { "b.dll", "two", slots + 2 * k_slot },
                                                             { "a.dll", "three", slots + 4 * k_slot } };
            const std::vector< binary::pe::import_t > more{ { "c.dll", "four", slots + 6 * k_slot } };

            expect_true( "a table", edit.write_imports( first, false ).has_value( ) );

            edit.set_entry( c_rva{ k_start } );

            const auto written{ std::move( edit ).finish( ) };
            const auto once{ binary::pe::c_file::parse( written ) };

            if ( !once ) {
                expect_true( once.error( ), false );
                return;
            }

            const auto image{ binary::pe::c_image::map( *once ) };

            expect_true( "the imports are read back", image.imports( ) == first );
            expect_true( "another entry point", image.entry( ) == c_rva{ k_start } );

            // windows passes over an entry whose first slot is zero
            for ( const auto& i : first )
                expect_true(
                    std::format( "the slot of {} is filled", i.m_name ),
                    image.read< std::uint64_t >( i.m_slot_rva ).value_or( 0 ) != 0 );

            expect_true(
                "a number is no name",
                image.read< std::uint64_t >( slots + k_slot ) == ( std::uint64_t{ 1 } << 63U | 7U ) );

            binary::pe::c_editor again{ *once, arch::x64::k_int3 };

            expect_true( "another section", again.append_section( ".more", { 1 }, binary::pe::k_read ).has_value( ) );
            expect_true( "a longer table", again.write_imports( more, true ).has_value( ) );

            const auto twice{ binary::pe::c_file::parse( std::move( again ).finish( ) ) };
            auto       all{ first };

            all.append_range( more );

            expect_true( "what was there comes first", twice && binary::pe::c_image::map( *twice ).imports( ) == all );
        }

        /// @brief the headers of a file without room for another section become longer, and everything behind them
        ///        moves in the file
        void header_room( ) {
            constexpr std::uint32_t k_headers{ 0x200 }; ///< the table of three sections ends there
            constexpr std::uint32_t k_longer{ 0x400 };
            constexpr std::size_t   k_added{ 7 };
            constexpr std::uint32_t k_symbols{ 0x900 };

            const auto with_room{ []( const bytes_t& bytes ) {
                return binary::pe::with_header_room( *binary::pe::c_file::parse( bytes ), k_added );
            } };

            // as plain_file, the sections right behind the headers
            auto       packed{ plain_file( ) };
            const auto text{ static_cast< std::ptrdiff_t >( k_text ) };

            packed.erase( packed.begin( ) + k_headers, packed.begin( ) + text );

            packed = with_headers( std::move( packed ), []( auto& nt ) {
                nt.m_optional.m_headers_size = k_headers;
                nt.m_file.m_symbol_table     = k_symbols;
            } );

            const auto table{ binary::pe::c_file::parse( plain_file( ) )->section_table_at( ) };

            for ( std::size_t i{ }; i < 3; ++i ) {
                const auto at{ table
                               + i * sizeof( binary::windows::pe_section_header_t )
                               + offsetof( binary::windows::pe_section_header_t, m_raw_pointer ) };

                put( packed, at, binary::read< std::uint32_t >( packed, at ).value_or( 0 ) - ( k_text - k_headers ) );
            }

            const auto before{ binary::pe::c_file::parse( packed ) };

            expect_true( "a file with short headers", before.has_value( ) );

            if ( !before )
                return;

            const auto longer{ with_room( packed ) };

            expect_equal( "room is made", longer ? "" : longer.error( ), "" );

            if ( !longer )
                return;

            expect_true( "in the headers", longer->headers_size( ) == k_longer );
            expect_true( "the file grows by that", longer->bytes( ).size( ) == packed.size( ) + k_longer - k_headers );

            const auto was{ binary::pe::c_image::map( *before ) };
            const auto is{ binary::pe::c_image::map( *longer ) };

            expect_true(
                "the same in memory",
                std::ranges::equal( was.mapped( ).subspan( k_text ), is.mapped( ).subspan( k_text ) ) );
            expect_true( "another section fits", [ & ] {
                binary::pe::c_editor edit{ *longer, arch::x64::k_int3 };

                return edit.append_section( ".new", { 1 }, binary::pe::k_read ).has_value( );
            }( ) );
            const auto headers{
                binary::read< binary::windows::pe_nt_headers64_t >( longer->bytes( ), longer->headers_at( ) ) };

            expect_true(
                "the symbols have moved with it",
                headers && headers->m_file.m_symbol_table == k_symbols + k_longer - k_headers );

            const auto enough{ with_room( plain_file( ) ) };

            expect_true( "one with enough stays as it is", enough && enough->bytes( ) == plain_file( ) );
        }

        /// @brief the last section ends where it is told to, in the file and not in memory
        void shorter_last_section( ) {
            constexpr std::uint32_t k_used{ 0x210 };

            const auto file{ binary::pe::c_file::parse( plain_file( ) ) };

            if ( !file )
                return;

            binary::pe::c_editor edit{ *file, arch::x64::k_int3 };

            edit.shorten_last_section( c_rva{ k_other + k_used } );

            const auto bytes{ std::move( edit ).finish( ) };
            const auto made{ binary::pe::c_file::parse( bytes ) };

            expect_true( "the file ends with it", bytes.size( ) == k_other + 0x400 );
            expect_true(
                "its memory is as large as before", made
                                                        && made->sections( ).back( ).m_raw_size == 0x400
                                                        && made->sections( ).back( ).m_virtual_size == k_section_size );
        }

        /// @brief the headers have room for as many sections as fit in them, and then for none
        void room_in_the_headers( ) {
            const auto file{ binary::pe::c_file::parse( plain_file( ) ) };

            if ( !file )
                return;

            binary::pe::c_editor edit{ *file, arch::x64::k_int3 };
            std::size_t          added{ };

            while ( added < 100 && edit.append_section( ".more", { 1 }, binary::pe::k_read ) )
                ++added;

            const auto room{ ( file->headers_size( ) - file->section_table_at( ) ) / 40 };
            expect_equal( "sections until the headers are full", std::to_string( added + 3 ), std::to_string( room ) );

            const auto made{ binary::pe::c_file::parse( std::move( edit ).finish( ) ) };
            expect_true( "all of them are there", made && made->sections( ).size( ) == room );

            // behind the table there may be the header of a removed section, or anything else
            const auto is_added{ [ & ]( const binary::windows::pe_section_header_t& behind ) {
                auto bytes{ plain_file( ) };

                put( bytes, file->section_table_at( ) + ( file->sections( ).size( ) * sizeof( behind ) ), behind );

                const auto with{ binary::pe::c_file::parse( bytes ) };

                return with
                    && binary::pe::c_editor{ *with, arch::x64::k_int3 }
                           .append_section( ".more", { 1 }, binary::pe::k_read )
                           .has_value( );
            } };

            constexpr binary::windows::pe_section_header_t k_stripped{ .m_name            = { '/', '5', '7' },
                                                                       .m_virtual_size    = 0x2110,
                                                                       .m_virtual_address = 0x146000,
                                                                       .m_raw_size        = 0x2200,
                                                                       .m_raw_pointer     = 0x139400,
                                                                       .m_characteristics = binary::pe::k_initialized
                                                                                          | binary::pe::k_read };

            auto nameless{ k_stripped };
            auto elsewhere{ k_stripped };

            nameless.m_name[ 0 ] = '\0';
            elsewhere.m_virtual_address += 8;

            expect_true( "over the header of a stripped section", is_added( k_stripped ) );
            expect_true( "not over one without a name", !is_added( nameless ) );
            expect_true( "nor over one at no section's place", !is_added( elsewhere ) );
        }

        /// @brief a function exported by its number alone is one all the same; a number that is not used and one passed
        ///        on to another DLL are none
        void exports_by_number( ) {
            using binary::windows::pe_export_directory_t;

            constexpr std::uint32_t k_table{ k_other + 0x100 };
            constexpr std::uint32_t k_functions{ k_table + sizeof( pe_export_directory_t ) };
            constexpr std::uint32_t k_forwarded{ k_functions
                                                 + 0x20 }; // the text of a forwarded export, inside of the directory
            constexpr std::uint32_t k_size{ 0x80 };

            auto bytes{ file_of( { 0xC3 }, 0, { 0xC3 } ) };

            const pe_export_directory_t table{ .m_ordinal_base = 7, .m_function_count = 4, .m_functions = k_functions };
            const std::array            functions{ k_text + 0x10, 0U, k_forwarded, k_text + 0x20 };
            constexpr std::size_t       k_directory{
                0x80 + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories ) };

            put( bytes, k_directory, std::array{ k_table, k_size } );
            put( bytes, k_table, table );
            put( bytes, k_functions, functions );

            const auto image{ binary::pe::c_image::map( *binary::pe::c_file::parse( bytes ) ) };

            const auto exports{ image.exports( ) };

            expect_equal(
                "named by their numbers",
                std::ranges::fold_left(
                    exports, std::string{ },
                    []( const std::string& all, const auto& e ) { return all + e.m_name + ( e.m_rva ? " " : "- " ); } ),
                "#7 #9- #10 " );
            expect_true( "found by number", image.export_rva( "#10" ) == c_rva{ k_text + 0x20 } );
            expect_true( "a number without a function", !image.export_rva( "#8" ) && !image.export_rva( "#6" ) );
            expect_true(
                "exported by number",
                image.exported_functions( ) == std::vector{ c_rva{ k_text + 0x10 }, c_rva{ k_text + 0x20 } } );
        }

        /// @brief of functions that lie in one another the system takes the last to begin at or before an address, and
        ///        looks at no other: behind the inner one there is none
        void functions_in_one_another( ) {
            constexpr std::uint32_t k_length{ 0x100 };
            constexpr std::uint32_t k_entry{ 12 };
            constexpr std::uint32_t k_inner{ k_text + 0x40 };
            constexpr std::uint32_t k_behind{ k_text + 0x60 };

            auto bytes{ file_of( bytes_t( k_length, k_ret ), k_length, { } ) };

            put( bytes, k_pdata + k_entry, std::array{ k_inner, k_behind } );

            const auto file{ binary::pe::c_file::parse( with_headers( std::move( bytes ), []( auto& nt ) {
                nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ].m_size =
                    2 * k_entry;
            } ) ) };

            expect_true( "functions in one another", file.has_value( ) );

            if ( !file )
                return;

            const auto image{ binary::pe::c_image::map( *file ) };
            const auto begin_of{ [ &image ]( const std::uint32_t at ) { return image.function_begin( c_rva{ at } ); } };

            expect_true( "before the inner one", begin_of( k_inner - 1 ) == c_rva{ k_text } );
            expect_true( "in it", begin_of( k_behind - 1 ) == c_rva{ k_inner } );
            expect_true( "behind it", !begin_of( k_behind ) );
            expect_true( "behind both", !begin_of( k_text + k_length ) );
        }

        /// @brief VMProtect lists the first of several exception handlers from a place in the program to its end in the
        ///        section of the VM. its code begins where the one before it ends
        void functions_across_sections( ) {
            const auto listed{ []( const std::uint32_t begin, const std::uint32_t end ) {
                return binary::pe::function_t{ c_rva{ begin }, c_rva{ end }, c_rva{ k_pdata + 0x100 } };
            } };

            const std::array table{
                listed( k_text, k_text + 0x40 ),
                listed( k_text + 0x10, k_other + 0x80 ),
                listed( k_text + 0x20, k_other + 0xC0 ),
                listed( k_text + 0xF00, k_text + k_section_size ), // up to the end of its section
                listed( k_text + 0xF10, k_text + 0xF20 ),
                listed( k_other, k_other + 0x20 ),
                listed( k_other + 0x20, k_other + 0x40 ),
            };

            auto bytes{ file_of( bytes_t( 0x40, k_ret ), 0x40, { } ) };

            put( bytes, k_pdata, table );

            const auto file{ binary::pe::c_file::parse( with_headers( std::move( bytes ), [ & ]( auto& nt ) {
                nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ].m_size =
                    sizeof( table );
            } ) ) };

            expect_true( "functions across sections", file.has_value( ) );

            if ( !file )
                return;

            expect_true(
                "they begin behind the one before",
                binary::pe::c_image::map( *file ).functions( )
                    == std::vector{ table[ 0 ], table[ 3 ], table[ 4 ], table[ 5 ], table[ 6 ],
                                    listed( k_other + 0x40, k_other + 0x80 ),
                                    listed( k_other + 0x80, k_other + 0xC0 ) } );
        }

        [[nodiscard]] std::optional< binary::pe::c_image > image_of( const HMODULE module ) {
            std::wstring path( 0x1000, L'\0' );

            path.resize( GetModuleFileNameW( module, path.data( ), static_cast< DWORD >( path.size( ) ) ) );

            std::ifstream in{ std::filesystem::path{ path }, std::ios::binary };
            const auto    file{ binary::pe::c_file::parse( bytes_t{ std::istreambuf_iterator< char >{ in }, { } } ) };
            return file ? std::optional{ binary::pe::c_image::map( *file ) } : std::nullopt;
        }

        /// @brief every export of system DLL @p dll that is code there: the address the system gives for the name
        void exports_as_loaded( const std::string& dll, const std::size_t least_forwarded ) {
            auto* const module{ GetModuleHandleA( dll.c_str( ) ) };

            const auto  image{ image_of( module ) };
            std::size_t same{ };
            std::size_t forwarded{ };

            expect_true( dll + " parses", image.has_value( ) );

            if ( !image )
                return;

            for ( const auto& [ name, ordinal, rva ] : image->exports( ) ) {
                if ( image->export_rva( name ) != rva )
                    expect_true( name + ": one answer by name and in the list", false );

                if ( !rva ) {
                    ++forwarded;
                    continue;
                }

                const auto address{ [ module ]( const char* const which ) {
                    return reinterpret_cast< std::uintptr_t >( GetProcAddress( module, which ) );
                } };
                const auto at{ reinterpret_cast< std::uintptr_t >( module ) + rva->value( ) };

                if ( address( MAKEINTRESOURCEA( ordinal ) ) == at
                     && ( name.starts_with( '#' ) || address( name.c_str( ) ) == at ) )
                    ++same;
                else
                    expect_true( name + ": the system's address", false );
            }

            expect_true(
                std::format( "exports: {} the same, {} forwarded", same, forwarded ),
                same > 500 && forwarded >= least_forwarded );
            expect_true( "a name that is not there", !image->export_rva( "NotExported" ) );

            const auto  exports{ image->exports( ) };
            const auto& longest{
                std::ranges::max( exports, { }, []( const auto& e ) { return e.m_name.size( ); } ).m_name };
            expect_true(
                "only the beginning of a name", !image->export_rva( longest.substr( 0, longest.size( ) - 1 ) ) );
        }

        /// @brief this program: its imports, its addresses and its functions, as the loader left them in memory
        void this_program_as_loaded( ) {
            auto* const module{ GetModuleHandleW( nullptr ) };

            const auto at{ reinterpret_cast< std::uintptr_t >( module ) };
            const auto image{ image_of( module ) };

            expect_true( "this program parses", image.has_value( ) );

            if ( !image )
                return;

            const auto loaded{ [ at ]( const c_rva rva ) {
                std::uint64_t v{ };
                std::memcpy( &v, reinterpret_cast< const void* >( at + rva.value( ) ), sizeof( v ) );
                return v;
            } };

            const auto imports{ image->imports( ) };
            expect_true( "this program imports functions", imports && imports->size( ) > 20 );

            for ( const auto& i : imports.value_or( std::vector< binary::pe::import_t >{ } ) )
                if ( auto* const dll{ GetModuleHandleA( i.m_dll.c_str( ) ) };
                     i.m_name.starts_with( '#' )
                     || loaded( i.m_slot_rva )
                            != reinterpret_cast< std::uintptr_t >( GetProcAddress( dll, i.m_name.c_str( ) ) ) )
                    expect_true( std::format( "{}!{}: the slot the loader filled", i.m_dll, i.m_name ), false );

            // where it is not writable, an address that is still in the image is as the loader moved it
            const auto  moved{ image->moved_by( at - image->base( ).value( ) ) };
            const auto  fields{ image->relocations( ) };
            std::size_t compared{ };

            for ( const auto rva : fields.value_or( std::vector< c_rva >{ } ) ) {
                const auto* const s{ image->section_at( rva ) };

                const auto now{ loaded( rva ) };

                if ( !moved || s == nullptr || s->writable( ) || now < at || now >= at + image->size( ) )
                    continue;

                ++compared;

                if ( moved->read_number( c_address{ at } + rva, 8 ) != now )
                    expect_true( std::format( "the address at {:#x} as the loader moved it", rva ), false );
            }

            expect_true( std::format( "{} addresses compared", compared ), moved && compared > 50 );

            std::size_t listed{ };

            for ( const auto& f : image->functions( ) ) {
                DWORD64 base{ };

                const auto* const entry{ RtlLookupFunctionEntry( at + f.m_begin.value( ), &base, nullptr ) };

                if ( entry != nullptr
                     && base == at
                     && entry->BeginAddress == f.m_begin.value( )
                     && entry->EndAddress == f.m_end.value( )
                     && entry->UnwindData == f.m_unwind.value( )
                     && image->function_begin( f.last( ) ) == f.m_begin
                     && image->function_begin( f.m_end ) != f.m_begin )
                    ++listed;
                else
                    expect_true( std::format( "the function at {:#x} as the system knows it", f.m_begin ), false );
            }

            expect_true( std::format( "{} functions the system knows", listed ), listed > 100 );
        }

    } // namespace

    static int run( ) {
        checksums( );
        headers( );
        address_types( );
        addresses( );
        distances( );
        edits( );
        longer_in_file( );
        short_headers( );
        room_in_the_headers( );
        imports( );
        import_table( );
        header_room( );
        shorter_last_section( );
        exports_by_number( );
        functions_in_one_another( );
        functions_across_sections( );
        address_at_an_odd_place( );
        exports_as_loaded( "kernel32.dll", 50 );
        exports_as_loaded( "ntdll.dll", 0 ); // its names do not go by ordinals
        this_program_as_loaded( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
