#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <format>
#include <initializer_list>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/x64/encoder.hpp"
#include "binary/pe/editor.hpp"
#include "binary/pe/file.hpp"
#include "binary/windows/pe.hpp"
#include "binary/windows/shared_data.hpp"
#include "built_image.hpp"
#include "check.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/moved_image.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/restored_imports.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/program.hpp"

namespace {

    using namespace devmp;

    using tests::bytes_t;
    using tests::expect_equal;
    using tests::expect_true;

    constexpr std::uint32_t k_code{ 0x1000 };
    constexpr std::uint32_t k_constants{ 0x2000 };
    constexpr std::uint32_t k_protector{ 0x3000 };
    constexpr std::uint32_t k_end{ 0x5000 };

    constexpr std::uint32_t k_other_function{ k_code + 0x200 }; ///< returns at once

    /// the program has an address of its own in here, and a slot that it uses for more than calls
    constexpr std::uint32_t k_number{ k_constants + 0x40 };
    constexpr std::uint32_t k_own_slot{ k_constants + 0x83 }; ///< some linkers do not align them

    // the tables of its thread variables and of a DLL it loads later, each behind one that is almost the same
    constexpr std::uint32_t k_almost_thread_table{ k_constants + 0x100 };
    constexpr std::uint32_t k_thread_table{ k_constants + 0x140 };
    constexpr std::uint32_t k_callbacks{ k_constants + 0x180 };
    constexpr std::uint32_t k_thread_index{ k_constants + 0x1A0 };
    constexpr std::uint32_t k_almost_later_table{ k_constants + 0x200 };
    constexpr std::uint32_t k_later_table{ k_constants + 0x280 };
    constexpr std::uint32_t k_functions{ k_constants + 0x300 };

    // in the section of the protector, behind its loader
    constexpr std::uint32_t k_stubs{ k_protector + 0x400 };
    constexpr std::uint32_t k_slots{ k_protector + 0x800 }; ///< encoded
    constexpr std::uint32_t k_names{ k_protector + 0x900 };
    constexpr std::uint32_t k_table{ k_protector + 0xA00 };
    constexpr std::uint32_t k_copies{ k_protector + 0xC00 }; ///< of the two tables

    /// what the protector adds to the addresses in its own slots
    constexpr std::int32_t k_key{ 0x1234'5678 };

    /// the functions that the program imports, each from kernel32
    constexpr std::array< const char*, 5 > k_hidden{ "GetTickCount", "GetCurrentThreadId", "GetLastError",
                                                     "GetCurrentProcess", "GetCommandLineA" };

    /// @brief writes code to a fixed place of a file whose offsets are its RVAs
    class c_code {
    public:
        c_code( bytes_t& file, const std::uint32_t at ) : m_file{ file }, m_at{ at } {}

        c_code& add( const std::initializer_list< std::uint8_t > bytes ) {
            for ( const auto b : bytes )
                m_file[ m_at++ ] = b;

            return *this;
        }

        /// @brief an instruction that ends with the distance to @p to
        c_code& add_to( const std::initializer_list< std::uint8_t > bytes, const std::uint32_t to ) {
            add( bytes );

            return number( static_cast< std::int32_t >( to - ( m_at + sizeof( std::int32_t ) ) ) );
        }

        c_code& number( const std::int32_t value ) {
            tests::put( m_file, m_at, value );

            m_at += sizeof( value );

            return *this;
        }

        [[nodiscard]] std::uint32_t at( ) const noexcept { return m_at; }

    private:
        bytes_t&      m_file;
        std::uint32_t m_at;
    };

    /// @brief what the program does with the number between its constants
    enum class e_use : std::uint8_t {
        none,
        load,
        store,
        address,
    };

    /// @brief ways in which a file can differ from the usual one
    struct changes_t {
        bool  m_changes_data{ };         ///< the loader writes a number to the constants
        bool  m_is_packed{ };            ///< the file does not have the code of the program
        bool  m_lacks_dll{ };            ///< the one with the imports is nowhere, and the loader gives up
        bool  m_has_writable_imports{ }; ///< the constants are in a writable section for imports
        bool  m_has_tables{ };           ///< the headers name copies of two tables of the program
        bool  m_goes_through{ };         ///< the VM uses the last byte of what replaced a reference
        e_use m_use{ };

        /// where the only function of the exception table ends, 0 for a file without such a table
        std::uint32_t m_function_end{ };
    };

    /// @brief where the program and its loader get their functions from
    [[nodiscard]] constexpr std::string_view dll_of( const changes_t& with ) {
        return with.m_lacks_dll ? "NOWHERE0.dll" : "KERNEL32.dll";
    }

    void write_text( bytes_t& file, const std::uint32_t at, const std::string_view text ) {
        std::memcpy( &file[ at ], text.data( ), text.size( ) );
    }

    /// @brief the headers of a PE32+ file with three sections, which starts in the last one
    void write_headers( bytes_t& file, const changes_t& with ) {
        using namespace binary::windows;

        constexpr std::uint32_t k_nt{ 0x80 };
        constexpr std::uint32_t k_read_only{ 0x4000'0040 };
        constexpr std::uint32_t k_writable{ 0xC000'0040 };
        constexpr std::uint32_t k_run{ 0x6000'0020 };
        constexpr std::uint32_t k_import_directory{ 1 };
        constexpr std::uint32_t k_exception_directory{ 3 };
        constexpr std::uint32_t k_thread_directory{ 9 };
        constexpr std::uint32_t k_later_directory{ 13 };

        tests::put( file, 0, pe_dos_header_t{ .m_magic = k_pe_dos_signature, .m_nt_offset = k_nt } );

        pe_nt_headers64_t nt{ };

        nt.m_signature                    = k_pe_nt_signature;
        nt.m_file.m_machine               = 0x8664;
        nt.m_file.m_section_count         = 3;
        nt.m_file.m_optional_header_size  = sizeof( nt.m_optional );
        nt.m_optional.m_magic             = 0x20B;
        nt.m_optional.m_image_base        = 0x1'4000'0000;
        nt.m_optional.m_image_size        = k_end;
        nt.m_optional.m_headers_size      = 0x400;
        nt.m_optional.m_section_alignment = 0x1000;
        nt.m_optional.m_file_alignment    = 0x200;
        nt.m_optional.m_entry_point       = k_protector;
        nt.m_optional.m_directory_count   = 16;

        nt.m_optional.m_directories[ k_import_directory ] = { .m_virtual_address = k_table,
                                                              .m_size = 2 * sizeof( pe_import_descriptor_t ) };

        if ( with.m_function_end != 0 ) {
            const binary::pe::function_t f{ .m_begin = binary::c_rva{ k_code },
                                            .m_end   = binary::c_rva{ with.m_function_end } };

            nt.m_optional.m_directories[ k_exception_directory ] = { .m_virtual_address = k_functions,
                                                                     .m_size            = sizeof( f ) };

            tests::put( file, k_functions, f );
        }

        if ( with.m_has_tables ) {
            nt.m_optional.m_directories[ k_thread_directory ] = { .m_virtual_address = k_copies,
                                                                  .m_size = sizeof( pe_thread_directory64_t ) };
            nt.m_optional.m_directories[ k_later_directory ]  = { .m_virtual_address = k_copies + 0x80,
                                                                  .m_size = 2 * sizeof( pe_delayed_import_t ) };
        }

        tests::put( file, k_nt, nt );

        struct place_t {
            std::string_view m_name{ };
            std::uint32_t    m_begin{ };
            std::uint32_t    m_end{ };
            std::uint32_t    m_use{ };
        };

        const auto constants{ with.m_has_writable_imports
                                  ? place_t{ ".idata", k_constants, k_protector, k_writable }
                                  : place_t{ ".rdata", k_constants, k_protector, k_read_only } };

        std::size_t to{ k_nt + sizeof( nt ) };

        for ( const auto& [ name, begin, end, use ] : { place_t{ ".text", k_code, k_constants, k_run }, constants,
                                                        place_t{ "vmp0", k_protector, k_end, k_run } } ) {
            const auto          is_there{ !with.m_is_packed || begin != k_code };
            pe_section_header_t header{ .m_virtual_size    = end - begin,
                                        .m_virtual_address = begin,
                                        .m_raw_size        = is_there ? end - begin : 0U,
                                        .m_raw_pointer     = begin,
                                        .m_characteristics = use };

            std::memcpy( header.m_name, name.data( ), name.size( ) );

            tests::put( file, to, header );

            to += sizeof( header );
        }
    }

    /// @brief the two functions that the loader itself gets from Windows
    /// @return the slot of the first one, that of the second follows
    [[nodiscard]] std::uint32_t write_import_table( bytes_t& file, const changes_t& with ) {
        constexpr std::uint32_t k_slots_of_loader{ k_table + 0x40 };
        constexpr std::uint32_t k_lookup{ k_table + 0x60 };
        constexpr std::uint32_t k_module{ k_table + 0x80 };
        constexpr std::uint32_t k_first{ k_table + 0x90 };
        constexpr std::uint32_t k_second{ k_table + 0xB0 };

        tests::put(
            file, k_table,
            binary::windows::pe_import_descriptor_t{ .m_lookup        = k_lookup,
                                                     .m_name          = k_module,
                                                     .m_address_table = k_slots_of_loader } );

        for ( const auto table : { k_slots_of_loader, k_lookup } ) {
            tests::put( file, table, std::uint64_t{ k_first } );
            tests::put( file, table + 8, std::uint64_t{ k_second } );
        }

        write_text( file, k_module, dll_of( with ) );
        write_text( file, k_first + 2, "GetModuleHandleA" );
        write_text( file, k_second + 2, "GetProcAddress" );

        return k_slots_of_loader;
    }

    [[nodiscard]] constexpr std::uint32_t slot( const std::size_t of ) {
        return k_slots + static_cast< std::uint32_t >( of * sizeof( std::uint64_t ) );
    }

    /// @brief the two tables of the program, and the copies in the section of the protector
    void write_tables( bytes_t& file ) {
        using binary::windows::pe_delayed_import_t;
        using binary::windows::pe_thread_directory64_t;

        constexpr std::uint64_t k_base{ 0x1'4000'0000 };
        constexpr std::uint32_t k_copied_callbacks{ k_copies + 0x40 };
        constexpr std::uint64_t k_own_callback{ k_base + k_code + 0x100 };

        pe_thread_directory64_t threads{ .m_begin     = k_base + k_constants,
                                         .m_end       = k_base + k_constants + 0x10,
                                         .m_index     = k_base + k_thread_index,
                                         .m_callbacks = 0 };

        tests::put( file, k_almost_thread_table, threads );

        threads.m_callbacks = k_base + k_callbacks;

        tests::put( file, k_thread_table, threads );
        tests::put( file, k_callbacks, k_own_callback );

        threads.m_callbacks = k_base + k_copied_callbacks;

        // the loader is called before all others
        tests::put( file, k_copies, threads );
        tests::put( file, k_copied_callbacks, k_base + k_protector );
        tests::put( file, k_copied_callbacks + 8, k_own_callback );

        pe_delayed_import_t later{ .m_attributes = 1,
                                   .m_name       = k_constants + 0x10,
                                   .m_handle     = k_constants + 0x20,
                                   .m_slots      = k_constants + 0x30 };

        tests::put( file, k_almost_later_table, later );
        tests::put( file, k_later_table, later );

        later.m_name = k_names;

        tests::put( file, k_copies + 0x80, later );

        later.m_handle += 8;

        tests::put( file, k_almost_later_table + sizeof( later ), later );
    }

    /// @brief a program that VMProtect has hidden the imports of, as far as this matters here
    [[nodiscard]] bytes_t protected_file( const changes_t& with = { } ) {
        constexpr std::uint32_t k_name_size{ 0x20 };

        const std::uint8_t junk{ with.m_goes_through ? arch::x64::k_ret : std::uint8_t{ 0xF1 } };

        bytes_t file( k_end );

        write_headers( file, with );

        const auto windows{ write_import_table( file, with ) };
        const auto name_of_dll{ k_names + static_cast< std::uint32_t >( k_hidden.size( ) ) * k_name_size };

        write_text( file, name_of_dll, dll_of( with ) );

        // the loader: looks every import up and keeps its address, all but the last one encoded
        c_code loader{ file, k_protector };

        loader
            .add( { 0x48, 0x83, 0xEC, 0x28 } )           // sub rsp, 28h
            .add_to( { 0x48, 0x8D, 0x0D }, name_of_dll ) // lea rcx, [name]
            .add_to( { 0xFF, 0x15 }, windows )           // call GetModuleHandleA
            .add( { 0x48, 0x89, 0xC3 } );                // mov rbx, rax

        for ( std::size_t i{ }; i < k_hidden.size( ); ++i ) {
            const auto name{ k_names + static_cast< std::uint32_t >( i ) * k_name_size };
            const auto is_own{ i + 1 == k_hidden.size( ) };

            write_text( file, name, k_hidden[ i ] );

            loader
                .add( { 0x48, 0x89, 0xD9 } )            // mov rcx, rbx
                .add_to( { 0x48, 0x8D, 0x15 }, name )   // lea rdx, [name]
                .add_to( { 0xFF, 0x15 }, windows + 8 ); // call GetProcAddress

            if ( with.m_lacks_dll )
                loader.add( { 0x0F, 0x0B } ); // ud2

            loader
                .add( { 0x48, 0x8D, 0x80 } ) // lea rax, [rax + key]
                .number( is_own ? 0 : k_key )
                .add_to( { 0x48, 0x89, 0x05 }, is_own ? k_own_slot : slot( i ) ); // mov [slot], rax
        }

        if ( with.m_changes_data )
            loader.add_to( { 0x48, 0x89, 0x25 }, k_number ); // mov [number], rsp

        loader.add( { 0x48, 0x83, 0xC4, 0x28 } ).add_to( { 0xE9 }, k_code ); // add rsp, 28h; jmp

        // what is left of a call, a call with a push before it, a load and a jump
        c_code     stubs{ file, k_stubs };
        const auto call{ stubs.at( ) };

        stubs
            .add( { 0x50 } )                           // push rax
            .add_to( { 0x48, 0x8B, 0x05 }, slot( 0 ) ) // mov rax, [slot]
            .add( { 0x48, 0x8D, 0x80 } )               // lea rax, [rax - key]
            .number( -k_key )
            .add( { 0x48, 0xFF, 0x44, 0x24, 0x08 } )  // inc qword ptr [rsp + 8]
            .add( { 0x48, 0x87, 0x04, 0x24, 0xC3 } ); // xchg [rsp], rax; ret

        const auto pushed_call{ stubs.at( ) };

        stubs
            .add( { 0x50, 0x48, 0x8B, 0x44, 0x24, 0x08 } ) // push rax; mov rax, [rsp + 8]
            .add( { 0x48, 0x89, 0x44, 0x24, 0x10 } )       // mov [rsp + 16], rax
            .add_to( { 0x48, 0x8B, 0x05 }, slot( 1 ) )
            .add( { 0x48, 0x8D, 0x80 } )
            .number( -k_key )
            .add( { 0x48, 0x89, 0x44, 0x24, 0x08, 0x58, 0xC3 } ); // mov [rsp + 8], rax; pop rax; ret

        const auto load{ stubs.at( ) };

        stubs
            .add_to( { 0x48, 0x8B, 0x15 }, slot( 2 ) ) // mov rdx, [slot]
            .add( { 0x48, 0x8D, 0x92 } )               // lea rdx, [rdx - key]
            .number( -k_key )
            .add( { 0x48, 0xFF, 0x04, 0x24, 0xC2, 0x08, 0x00 } ); // inc qword ptr [rsp]; ret 8

        const auto jump{ stubs.at( ) };

        stubs.add( { 0x50 } )
            .add_to( { 0x48, 0x8B, 0x05 }, slot( 3 ) )
            .add( { 0x48, 0x8D, 0x80 } )
            .number( -k_key )
            .add( { 0x48, 0x89, 0x44, 0x24, 0x08, 0x58, 0xC3 } );

        c_code program{ file, k_code };

        program
            .add( { 0x48, 0x83, 0xEC, 0x28 } ) // sub rsp, 28h
            .add_to( { 0xE8 }, call )          // call [GetTickCount]
            .add( { junk } )
            .add_to( { 0x51, 0xE8 }, pushed_call ) // call [GetCurrentThreadId], with push rcx for its first byte
            .add_to( { 0x52, 0xE8 }, load )        // mov rdx, [GetLastError], the same with rdx
            .add( { junk } )
            .add_to( { 0x48, 0x8D, 0x0D }, k_own_slot ) // lea rcx, [slot of GetCommandLineA]
            .add( { 0x48, 0x83, 0xC4, 0x28 } )          // add rsp, 28h
            .add_to( { 0xE8 }, jump )                   // jmp [GetCurrentProcess]
            .add( { junk } );

        switch ( with.m_use ) {
            case e_use::load:    program.add_to( { 0x48, 0x8B, 0x05 }, k_number ); break; // mov rax, [number]
            case e_use::store:   program.add_to( { 0x48, 0x89, 0x05 }, k_number ); break; // mov [number], rax
            case e_use::address: program.add_to( { 0x48, 0x8D, 0x05 }, k_number ); break; // lea rax, [number]
            case e_use::none:    break;
        }

        file[ k_other_function ] = arch::x64::k_ret;

        if ( with.m_has_tables )
            write_tables( file );

        return file;
    }

    // where the instructions above are
    constexpr std::uint32_t k_call{ k_code + 4 };
    constexpr std::uint32_t k_pushed_call{ k_call + 6 };
    constexpr std::uint32_t k_load{ k_pushed_call + 6 };
    constexpr std::uint32_t k_jump{ k_load + 7 + 7 + 4 };
    constexpr std::uint32_t k_use{ k_jump + 6 };

    struct restored_t {
        binary::pe::c_file m_was;
        devirt::restored_t m_is;
    };

    [[nodiscard]] std::expected< restored_t, std::string > restore( const bytes_t& bytes ) {
        auto       file{ binary::pe::c_file::parse( bytes ) };
        const auto image{ file ? emulation::c_program::load( *file ) : std::unexpected( file.error( ) ) };

        if ( !image )
            return std::unexpected( image.error( ) );

        expect_true( "it starts in the section of its import table", devirt::hides_imports( *file, *image ) );

        return devirt::restore_imports( *file, *image, { } ).transform( [ & ]( devirt::restored_t&& done ) {
            return restored_t{ *std::move( file ), std::move( done ) };
        } );
    }

    /// @brief the name of the import whose slot the instruction at @p rva names, with its opcode before it
    [[nodiscard]] std::string import_at( const binary::pe::c_image& image, const std::uint32_t rva ) {
        const auto opcode{ image.read< std::uint16_t >( binary::c_rva{ rva } ).value_or( 0 ) };
        const auto has_rex{ ( opcode & 0xFF ) == 0x48 };
        const auto field{ rva + ( has_rex ? 3U : 2U ) };
        const auto distance{ image.read< std::uint32_t >( binary::c_rva{ field } ).value_or( 0 ) };
        const auto place{ binary::c_rva{ field + 4 + distance } };

        for ( const auto& i : image.imports( ).value_or( std::vector< binary::pe::import_t >{ } ) )
            if ( i.m_slot_rva == place )
                return std::format( "{:x} {}", opcode, i.m_name );

        return std::format( "{:x} {:#x}", opcode, place );
    }

    /// @brief the program without its loader, as Windows would start it
    void check_rebuilt( const devirt::restored_t& r ) {
        const auto* const vm{ devirt::vmprotect::identify_vm_section( r.m_image ) };

        const auto out{ devirt::rebuild( r.m_file, r.m_image, { }, vm ) };

        if ( !out ) {
            expect_true( out.error( ), false );
            return;
        }

        expect_true( "nothing enters the section of the protector any more", out->m_vm_wiped );

        const auto file{ binary::pe::c_file::parse( out->m_file ) };

        if ( !file ) {
            expect_true( file.error( ), false );
            return;
        }

        const auto image{ binary::pe::c_image::map( *file ) };

        expect_true( "it starts with its own code", image.entry( ) == binary::c_rva{ k_code } );

        expect_equal( "the call", import_at( image, k_call ), "15ff GetTickCount" );
        expect_equal( "the call with a push before it", import_at( image, k_pushed_call ), "15ff GetCurrentThreadId" );
        expect_equal( "the load", import_at( image, k_load ), "8b48 GetLastError" );
        expect_equal( "the jump", import_at( image, k_jump ), "25ff GetCurrentProcess" );

        const auto imports{ image.imports( ) };

        expect_true( "it imports what it uses and nothing else", imports && imports->size( ) == k_hidden.size( ) );
        expect_true(
            "the slot that it has in its constants is still there",
            imports
                && std::ranges::contains(
                    *imports,
                    binary::pe::import_t{ "KERNEL32.dll", "GetCommandLineA", binary::c_rva{ k_own_slot } } ) );

        const auto left{ image.mapped( ).subspan( k_protector, k_end - k_protector ) };

        expect_true( "the loader is gone", std::ranges::count( left, left.front( ) ) == std::ssize( left ) );
    }

    void check_elsewhere( const emulation::c_program& image ) {
        expect_true(
            "the process is there as the loader has left it",
            std::ranges::contains(
                image.process_memory( ), emulation::layout::k_teb, &emulation::process_region_t::m_address ) );

        const auto there{ image.elsewhere( devirt::judge::k_moved_by ) };

        expect_true( "the loader has run on another computer too", there && there->loader( ) != nullptr );

        if ( !there || there->loader( ) == nullptr )
            return;

        expect_true(
            "its processor is another one",
            there->loader( )->m_computer.m_processor != image.loader( )->m_computer.m_processor );
        expect_true(
            "the slots have the same imports there",
            there->imports( ).size( ) == image.imports( ).size( )
                && there->import_in( binary::c_rva{ k_own_slot } ) != nullptr );
    }

    /// @brief every function of a loaded DLL has a slot that new code can use. those that the program does not use are
    ///        empty until then
    void check_slots( const devirt::restored_t& r ) {
        const auto& image{ r.m_image };
        const auto  slot_of{ [ &image ]( const std::string_view name ) {
            const auto i{ std::ranges::find( image.imports( ), name, &emulation::import_t::m_name ) };

            return i != image.imports( ).end( ) ? i->m_slot_rva : binary::c_rva{ };
        } };

        const auto used{ slot_of( k_hidden.front( ) ) };
        const auto unused{ slot_of( "Sleep" ) };

        expect_true( "a slot in use is filled", image.import_in( used ) != nullptr );
        expect_true(
            "one that is not is empty", image.read< std::uint64_t >( unused ) == 0 && !image.import_in( unused ) );
        expect_true( "it is known what it is for", image.import_for( unused ) && !image.import_for( unused + 1 ) );

        // call [ slot of Sleep ]; ret
        constexpr std::size_t k_field{ 2 };

        devirt::replacement_t calls{ .m_rva = binary::c_rva{ k_other_function } };
        auto&                 code{ calls.m_code };

        code.m_bytes      = { 0xFF, 0x15, 0, 0, 0, 0, arch::x64::k_ret };
        code.m_code_size  = code.m_bytes.size( );
        code.m_references = { { std::string{ devirt::codegen::k_image }, k_field } };

        tests::put( code.m_bytes, k_field, static_cast< std::int32_t >( unused.value( ) ) );

        const auto out{ devirt::rebuild( r.m_file, image, { &calls, 1 }, nullptr ) };
        const auto file{ out ? binary::pe::c_file::parse( out->m_file ) : std::unexpected( out.error( ) ) };
        const auto after{ file ? image.reloaded( *file ) : std::unexpected( file.error( ) ) };

        expect_equal( "the file with a new call", after ? "" : after.error( ), "" );

        if ( after )
            expect_true(
                "its slot is filled then",
                after->import_in( unused ) != nullptr && after->import_in( used ) != nullptr );
    }

    /// @brief what windows sets is no input, whichever of its bytes is read
    void check_set_by_system( const emulation::c_program& image ) {
        const auto slot{ image.address_of( binary::c_rva{ k_own_slot } ) };

        expect_true( "a slot", image.is_set_by_system( slot, 8 ) );
        expect_true(
            "its first byte and its last one",
            image.is_set_by_system( slot, 1 ) && image.is_set_by_system( slot + 7, 1 ) );
        expect_true( "a word that reaches into it", image.is_set_by_system( slot - 7, 8 ) );
        expect_true(
            "the bytes around it", !image.is_set_by_system( slot - 1, 1 ) && !image.is_set_by_system( slot + 8, 1 ) );
    }

    /// @brief a file whose loader went together with the VM is compared on the same inputs as one that has it
    void check_without_loader( const devirt::restored_t& r ) {
        const auto* const vm{ devirt::vmprotect::identify_vm_section( r.m_image ) };

        const auto out{ devirt::rebuild( r.m_file, r.m_image, { }, vm ) };
        const auto after{ out ? r.m_image.reloaded( out->m_file ) : std::unexpected( out.error( ) ) };
        const auto places{ []( const emulation::c_program& image ) {
            return image.process_memory( )
                 | std::views::transform( &emulation::process_region_t::m_address )
                 | std::ranges::to< std::vector >( );
        } };

        expect_true( "the loader has left something outside the image", !places( r.m_image ).empty( ) );
        expect_true( "the file starts without it", after && after->loader( ) == nullptr );
        expect_true( "that memory is still there", after && places( *after ) == places( r.m_image ) );
    }

    /// @brief the VM calls functions through the last byte of what the protector has put in place of a reference. it is
    ///        run with that, and everything else sees the reference
    void check_gone_through( ) {
        const auto done{ restore( protected_file( { .m_goes_through = true } ) ) };

        if ( !done ) {
            expect_true( done.error( ), false );
            return;
        }

        const auto& image{ done->m_is.m_image };
        const auto  first{
            []( const std::span< const std::uint8_t > memory, const std::uint32_t at ) { return memory[ at ]; } };

        expect_equal( "those with a ret at the end", std::to_string( image.hidden_references( ).size( ) ), "3" );
        expect_true( "the call is there to read", first( image.mapped( ), k_call ) == 0xFF );
        expect_true( "and what the protector has put there to run", first( image.running( ), k_call ) == 0xE8 );
        expect_true( "the code from its beginning", image.code_at( binary::c_rva{ k_call } ).front( ) == 0xFF );
        expect_true( "from its last byte", image.code_at( binary::c_rva{ k_call + 5 } ).front( ) == arch::x64::k_ret );
        expect_true(
            "what follows is not part of it", image.hidden_reference_at( binary::c_rva{ k_call + 6 } ) == nullptr );

        const auto first_kept{ [ & ]( const binary::pe::section_t* const vm ) -> std::uint8_t {
            const auto out{ devirt::rebuild( done->m_is.m_file, image, { }, vm ) };

            return out ? out->m_file[ k_call ] : std::uint8_t{ };
        } };

        check_without_loader( done->m_is );

        expect_true( "it stays as long as the VM does", first_kept( nullptr ) == 0xE8 );
        expect_true( "and goes with it", first_kept( devirt::vmprotect::identify_vm_section( image ) ) == 0xFF );

        // the jump to the new code of this function ends in the first byte of the call
        constexpr std::uint32_t k_jump_size{ 5 };

        const auto loaded{ [ & ]( const bytes_t& file ) {
            auto out{ image.reloaded( file ) };

            expect_equal( "the changed file loads", out ? "" : out.error( ), "" );
            expect_true( "the VM gets through the calls in it", out && first( out->running( ), k_jump ) == 0xE8 );
            expect_true(
                "and through the one that is half gone",
                out && first( out->running( ), k_call + 5 ) == arch::x64::k_ret );

            return out;
        } };

        const devirt::replacement_t f{ .m_rva  = binary::c_rva{ k_code },
                                       .m_code = { .m_bytes = { arch::x64::k_ret }, .m_code_size = 1 } };
        const auto                  rebuilt{ devirt::rebuild( done->m_is.m_file, image, { &f, 1 }, nullptr ) };
        const auto                  with_code{ loaded( rebuilt ? rebuilt->m_file : bytes_t{ } ) };

        if ( with_code ) {
            const auto distance{ binary::read< std::int32_t >( with_code->running( ), k_code + 1 ).value_or( 0 ) };

            expect_true(
                "the jump to the new code runs",
                binary::c_rva{ k_code + k_jump_size } + static_cast< std::uint32_t >( distance )
                    == with_code->sections( ).back( ).m_rva );
        }

        binary::pe::c_editor edit{ done->m_is.m_file, arch::x64::k_int3 };

        expect_true(
            "a byte of the call is written", edit.fill( binary::c_rva{ k_call }, 1, arch::x64::k_int3 ).has_value( ) );

        const auto with_byte{ loaded( std::move( edit ).finish( ) ) };

        expect_true( "and runs", with_byte && first( with_byte->running( ), k_call ) == arch::x64::k_int3 );
    }

    /// @brief the functions that enter the VM, and where, in a file whose VM goes through its calls of imports
    [[nodiscard]] std::string found_in( const bytes_t& file ) {
        const auto done{ restore( file ) };

        if ( !done )
            return done.error( );

        std::string out{ };

        for ( const auto& f :
              devirt::vmprotect::discover_vm_functions( done->m_is.m_image, devirt::vmprotect::k_markers, 1000, 1 ) )
            out += std::format( "{:#x} at {:#x} ", f.m_head_rva, f.m_vm_rva );

        return out;
    }

    /// @brief a call of an import goes through the section of the VM, but the function that makes it is an ordinary one
    void check_found( ) {
        constexpr std::uint32_t k_vm_code{ k_stubs - 0x20 };

        auto file{ protected_file( { .m_goes_through = true, .m_function_end = k_use } ) };

        expect_equal( "a function that only calls imports", found_in( file ), "" );

        // the protector also puts pieces of its own into the emptied bodies of functions
        constexpr std::uint32_t k_piece{ k_code + 0x400 };
        constexpr std::uint32_t k_detour{ k_stubs - 0x40 };

        auto with_detour{ protected_file( { .m_goes_through = true, .m_function_end = k_piece + 8 } ) };

        c_code{ with_detour, k_call }.add_to( { 0xE8 }, k_detour );
        c_code{ with_detour, k_detour }.add_to( { 0xE9 }, k_piece );
        c_code{ with_detour, k_piece }.add_to( { 0xE9 }, k_stubs );

        expect_equal( "even if the call leaves the section in between", found_in( with_detour ), "" );

        c_code{ file, k_vm_code }.add( { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret
        c_code{ file, k_pushed_call }.add_to( { 0xE9 }, k_vm_code );

        expect_equal( "one that enters the VM after such a call", found_in( file ), "0x1000 at 0x33e0 " );

        // the call of the import is now in a function that this one calls
        constexpr std::uint32_t k_helper{ k_other_function + 1 };

        c_code{ file, k_helper }
            .add( { 0x48, 0x83, 0xEC, 0x28 } )
            .add_to( { 0xE8 }, k_stubs )
            .add( { arch::x64::k_ret, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );
        c_code{ file, k_call }.add_to( { 0xE8 }, k_helper ).add_to( { 0xE9 }, k_vm_code );

        expect_equal( "one that calls such a function before", found_in( file ), "0x1000 at 0x33e0 " );

        const auto jump{ binary::read< std::int32_t >( file, k_jump + 1 ).value_or( 0 ) + k_jump + 5 };

        c_code{ file, k_helper }.add_to( { 0xE8 }, jump ).add( { arch::x64::k_ret } );

        expect_equal( "one that calls an import by way of a jump before", found_in( file ), "0x1000 at 0x33e0 " );
    }

    /// @brief the loader goes, so the headers have to name the program's own tables again
    void check_tables( ) {
        const auto done{ restore( protected_file( { .m_has_tables = true } ) ) };

        if ( !done ) {
            expect_true( done.error( ), false );
            return;
        }

        const auto& r{ done->m_is };
        const auto  out{
            devirt::rebuild( r.m_file, r.m_image, { }, devirt::vmprotect::identify_vm_section( r.m_image ) ) };
        const auto file{ out ? binary::pe::c_file::parse( out->m_file ) : std::unexpected( out.error( ) ) };

        if ( !file ) {
            expect_true( file.error( ), false );
            return;
        }

        const auto names{ [ & ]( const binary::pe::e_directory which ) {
            const auto table{ file->directory( which ) };

            return std::format( "{:#x}, {} bytes", table.m_rva, table.m_size );
        } };

        expect_equal(
            "thread variables", names( binary::pe::e_directory::tls ),
            std::format( "{:#x}, 40 bytes", k_thread_table ) );
        expect_equal(
            "a DLL that is loaded later", names( binary::pe::e_directory::delayed_imports ),
            std::format( "{:#x}, 64 bytes", k_later_table ) );
    }

    /// @brief a run is given other contents for the page that windows shares with the program. the program did not
    ///        change that
    void check_shared_page( const emulation::c_program& image ) {
        constexpr std::uint64_t k_ticks{ 0x320 };

        emulation::c_emulator        emulator{ image, emulation::e_call_mode::oracle };
        devirt::recovery::scenario_t given{ };

        given.m_variables[ binary::windows::k_shared_data + k_ticks ] = 0x77;

        const auto run{ devirt::recovery::run_with( emulator, { }, binary::c_rva{ k_other_function }, given, 100 ) };

        expect_equal( "it runs with another time", run.m_error, "" );
        expect_true( "it has changed nothing", run.m_result.m_disturbed.m_process.empty( ) );
    }

    /// @brief what a function inside the VM reads from the section of the imports may be bytecode
    void check_writable_imports( ) {
        constexpr auto k_are_constant{ []( const e_use use, const std::uint32_t function_end = 0 ) {
            const auto done{ restore(
                protected_file( { .m_has_writable_imports = true, .m_use = use, .m_function_end = function_end } ) ) };

            if ( !done )
                return false;

            const auto& image{ done->m_is.m_image };
            const auto  there{ image.elsewhere( devirt::judge::k_moved_by ) };
            const auto  is_constant{ !image.section_at( binary::c_rva{ k_number } )->writable( ) };

            expect_true(
                "it is the same on another computer",
                there && there->section_at( binary::c_rva{ k_number } )->writable( ) != is_constant );

            return is_constant;
        } };

        expect_true( "nobody writes to the section of the imports", k_are_constant( e_use::none ) );
        expect_true( "a program that only reads there", k_are_constant( e_use::load ) );
        expect_true( "a program that writes there has a variable in it", !k_are_constant( e_use::store ) );
        expect_true( "so may one that takes an address there", !k_are_constant( e_use::address ) );
        expect_true( "a function that writes there", !k_are_constant( e_use::store, k_use + 7 ) );
        expect_true( "bytes behind it that only look so", k_are_constant( e_use::store, k_use ) );
    }

    /// @brief a file that starts with its own code, and has its import table in the same section if it was linked so
    void check_ordinary( ) {
        const auto bytes{ tests::with_headers( tests::file_of( { 0xC3 }, 1, { 0xC3 } ), []( auto& nt ) {
            nt.m_optional.m_directories[ 1 ] = { k_code + 0x100, sizeof( binary::windows::pe_import_descriptor_t ) };
        } ) };

        const auto file{ binary::pe::c_file::parse( bytes ) };
        const auto image{ file ? emulation::c_program::load( *file ) : std::unexpected( file.error( ) ) };

        expect_true( "an ordinary file hides nothing", image && !devirt::hides_imports( *file, *image ) );
    }

} // namespace

int main( ) {
    const auto usual{ restore( protected_file( ) ) };

    if ( !usual ) {
        expect_true( usual.error( ), false );
        return tests::summary( );
    }

    expect_true( "every use of an import is found", usual->m_is.m_references == 4 );
    expect_true( "the new file still starts with the loader", usual->m_is.m_image.entry( ) == usual->m_was.entry( ) );
    expect_true( "it is known what the loader does", usual->m_is.m_image.loader( ) != nullptr );
    expect_true( "the VM goes through none of them", usual->m_is.m_image.hidden_references( ).empty( ) );

    check_rebuilt( usual->m_is );
    check_elsewhere( usual->m_is.m_image );
    check_slots( usual->m_is );
    check_set_by_system( usual->m_is.m_image );
    check_shared_page( usual->m_is.m_image );
    check_gone_through( );
    check_tables( );
    check_writable_imports( );
    check_found( );

    const auto changed{ restore( protected_file( { .m_changes_data = true } ) ) };

    const auto packed{ restore( protected_file( { .m_is_packed = true } ) ) };

    const auto lacking{ restore( protected_file( { .m_lacks_dll = true } ) ) };
    const auto why{ lacking ? "restored" : lacking.error( ) };

    expect_equal(
        "a loader that changes data", changed ? "restored" : changed.error( ), "its loader changes .rdata at 0x2040" );
    expect_equal( "a packed file", packed ? "restored" : packed.error( ), "it is packed, and devmp does not unpack" );
    expect_equal(
        "a file without its DLL", why.substr( 0, why.find( ';' ) ),
        "its loader does not get to the program: nowhere0.dll is neither next to the program nor in Windows" );

    check_ordinary( );

    return tests::summary( );
}
