#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/pe/file.hpp"
#include "binary/windows/pe.hpp"
#include "built_image.hpp"
#include "check.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/program.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    inline constexpr std::uint32_t     k_data{ 0x2000 };    ///< the program's variables
    inline constexpr std::uint32_t     k_pointer{ 0x2100 }; ///< one that holds the address of the first
    inline constexpr std::uint32_t     k_imports{ 0x3000 }; ///< the import directory
    inline constexpr std::uint32_t     k_slots{ 0x3100 };   ///< MulDiv, Sleep, GetTickCount
    inline constexpr std::uint32_t     k_names{ 0x3200 };   ///< of the library and, each 20h further, of those three
    inline constexpr std::uint32_t     k_table{ 0x4000 };   ///< the exception table
    inline constexpr std::uint32_t     k_vm_code{ 0x5000 }; ///< the protector's code
    inline constexpr std::uint32_t     k_vm{ 0x6000 };      ///< a writable section of the protector, behind its code
    inline constexpr binary::c_address k_base{ 0x1'4000'0000 };
    inline constexpr std::uint32_t     k_other_function{ k_text + 0x800 };

    /// @brief a program with @p text, variables counting up from 1 (4 bytes each), a pointer to the first and three
    ///        imported functions
    [[nodiscard]] inline bytes_t program( const bytes_t& text ) {
        using namespace binary::windows;

        constexpr std::int32_t k_nt{ 0x80 };
        bytes_t                out( k_vm + k_section_size );
        pe_dos_header_t        dos{ };

        dos.m_magic     = k_pe_dos_signature;
        dos.m_nt_offset = k_nt;

        put( out, 0, dos );

        pe_nt_headers64_t nt{ };

        nt.m_signature                    = k_pe_nt_signature;
        nt.m_file.m_machine               = 0x8664;
        nt.m_file.m_section_count         = 6;
        nt.m_file.m_optional_header_size  = sizeof( nt.m_optional );
        nt.m_optional.m_magic             = 0x20B;
        nt.m_optional.m_image_base        = k_base.value( );
        nt.m_optional.m_image_size        = static_cast< std::uint32_t >( out.size( ) );
        nt.m_optional.m_section_alignment = k_section_size;
        nt.m_optional.m_file_alignment    = 0x200;
        nt.m_optional.m_headers_size      = 0x400;
        nt.m_optional.m_entry_point       = k_text;
        nt.m_optional.m_directory_count   = 16;

        nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::imports ) ]    = { k_imports, 40 };
        nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ] = { k_table, 12 };

        constexpr std::uint32_t k_relocations{ k_table + 0x200 };
        constexpr std::uint16_t k_may_move{ 0x40 };

        nt.m_optional.m_directories[ 5 ]    = { k_relocations, 12 };
        nt.m_optional.m_dll_characteristics = k_may_move;

        put( out, k_nt, nt );

        const auto section{ [ & ]( const std::size_t index, const char* name, const std::uint32_t characteristics ) {
            pe_section_header_t header{ };
            std::memcpy( header.m_name, name, std::strlen( name ) );

            header.m_virtual_address = static_cast< std::uint32_t >( k_text + index * k_section_size );
            header.m_virtual_size    = k_section_size;
            header.m_raw_pointer     = header.m_virtual_address;
            header.m_raw_size        = k_section_size;
            header.m_characteristics = characteristics;

            put( out, k_nt + sizeof( nt ) + index * sizeof( header ), header );
        } };

        section( 0, ".text", 0x6000'0020 );
        section( 1, ".data", 0xC000'0040 );
        section( 2, ".rdata", 0x4000'0040 );
        section( 3, ".pdata", 0x4000'0040 );
        section( 4, ".vm0", 0x6000'0020 );
        section( 5, ".vm1", 0xC000'0040 );

        std::ranges::copy( text, out.begin( ) + k_text );
        put( out, k_other_function, std::uint8_t{ 0xC3 } );

        for ( const auto at : { k_data, k_vm } )
            for ( std::uint32_t i{ }; i < 16; ++i )
                put( out, at + 4 * i, i + 1 );

        // the import directory: one descriptor, its slots serving as the lookup table too
        put( out, k_imports + 12, k_names );
        put( out, k_imports + 16, k_slots );
        put( out, k_slots, std::uint64_t{ k_names + 0x20 } );
        put( out, k_slots + 8, std::uint64_t{ k_names + 0x40 } );
        put( out, k_slots + 16, std::uint64_t{ k_names + 0x60 } );
        std::ranges::copy( std::string_view{ "KERNEL32.dll" }, out.begin( ) + k_names );
        std::ranges::copy( std::string_view{ "MulDiv" }, out.begin( ) + k_names + 0x22 );
        std::ranges::copy( std::string_view{ "Sleep" }, out.begin( ) + k_names + 0x42 );
        std::ranges::copy( std::string_view{ "GetTickCount" }, out.begin( ) + k_names + 0x62 );

        put( out, k_table, k_other_function );
        put( out, k_table + 4, k_other_function + 1 );
        put( out, k_table + 8, k_table + 0x100 );
        put( out, k_table + 0x100, std::uint32_t{ 1 } );

        // the pointer and its relocation: the page, the block's size, the entry
        put( out, k_pointer, k_base + k_data );
        put( out, k_relocations, k_data );
        put( out, k_relocations + 4, std::uint32_t{ 12 } );
        put( out, k_relocations + 8, static_cast< std::uint16_t >( 10U << 12U | ( k_pointer - k_data ) ) );

        return out;
    }

    inline constexpr std::uint32_t k_caller{ k_text + 0x700 };

    /// @brief the program with @p code as its function, called at k_caller, @p after behind the call: by default the
    ///        caller takes rax
    [[nodiscard]] inline bytes_t called( const bytes_t& code, const bytes_t& after = { 0x8B, 0xD0, 0xC3 } ) {
        auto out{ program( code ) };

        put( out, k_caller, std::uint8_t{ 0xE8 } );
        put( out, k_caller + 1, k_text - ( k_caller + 5 ) );
        std::ranges::copy( after, out.begin( ) + k_caller + 5 );

        return out;
    }

    /// @brief @p file with @p name for the second function it imports
    [[nodiscard]] inline bytes_t with_second_import( bytes_t file, const std::string_view name ) {
        const auto at{ file.begin( ) + k_names + 0x42 };

        std::ranges::fill_n( at, 0x1E, std::uint8_t{ } );
        std::ranges::copy( name, at );

        return file;
    }

    /// @brief the exception table of @p file has @p functions, by address, each with where it ends
    inline void list_functions(
        bytes_t& file, const std::vector< std::pair< std::uint32_t, std::uint32_t > >& functions ) {
        constexpr std::uint32_t k_entry{ 12 };

        for ( auto at{ k_table }; const auto& [ begin, end ] : functions ) {
            put( file, at, std::array{ begin, end, k_table + 0x100 } );

            at += k_entry;
        }

        file = with_headers( std::move( file ), [ size = k_entry * functions.size( ) ]( auto& nt ) {
            nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ].m_size =
                static_cast< std::uint32_t >( size );
        } );
    }

    /// @brief @p file with its function in the protector's section, and the program's own code in the one at k_vm_code:
    ///        calls from the first to the second are calls out of the VM
    [[nodiscard]] inline bytes_t in_protector( bytes_t file ) {
        const auto name{ [ & ]( const std::size_t section, const std::string_view text ) {
            constexpr std::size_t k_first{ 0x80 + sizeof( binary::windows::pe_nt_headers64_t ) };

            auto header{
                file.begin( )
                + static_cast< std::ptrdiff_t >( k_first + section * sizeof( binary::windows::pe_section_header_t ) ) };

            std::ranges::copy( text, std::ranges::fill_n( header, 8, std::uint8_t{ } ) - 8 );
        } };

        name( 0, ".vmp0" );
        name( 4, ".text" );

        return file;
    }

    /// @brief the bytes of an instruction whose last field is the distance to @p rva, at @p code's end
    inline void to( bytes_t& code, const std::initializer_list< std::uint8_t > instruction, const std::uint32_t rva ) {
        code.insert( code.end( ), instruction );
        code.resize( code.size( ) + 4 );

        put( code, code.size( ) - 4, rva - ( k_text + static_cast< std::uint32_t >( code.size( ) ) ) );
    }

    inline void plain( bytes_t& code, const std::initializer_list< std::uint8_t > instructions ) {
        code.insert( code.end( ), instructions );
    }

    inline constexpr std::uint32_t k_pair{ k_vm_code + 0x100 }; ///< the function that gives two results

    /// @brief the program with @p code as its virtual function, @p after behind the call of it, and at k_pair one of
    ///        the program's own: rax = rcx + 1, rdx = rcx + 5. @p is_read: a caller reads the second
    [[nodiscard]] inline bytes_t beside_a_pair(
        const bytes_t& code, const bytes_t& after = { 0x8B, 0xD0, 0xC3 }, const bool is_read = true ) {
        constexpr std::uint32_t k_reader{ k_vm_code + 0x200 };
        constexpr std::uint32_t k_other_caller{ k_vm_code + 0x300 };

        auto       file{ in_protector( called( code ) ) };
        const auto call{ [ &file ]( const std::uint32_t at, const std::uint32_t function, const bytes_t& then ) {
            put( file, at, std::uint8_t{ 0xE8 } );
            put( file, at + 1, function - ( at + 5 ) );
            std::ranges::copy( then, file.begin( ) + at + 5 );
        } };

        // lea rax, [ rcx + 1 ]; lea rdx, [ rcx + 5 ]; ret
        std::ranges::copy( bytes_t{ 0x48, 0x8D, 0x41, 0x01, 0x48, 0x8D, 0x51, 0x05, 0xC3 }, file.begin( ) + k_pair );

        call( k_other_caller, k_text, after );

        if ( is_read )
            call( k_reader, k_pair, { 0x48, 0x8B, 0xCA, 0xC3 } ); // mov rcx, rdx; ret

        return file;
    }

    /// @brief @p file, which is in_protector, as of a compiler that gives second results: some functions of the
    ///        program's own have one, and a caller each that reads it
    [[nodiscard]] inline bytes_t among_pairs( bytes_t file ) {
        constexpr std::uint32_t k_first{ k_vm_code + 0x400 };
        constexpr std::uint32_t k_step{ 0x20 };
        constexpr std::uint32_t k_many{ 6 };

        const bytes_t gives{ 0x48, 0x8D, 0x51, 0x05, 0xC3 }; // lea rdx, [ rcx + 5 ]; ret
        const bytes_t reads{ 0x48, 0x8B, 0xCA, 0xC3 };       // mov rcx, rdx; ret
        std::vector< std::pair< std::uint32_t, std::uint32_t > > listed{ };

        for ( auto function{ k_first }; function < k_first + k_many * k_step; function += k_step ) {
            const auto caller{ function + k_step / 2 };
            const auto behind{ caller + 5 };

            std::ranges::copy( gives, file.begin( ) + function );
            put( file, caller, std::uint8_t{ 0xE8 } );
            put( file, caller + 1, function - behind );
            std::ranges::copy( reads, file.begin( ) + behind );

            listed.emplace_back( function, function + static_cast< std::uint32_t >( gives.size( ) ) );
            listed.emplace_back( caller, behind + static_cast< std::uint32_t >( reads.size( ) ) );
        }

        list_functions( file, listed );

        return file;
    }

    /// @brief what compilers have a function call that takes more of its stack than a page, rax bytes: it touches every
    ///        page on the way
    inline const bytes_t k_probe{
        0x48, 0x83, 0xEC, 0x10,                         // sub rsp, 10h
        0x4C, 0x89, 0x14, 0x24,                         // mov [ rsp ], r10
        0x4C, 0x89, 0x5C, 0x24, 0x08,                   // mov [ rsp + 8 ], r11
        0x4D, 0x33, 0xDB,                               // xor r11, r11
        0x4C, 0x8D, 0x54, 0x24, 0x18,                   // lea r10, [ rsp + 18h ]
        0x4C, 0x2B, 0xD0,                               // sub r10, rax
        0x4D, 0x0F, 0x42, 0xD3,                         // cmovb r10, r11
        0x65, 0x4C, 0x8B, 0x1C, 0x25, 0x10, 0,    0, 0, // mov r11, gs:[ 10h ]
        0x4D, 0x3B, 0xD3,                               // cmp r10, r11
        0x73, 0x16,                                     // jae done
        0x66, 0x41, 0x81, 0xE2, 0x00, 0xF0,             // and r10w, 0F000h
        0x4D, 0x8D, 0x9B, 0x00, 0xF0, 0xFF, 0xFF,       // again: lea r11, [ r11 - 1000h ]
        0x41, 0xC6, 0x03, 0x00,                         // mov byte [ r11 ], 0
        0x4D, 0x3B, 0xD3,                               // cmp r10, r11
        0x75, 0xF0,                                     // jne again
        0x4C, 0x8B, 0x14, 0x24,                         // done: mov r10, [ rsp ]
        0x4C, 0x8B, 0x5C, 0x24, 0x08,                   // mov r11, [ rsp + 8 ]
        0x48, 0x83, 0xC4, 0x10,                         // add rsp, 10h
        0xC3,
    };

    struct made_t {
        bytes_t                                                    m_file{ };
        std::optional< emulation::c_program >                      m_image{ };
        std::unique_ptr< devirt::function::analysis_t >            m_analysis{ };
        std::expected< devirt::judge::chosen_code_t, std::string > m_native{ std::unexpected( std::string{ } ) };

        void judge( ) {
            emulation::c_emulator_pool oracles{ *m_image, 2, emulation::e_call_mode::oracle };
            diagnostics::c_journal     log{ };

            m_native = devirt::judge::choose_code( *m_image, oracles, k_function, *m_analysis, nullptr, log );
        }
    };

    /// @brief the function @p code explored, called with @p arguments first, and made native; in @p file, if given one;
    ///        else its caller takes rax
    [[nodiscard]] inline made_t make(
        const std::string&                  name,
        const bytes_t&                      code,
        const std::vector< std::uint64_t >& arguments = { 0x111, 0x22, 0x333, 0x444 },
        const bytes_t&                      file      = { } ) {
        made_t out{ .m_file = file.empty( ) ? called( code ) : file };
        auto   image{ emulation::c_program::load( out.m_file ) };

        expect_equal( name + ": loads", image ? "" : image.error( ), "" );

        if ( !image )
            return out;

        out.m_image = std::move( *image );

        emulation::c_emulator            emulator{ *out.m_image };
        devirt::vmprotect::vm_function_t function{ };
        diagnostics::c_journal           log{ };

        function.m_head_rva = k_function;
        function.m_args     = arguments;

        auto analyzed{ devirt::function::analyze( *out.m_image, emulator, function, log ) };

        expect_equal( name + ": studied", analyzed ? "" : analyzed.error( ).m_why, "" );

        if ( !analyzed )
            return out;

        out.m_analysis = std::move( *analyzed );

        out.judge( );

        return out;
    }

    /// @brief instructions with the reason why a function with one int argument cannot begin with them. no reason means
    ///        it can
    struct disturbing_t {
        std::string m_name{ };
        bytes_t     m_code{ };
        std::string m_why{ };
    };

    [[nodiscard]] inline std::vector< disturbing_t > disturbing( ) {
        const auto registers{ []( const arch::c_register_set set ) {
            return std::format( "it leaves registers {:#x} of its caller changed", set.bits( ) );
        } };

        return {
            { "rbx", { 0x33, 0xDB }, registers( arch::c_register_set::of( arch::e_gpr::b ) ) }, // xor ebx, ebx
            { "r15",
              { 0x45, 0x33, 0xFF },
              registers( arch::c_register_set::of( arch::e_gpr::r15 ) ) },                 // xor r15d, r15d
            { "xmm6", { 0x0F, 0x57, 0xF6 }, registers( arch::c_register_set::xmm( 6 ) ) }, // xorps xmm6, xmm6
            { "the direction flag", { 0xFD }, "direction flag" },                          // std
            { "the caller's frame",
              { 0xC7, 0x84, 0x24, 0xC0, 0, 0, 0, 0, 0, 0, 0 },
              "[rsp+0xc0] of its caller" }, // mov dword [ rsp + 0C0h ], 0
            { "an argument it does not have",
              { 0xC7, 0x44, 0x24, 0x28, 0, 0, 0, 0 },
              "[rsp+0x28] of its caller" }, // mov dword [ rsp + 28h ], 0
            { "the rounding mode",
              { 0x68, 0x80, 0x3F, 0, 0, 0x0F, 0xAE, 0x14, 0x24, 0x48, 0x8D, 0x64, 0x24, 0x08 },
              "in mxcsr" }, // push 3F80h; ldmxcsr [ rsp ]; lea rsp, [ rsp + 8 ]
            { "a variable of its thread",
              { 0x65, 0xC7, 0x04, 0x25, 0x68, 0, 0, 0, 0x57, 0, 0, 0 },
              "in the memory of its process" },                                 // mov dword gs:[ 68h ], 57h
            { "the home of rcx", { 0xC7, 0x44, 0x24, 0x08, 0, 0, 0, 0 }, { } }, // mov dword [ rsp + 8 ], 0
            { "a register put back", { 0x53, 0x33, 0xDB, 0x5B }, { } },         // push rbx; xor ebx, ebx; pop rbx
            { "which floating-point exceptions there were",
              { 0x68, 0xBF, 0x1F, 0, 0, 0x0F, 0xAE, 0x14, 0x24, 0x48, 0x8D, 0x64, 0x24, 0x08 },
              { } }, // push 1FBFh; ldmxcsr [ rsp ]; lea rsp, [ rsp + 8 ]
        };
    }

    using calls_t = std::vector< devirt::judge::known_call_t >;

    /// @brief the rebuilt file with @p replacement, none if it cannot be loaded
    /// @param made a made_t or tested_t
    [[nodiscard]] inline std::optional< emulation::c_program > rebuilt(
        const auto& made, const devirt::replacement_t& replacement, const binary::pe::section_t* vm = nullptr ) {
        const auto file{ devirt::rebuild(
            *binary::pe::c_file::parse( made.m_file ), *made.m_image, std::array{ replacement }, vm ) };
        auto       image{ file ? emulation::c_program::load( file->m_file ) : std::unexpected( file.error( ) ) };

        expect_equal( "the rebuilt file loads", image ? "" : image.error( ), "" );

        return image ? std::optional{ std::move( *image ) } : std::nullopt;
    }

    /// @brief the difference between the function in the rebuilt program @p after and the known answers @p calls
    [[nodiscard]] inline std::string compared( const emulation::c_program& after, const calls_t& calls ) {
        const auto different{
            devirt::compare( after, after, std::array{ devirt::compared_t{ k_function, calls } }, { }, false ) };
        return different.empty( ) ? std::string{ } : different.front( ).m_why;
    }

} // namespace devmp::tests
