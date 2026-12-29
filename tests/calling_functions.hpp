#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "binary/pe/file.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "devirt/judge/calling.hpp"

namespace devmp::tests {

    inline constexpr std::uint32_t k_constants{ k_imports + 0x400 }; ///< eight of them, of which one is 0x77

    // functions of the program that virtual code calls
    inline constexpr std::uint32_t k_ordinary{ k_vm_code + 0x100 };
    inline constexpr std::uint32_t k_takes_rax{ k_vm_code + 0x200 };
    inline constexpr std::uint32_t k_virtual{ k_vm_code + 0x300 };
    inline constexpr std::uint32_t k_gadget{ k_vm_code + 0x400 }; ///< of the protector: it moves rsp and is in no table
    inline constexpr std::uint32_t k_apart{ k_vm_code + 0x500 };  ///< the rest of goes_apart, with its frame

    /// @brief a = ecx; local = ecx; b = slot 0( ecx, &local, 5, 0 ), xmm3 = edx; return b + local + a
    [[nodiscard]] inline bytes_t given( ) {
        bytes_t code{ };

        plain( code, { 0x53 } );                                           // push rbx
        plain( code, { 0x48, 0x81, 0xEC, 0x40, 0x01, 0x00, 0x00 } );       // sub rsp, 140h
        plain( code, { 0x8B, 0xDA } );                                     // mov ebx, edx
        to( code, { 0x89, 0x0D }, k_data );                                // mov [ data0 ], ecx
        plain( code, { 0x89, 0x8C, 0x24, 0x30, 0x01, 0x00, 0x00 } );       // mov [ rsp + 130h ], ecx
        plain( code, { 0x48, 0x8D, 0x94, 0x24, 0x30, 0x01, 0x00, 0x00 } ); // lea rdx, [ rsp + 130h ]
        plain( code, { 0x41, 0xB8, 0x05, 0x00, 0x00, 0x00 } );             // mov r8d, 5
        plain( code, { 0x45, 0x33, 0xC9 } );                               // xor r9d, r9d
        plain( code, { 0x66, 0x0F, 0x6E, 0xDB } );                         // movd xmm3, ebx
        to( code, { 0xFF, 0x15 }, k_slots );                               // call [ slot0 ]
        to( code, { 0x89, 0x05 }, k_data + 4 );                            // mov [ data4 ], eax
        plain( code, { 0x03, 0x84, 0x24, 0x30, 0x01, 0x00, 0x00 } );       // add eax, [ rsp + 130h ]
        to( code, { 0x03, 0x05 }, k_data );                                // add eax, [ data0 ]
        plain( code, { 0x48, 0x81, 0xC4, 0x40, 0x01, 0x00, 0x00 } );       // add rsp, 140h
        plain( code, { 0x5B } );                                           // pop rbx
        plain( code, { 0xC3 } );                                           // ret

        return code;
    }

    /// @brief slot 0( local, 0 ); for ( i = 0; i < 16; ++i ) local[ i ] = c++; slot 0( local, 16 ); return local[ 1
    ///        ]
    [[nodiscard]] inline bytes_t filled( ) {
        bytes_t code{ };

        plain( code, { 0x53 } );                         // push rbx
        plain( code, { 0x48, 0x83, 0xEC, 0x40 } );       // sub rsp, 40h
        plain( code, { 0x8B, 0xD9 } );                   // mov ebx, ecx
        plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x20 } ); // lea rcx, [ rsp + 20h ]
        plain( code, { 0x33, 0xD2 } );                   // xor edx, edx
        to( code, { 0xFF, 0x15 }, k_slots );             // call [ slot0 ]
        plain( code, { 0x33, 0xC0 } );                   // xor eax, eax
        plain( code, { 0x88, 0x5C, 0x04, 0x20 } );       // filled_again: mov byte ptr [ rsp + rax + 20h ], bl
        plain( code, { 0xFF, 0xC3 } );                   // inc ebx
        plain( code, { 0xFF, 0xC0 } );                   // inc eax
        plain( code, { 0x83, 0xF8, 0x10 } );             // cmp eax, 10h
        plain( code, { 0x72, 0xF3 } );                   // jb filled_again
        plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x20 } ); // lea rcx, [ rsp + 20h ]
        plain( code, { 0xBA, 0x10, 0x00, 0x00, 0x00 } ); // mov edx, 10h
        to( code, { 0xFF, 0x15 }, k_slots );             // call [ slot0 ]
        plain( code, { 0x0F, 0xB6, 0x44, 0x24, 0x21 } ); // movzx eax, byte ptr [ rsp + 21h ]
        plain( code, { 0x48, 0x83, 0xC4, 0x40 } );       // add rsp, 40h
        plain( code, { 0x5B } );                         // pop rbx
        plain( code, { 0xC3 } );                         // ret

        return code;
    }

    /// @brief p = slot 0( ); if ( p == 0 ) p[ 2 ] = 7; slot 1( 3 ); return 1
    [[nodiscard]] inline bytes_t null_written( ) {
        bytes_t code{ };

        plain( code, { 0x48, 0x83, 0xEC, 0x28 } );                   // sub rsp, 28h
        to( code, { 0xFF, 0x15 }, k_slots );                         // call [ slot0 ]
        plain( code, { 0x48, 0x85, 0xC0 } );                         // test rax, rax
        plain( code, { 0x75, 0x07 } );                               // jne null_written_there
        plain( code, { 0xC7, 0x40, 0x08, 0x07, 0x00, 0x00, 0x00 } ); // mov [ rax + 8 ], 7
        plain( code, { 0xB9, 0x03, 0x00, 0x00, 0x00 } );             // null_written_there: mov ecx, 3
        to( code, { 0xFF, 0x15 }, k_slots + 8 );                     // call [ slot1 ]
        plain( code, { 0xB8, 0x01, 0x00, 0x00, 0x00 } );             // mov eax, 1
        plain( code, { 0x48, 0x83, 0xC4, 0x28 } );                   // add rsp, 28h
        plain( code, { 0xC3 } );                                     // ret

        return code;
    }

    /// @brief a program with one function under test
    struct tested_t {
        bytes_t                                 m_file{ };
        std::unique_ptr< emulation::c_program > m_image{ };
    };

    /// @brief the program with @p code, the function under test and its part of the exports named as the protector
    ///        names its own section, and in ordinary code what such a function may call
    [[nodiscard]] inline bytes_t among_virtual( const bytes_t& code ) {
        constexpr std::uint32_t k_body{ k_text + 0x600 }; ///< the virtual one's

        auto       out{ in_protector( called( code ) ) };
        const auto put_at{
            [ & ]( const std::uint32_t at, const bytes_t& bytes ) { std::ranges::copy( bytes, out.begin( ) + at ); } };

        put_at( k_ordinary, { 0x8D, 0x04, 0x49, 0x89, 0x05, 0, 0, 0, 0, 0xC3 } ); // data0 = eax = ecx * 3
        put( out, k_ordinary + 5, k_data - ( k_ordinary + 9 ) );
        put_at( k_takes_rax, { 0xE8, 0x0B, 0, 0, 0, 0xC3 } );                    // return inner( ), 10h bytes on
        put_at( k_takes_rax + 0x10, { 0x8D, 0x04, 0x08, 0xC3 } );                // inner: return eax + ecx
        put_at( k_virtual, { 0x03, 0xC3, 0x68, 0x34, 0x12, 0x00, 0x00, 0xE9 } ); // add eax, ebx, push 1234h, jmp body
        put( out, k_virtual + 8, k_body - ( k_virtual + 12 ) );
        put_at( k_apart, { 0xB8, 5, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // mov eax, 5, add rsp, 28h, ret
        put_at( k_gadget, { 0x51, 0x58, 0xC3 } );                              // push rcx, pop rax, ret
        put_at( k_body, { 0x48, 0x83, 0xC4, 0x08, 0x8D, 0x41, 0x07, 0xC3 } );  // drop it, return ecx + 7

        // those that are no leaves have their entries in the table, as compilers make them
        put( out, k_table + 12, k_takes_rax );
        put( out, k_table + 16, k_takes_rax + 6 );
        put( out, k_table + 20, k_table + 0x100 );
        put( out, k_table + 24, k_virtual );
        put( out, k_table + 28, k_virtual + 12 );
        put( out, k_table + 32, k_table + 0x100 );
        put( out, k_table + 36, k_apart );
        put( out, k_table + 40, k_apart + 10 );
        put( out, k_table + 44, k_table + 0x110 );
        put( out, k_table + 0x110, std::uint32_t{ 0x0001'0001 } ); // one code, and no prologue
        put( out, k_table + 0x114, std::uint16_t{ 0x4200 } );      // sub rsp, 28h
        put( out,
             0x80
                 + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories )
                 + std::to_underlying( binary::pe::e_directory::exceptions )
                       * sizeof( binary::windows::pe_data_directory_t )
                 + sizeof( std::uint32_t ),
             std::uint32_t{ 48 } );

        return out;
    }

    [[nodiscard]] inline tested_t with_file( bytes_t file ) {
        constexpr std::array< std::uint32_t, 8 > k_values{ 0x10, 0x25, 0x31, 0x49, 0x58, 0x63, 0x77, 0x82 };

        for ( std::uint32_t i{ }; i < k_values.size( ); ++i )
            put( file, k_constants + 4 * i, k_values[ i ] );

        tested_t out{ .m_file = std::move( file ) };
        auto     image{ emulation::c_program::load( out.m_file ) };

        expect_equal( "the program loads", image ? "" : image.error( ), "" );

        if ( image )
            out.m_image = std::make_unique< emulation::c_program >( std::move( *image ) );

        return out;
    }

    [[nodiscard]] inline tested_t with( const bytes_t& code ) {
        return with_file( called( code ) );
    }

    using chosen_t = std::expected< devirt::judge::chosen_code_t, devirt::recovery::refusal_t >;

    [[nodiscard]] inline chosen_t chosen( const tested_t& of ) {
        emulation::c_emulator      explorer{ *of.m_image };
        emulation::c_emulator_pool oracles{ *of.m_image, 2, emulation::e_call_mode::oracle };
        diagnostics::c_journal     log{ };

        return devirt::judge::choose_calling_code(
            *binary::pe::c_file::parse( of.m_file ), *of.m_image, explorer, oracles, k_function, nullptr, log );
    }

    [[nodiscard]] inline std::string different(
        const tested_t& other, const std::vector< devirt::judge::known_run_t >& known ) {
        emulation::c_emulator_pool pool{ *other.m_image, 2, emulation::e_call_mode::oracle };

        return devirt::judge::difference_in_calls( *other.m_image, *other.m_image, pool, k_function, known );
    }

    inline constexpr std::uint32_t k_word{ 8 };

} // namespace devmp::tests
