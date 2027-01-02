#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "arch/x64/decoder.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/pe/file.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "recovered_code.hpp"
#include "thread_variables.hpp"

namespace devmp::tests {

    namespace {

        struct case_t {
            std::string m_name{ };
            bytes_t     m_code{ };
            std::size_t m_places{ };
            std::string m_why{ };
        };

        void check( const std::vector< case_t >& cases ) {
            for ( const auto& [ name, code, places, why ] : cases ) {
                const auto got{ tried( code ) };

                expect_true(
                    std::format( R"({}: "{}", want "{}")", name, got.m_why, why ),
                    why.empty( ) ? got.m_why.empty( ) : got.m_why.contains( why ) );

                if ( why.empty( ) )
                    expect_equal(
                        name + ": places where paths join", std::to_string( got.m_places ), std::to_string( places ) );
            }
        }

        /// @brief a function that calls import @p slot, with @p before and @p after around the call
        [[nodiscard]] bytes_t around( const bytes_t& before, const std::uint32_t slot, const bytes_t& after ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38 }; // sub rsp, 38h

            code.append_range( before );

            to( code, { 0xFF, 0x15 }, k_slots + slot );

            code.append_range( after );

            plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } ); // add rsp, 38h; ret

            return code;
        }

        /// @brief a loop that pushes a word each time
        void check_pushes( ) {
            // mov r8, rsp; and edx, most; again: push rcx; sub edx, 1; jns again; mov eax, [ rsp ]; mov rsp, r8; ret
            const auto pushes{ []( const std::uint8_t most ) -> bytes_t {
                return { 0x4C, 0x8B, 0xC4, 0x83, 0xE2, most, 0x51, 0x83, 0xEA, 0x01,
                         0x79, 0xFA, 0x8B, 0x04, 0x24, 0x49, 0x8B, 0xE0, 0xC3 };
            } };

            check(
                { { "four words at most", pushes( 3 ) },
                  { "as many as the caller says", pushes( 0xFF ), 0, "it goes down its stack" } } );
        }

        /// @brief branches, joins and loops
        void check_paths( ) {
            check(
                {
                    { "a single path", { 0x8D, 0x41, 0x07, 0xC3 } }, // lea eax, [ rcx + 7 ]; ret
                    // xor eax, eax; and ecx, 0Fh; inc ecx; again: add eax, ecx; dec ecx; jne again; ret
                    { "a loop: its begin and what is after it",
                      { 0x33, 0xC0, 0x83, 0xE1, 0x0F, 0xFF, 0xC1, 0x03, 0xC1, 0xFF, 0xC9, 0x75, 0xFA, 0xC3 },
                      2 },
                    // mov eax, 1; test ecx, ecx; je met; mov eax, edx; met: add eax, 5; ret
                    { "two paths, one of which falls into the other",
                      { 0xB8, 0x01, 0, 0, 0, 0x85, 0xC9, 0x74, 0x02, 0x8B, 0xC2, 0x83, 0xC0, 0x05, 0xC3 } },
                    // test r8d, r8d; je other; cmp ecx, edx; jmp met; other: cmp edx, ecx; met: jmp on; on: setb al;
                    // movzx eax, al; ret
                    { "flags set on either of two paths",
                      { 0x45, 0x85, 0xC0, 0x74, 0x04, 0x3B, 0xCA, 0xEB, 0x02, 0x3B,
                        0xD1, 0xEB, 0x00, 0x0F, 0x92, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 },
                      1 },
                    // the flags after a call are undefined: jc on; nop; on:
                    { "a branch on an undefined flag", around( { }, 0, { 0x72, 0x01, 0x90 } ) },
                } );
        }

        /// @brief return ecx <= 3 ? table[ ecx ]( ) : 9; the table holds distances from its own beginning
        [[nodiscard]] bytes_t of_table( ) {
            bytes_t code{ };

            constexpr std::uint32_t k_places{ k_text + 0x100 };

            plain( code, { 0x83, 0xF9, 0x03, 0x77, 0x13 } );    // cmp ecx, 3; ja other
            to( code, { 0x4C, 0x8D, 0x05 }, k_places );         // lea r8, [ places ]
            plain( code, { 0x8B, 0xC1 } );                      // mov eax, ecx
            plain( code, { 0x49, 0x63, 0x04, 0x80 } );          // movsxd rax, [ r8 + rax * 4 ]
            plain( code, { 0x49, 0x03, 0xC0, 0xFF, 0xE0 } );    // add rax, r8; jmp rax
            plain( code, { 0x90, 0xB8, 0x09, 0, 0, 0, 0xC3 } ); // other: mov eax, 9; ret

            // places are aligned with nops
            code.resize( 0x40, 0x90 );

            plain( code, { 0xB8, 0x15, 0, 0, 0, 0xC3 } ); // mov eax, 15h; ret

            code.resize( 0x50, 0x90 );

            plain( code, { 0x8D, 0x04, 0x52, 0xC3 } ); // lea eax, [ rdx + rdx * 2 ]; ret

            code.resize( 0x100, 0xCC );
            code.resize( 0x110 );

            for ( std::uint32_t i{ }; i < 4; ++i )
                put( code, 0x100 + 4 * i, ( i % 2 == 0 ? 0x40U : 0x50U ) - 0x100U );

            return code;
        }

        /// @brief return table[ cl ]( ) without a check of the index. the table has 4 distances, and what follows it is
        ///        no code
        /// @param through the entries lead to the distances instead. half of what follows the table then leads into the
        ///        program, but not to code
        [[nodiscard]] bytes_t of_table_without_end( const bool through = false ) {
            bytes_t code{ };

            constexpr std::uint32_t k_places{ 0x100 };
            constexpr std::uint32_t k_entries{ 256 };
            constexpr std::uint32_t k_behind{ k_places + 4 * k_entries };

            plain( code, { 0x0F, 0xB6, 0xC1 } );                 // movzx eax, cl
            to( code, { 0x4C, 0x8D, 0x05 }, k_text + k_places ); // lea r8, [ places ]
            plain( code, { 0x49, 0x63, 0x04, 0x80 } );           // movsxd rax, [ r8 + rax * 4 ]
            plain( code, { 0x49, 0x03, 0xC0 } );                 // add rax, r8

            if ( through )
                plain( code, { 0x48, 0x63, 0x00, 0x49, 0x03, 0xC0 } ); // movsxd rax, [ rax ]; add rax, r8

            plain( code, { 0xFF, 0xE0 } ); // jmp rax

            code.resize( 0x40, 0x90 );

            plain( code, { 0xB8, 0x15, 0, 0, 0, 0xC3 } ); // mov eax, 15h; ret

            code.resize( 0x50, 0x90 );

            plain( code, { 0x8D, 0x04, 0x52, 0xC3 } ); // lea eax, [ rdx + rdx * 2 ]; ret

            code.resize( k_places, 0xCC );
            code.resize( k_behind + 12 );

            constexpr std::array< std::uint32_t, 2 > k_code{ 0x40U - k_places, 0x50U - k_places };

            put( code, k_behind, k_code );
            put( code, k_behind + 8, std::uint32_t{ k_slots - ( k_text + k_places ) } ); // not code

            for ( std::uint32_t i{ }; i < k_entries; ++i ) {
                const auto distance{ through ? k_behind - k_places + 4 * ( i % 2 ) : k_code[ i % 2 ] };
                const auto beyond{ through && i % 2 == 0 ? k_behind - k_places + 8 : 0x4000'0000U + 0x10000U * i };

                put( code, k_places + 4 * i, i < 4 ? distance : beyond );
            }

            return code;
        }

        /// @brief a table of distances to code that returns 20h and more. the entries around it lead to no code
        struct uncounted_t {
            std::uint32_t                  m_entries{ };
            std::int32_t                   m_from{ }; ///< the entry whose address is in the code
            std::optional< std::uint32_t > m_bad{ };  ///< one of them leads to no code either
        };

        /// @brief return table[ index ]( ) without a check. @p index is the code that puts the index into rax
        [[nodiscard]] bytes_t of_uncounted_table( const bytes_t& index, const uncounted_t& table ) {
            constexpr std::uint32_t k_places{ k_text + 0x40 };
            constexpr std::uint32_t k_max_places{ 8 };
            constexpr std::uint32_t k_table_at{ k_vm_code + 0x200 };
            constexpr std::uint32_t k_nowhere{ 0x4000'0000 };

            const auto from{ static_cast< std::uint32_t >( 4 * table.m_from ) };

            auto code{ index };

            to( code, { 0x4C, 0x8D, 0x05 }, k_table_at );        // lea r8, [ table ]
            to( code, { 0x4C, 0x8D, 0x0D }, k_table_at + from ); // lea r9, [ table + from ]
            // movsxd rax, [ r9 + rax * 4 ]; add rax, r8; jmp rax
            plain( code, { 0x49, 0x63, 0x04, 0x81, 0x49, 0x03, 0xC0, 0xFF, 0xE0 } );

            code.resize( k_places - k_text, 0xCC );

            for ( std::uint8_t k{ }; k < k_max_places; ++k )
                plain( code, { 0xB0, static_cast< std::uint8_t >( 0x20 + k ), 0xC3, 0xCC } ); // mov al, 20h + k; ret

            auto file{ called( code ) };

            for ( auto at{ k_vm_code }; at < k_vm; at += 4 )
                put( file, at, k_nowhere + 0x100U * at );

            for ( std::uint32_t k{ }; k < table.m_entries; ++k )
                if ( k != table.m_bad )
                    put( file, k_table_at + 4 * k, k_places + 4 * ( k % k_max_places ) - k_table_at );

            return file;
        }

        /// @brief a switch over the sum of the positions of the first zero in two strings of 16 bytes, 0 if one has
        ///        none. to see that there are 31 cases one has to look at all bytes at once
        [[nodiscard]] bytes_t of_table_by_search( ) {
            constexpr std::uint32_t k_places{ 0x100 };
            constexpr std::uint32_t k_entries{ 31 };

            // movups xmm1, [ rcx ]; movups xmm2, [ rdx ]; pxor xmm0, xmm0; pcmpeqb xmm1, xmm0; pcmpeqb xmm2, xmm0;
            // pmovmskb eax, xmm1; pmovmskb r8d, xmm2; test eax, eax; je none; test r8d, r8d; je none;
            bytes_t code{ 0x0F, 0x10, 0x09, 0x0F, 0x10, 0x12, 0x66, 0x0F, 0xEF, 0xC0, 0x66, 0x0F,
                          0x74, 0xC8, 0x66, 0x0F, 0x74, 0xD0, 0x66, 0x0F, 0xD7, 0xC1, 0x66, 0x44,
                          0x0F, 0xD7, 0xC2, 0x85, 0xC0, 0x74, 0x1F, 0x45, 0x85, 0xC0, 0x74, 0x1A };

            // bsf eax, eax; bsf r8d, r8d; add eax, r8d
            plain( code, { 0x0F, 0xBC, 0xC0, 0x45, 0x0F, 0xBC, 0xC0, 0x41, 0x03, 0xC0 } );

            to( code, { 0x4C, 0x8D, 0x05 }, k_text + k_places ); // lea r8, [ places ]
            // movsxd rax, [ r8 + rax * 4 ]; add rax, r8; jmp rax; none: xor eax, eax; ret
            plain( code, { 0x49, 0x63, 0x04, 0x80, 0x49, 0x03, 0xC0, 0xFF, 0xE0, 0x33, 0xC0, 0xC3 } );

            code.resize( 0x40, 0x90 );

            plain( code, { 0xB8, 0x15, 0, 0, 0, 0xC3 } ); // mov eax, 15h; ret

            code.resize( 0x50, 0x90 );

            plain( code, { 0x41, 0x8B, 0xC1, 0xC3 } ); // mov eax, r9d; ret

            code.resize( k_places, 0xCC );
            code.resize( k_places + 4 * k_entries );

            for ( std::uint32_t i{ }; i < k_entries; ++i )
                put( code, k_places + 4 * i, ( i % 3 == 0 ? 0x40U : 0x50U ) - k_places );

            return code;
        }

        constexpr std::uint64_t k_outside{ 0x7FFE'0320 }; ///< shared data of the system

        /// @brief the address of @p offset in the functions of_pointers makes
        [[nodiscard]] std::uint64_t in_table( const std::uint32_t offset ) {
            return ( k_base + k_text + offset ).value( );
        }

        /// @brief reads through a pointer from a table, or jumps to it if @p goes. all pointers are the same except for
        ///        @p others, which are given by index
        [[nodiscard]] bytes_t of_pointers( const std::map< std::size_t, std::uint64_t >& others, const bool goes ) {
            constexpr std::uint32_t k_places{ 0x100 };

            bytes_t code{ 0x83, 0xE1, 0x1F }; // and ecx, 1Fh

            to( code, { 0x4C, 0x8D, 0x05 }, k_text + k_places ); // lea r8, [ places ]
            plain( code, { 0x49, 0x8B, 0x04, 0xC8 } );           // mov rax, [ r8 + rcx * 8 ]

            if ( goes )
                plain( code, { 0xFF, 0xE0 } ); // jmp rax
            else
                plain( code, { 0x8B, 0x00, 0xC3 } ); // mov eax, [ rax ]; ret

            code.resize( 0x40, 0xCC );

            plain( code, { 0xB8, 0x15, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 15h; ret

            std::array< std::uint64_t, 0x20 > pointers{ };

            pointers.fill( in_table( 0x40 ) );

            for ( const auto& [ n, to ] : others )
                pointers[ n ] = to;

            code.resize( k_places + sizeof( pointers ), 0xCC );

            put( code, k_places, pointers );

            return code;
        }

        /// @brief finds the end of a table of constants although the code does not check the index
        void check_ends_of_tables( ) {
            // two cases, any other index ends the program
            for ( const auto through : { false, true } )
                expect_equal(
                    "what is behind a table is not reached",
                    std::to_string( tried( of_table_without_end( through ) ).m_ends ), "3" );

            const auto data{ tried( of_pointers( { { 0x1E, in_table( 0x44 ) }, { 0x1F, k_outside } }, false ) ) };

            expect_equal( "a pointer out of the program, the last of a table: native", data.m_why, "" );
            expect_equal( "the table is read, and by that one", std::to_string( data.m_loads ), "2" );

            const auto last{ tried( of_pointers( { { 0x1E, k_outside }, { 0x1F, k_outside } }, true ) ) };

            expect_equal( "the last places are bad: native", last.m_why, "" );
            expect_equal( "it returns by the others, and has one end for these", std::to_string( last.m_ends ), "31" );

            // the code could use every entry, but no caller passes this index
            const auto among{ tried( of_pointers( { { 1, k_outside } }, true ) ) };

            expect_equal( "a bad place among good ones, all counted: native", among.m_why, "" );
            expect_equal( "it has one end for that", std::to_string( among.m_ends ), "32" );

            // and ecx, 3; lea r8, [ places ]; mov rax, [ r8 + rcx * 8 ]; test rax, rax; je none; jmp rax; none: xor
            // eax, eax; ret
            bytes_t asked{ 0x83, 0xE1, 0x03 };

            to( asked, { 0x4C, 0x8D, 0x05 }, k_text + 0x100 );
            plain( asked, { 0x49, 0x8B, 0x04, 0xC8, 0x48, 0x85, 0xC0, 0x74, 0x02, 0xFF, 0xE0, 0x33, 0xC0, 0xC3 } );

            asked.resize( 0x40, 0xCC );

            plain( asked, { 0xB8, 0x15, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 15h; ret

            asked.resize( 0x120, 0xCC );

            put( asked, 0x100, std::array{ in_table( 0x40 ), std::uint64_t{ }, in_table( 0x40 ), in_table( 0x40 ) } );

            const auto null{ tried( asked ) };

            expect_equal( "a null among them, asked for: native", null.m_why, "" );
            expect_equal( "it is no code address and does not count as unreached", std::to_string( null.m_ends ), "2" );
        }

        /// @brief tables with an unlimited index end before the first entry that leads to no code
        void check_uncounted_tables( ) {
            struct case_t {
                std::string m_name{ };
                bytes_t     m_index{ };
                uncounted_t m_table{ };
                std::size_t m_ends{ }; ///< and one more, 0 if the function is refused
            };

            const bytes_t low{ 0x8B, 0xC1 };                    // mov eax, ecx
            const bytes_t whole{ 0x48, 0x8B, 0xC1 };            // mov rax, rcx
            const bytes_t with_sign{ 0x48, 0x63, 0xC1 };        // movsxd rax, ecx
            const bytes_t even{ 0x8B, 0xC1, 0x83, 0xE0, 0xFE }; // mov eax, ecx; and eax, -2

            const std::vector< case_t > cases{
                { "32 bits", low, { 4 }, 4 },
                { "64 bits", whole, { 4 }, 4 },
                { "32 bits with a sign", with_sign, { 4 }, 4 },
                { "the address of one before the first", whole, { 4, -2 }, 4 },
                { "that of one among them", whole, { 4, 2 }, 4 },
                { "that of one far behind the first", whole, { 40, 32 }, 0 },
                { "32 bits, never below the address", low, { 4, 2 }, 2 },
                { "even ones", even, { 6 }, 3 },
                { "even ones, an odd one is bad", even, { 6, 0, 3 }, 3 },
                { "one place", low, { 1 }, 1 },
                { "a bad one among them", low, { 4, 0, 1 }, 0 },
                { "nothing but bad ones", low, { 0 }, 0 },
                { "more than are looked at", low, { 300 }, 0 },
            };

            for ( const auto& c : cases ) {
                const auto got{ tried_in( of_uncounted_table( c.m_index, c.m_table ) ) };
                const auto name{ std::format( "an index nothing bounds, {}: ", c.m_name ) };

                if ( c.m_ends == 0 ) {
                    expect_true(
                        name + "refused", got.m_why.contains( "it goes to an address that depends on the input" ) );
                    continue;
                }

                expect_equal( name + "native", got.m_why, "" );
                expect_equal( name + "the places", std::to_string( got.m_ends ), std::to_string( c.m_ends + 1 ) );
            }
        }

        /// @brief a function that returns only for a few inputs. the judge learns them from the new code
        void check_rare_values( ) {
            // lea eax, [ rcx - 12345678h ]
            const auto rare{ tried_in( of_uncounted_table( { 0x8D, 0x81, 0x88, 0xA9, 0xCB, 0xED }, { 4 } ) ) };
            // mov eax, ecx
            const auto usual{ tried_in( of_uncounted_table( { 0x8B, 0xC1 }, { 4 } ) ) };
            // mov eax, ecx; imul eax, eax; imul eax, ecx; sub eax, 12345678h
            const auto never{ tried_in( of_uncounted_table(
                { 0x8B, 0xC1, 0x0F, 0xAF, 0xC0, 0x0F, 0xAF, 0xC1, 0x2D, 0x78, 0x56, 0x34, 0x12 }, { 4 } ) ) };

            expect_equal( "it comes back for 4 values of 32 bits: native", rare.m_why, "" );
            expect_true( "they are given to its new code as inputs", rare.m_asked );
            expect_true( "not needed where usual inputs do", usual.m_why.empty( ) && !usual.m_asked );
            expect_equal(
                "it returns for values that are not found: refused", never.m_why,
                "judged: on none of 1 inputs does it do the same twice, and end" );
            expect_true( "and its new code gets none", !never.m_asked );
        }

        /// @brief writes to rcx and reads that back, or a local variable if rcx is null
        [[nodiscard]] bytes_t own_or_given( ) {
            return {
                0x48, 0x8D, 0x44, 0x24, 0xF0, // lea rax, [ rsp - 10h ]
                0x48, 0x85, 0xC9,             // test rcx, rcx
                0x48, 0x0F, 0x45, 0xC1,       // cmovne rax, rcx
                0x89, 0x10,                   // mov [ rax ], edx
                0x8B, 0x00, 0xC3,             // mov eax, [ rax ]; ret
            };
        }

        void check_places( ) {
            check(
                {
                    { "a switch, two entries to a place", of_table( ), 2 },
                    { "a switch that does not ask for the end of its table", of_table_without_end( ), 2 },
                    { "one whose table leads to where the places are", of_table_without_end( true ), 2 },
                    { "one by what two searches in 16 bytes find", of_table_by_search( ), 3 },
                    { "memory of its own or given", own_or_given( ) },
                    // mov eax, ecx; mov r8d, edx; cdq; idiv r8d; ret
                    { "a division that may have no result",
                      { 0x8B, 0xC1, 0x44, 0x8B, 0xC2, 0x99, 0x41, 0xF7, 0xF8, 0xC3 } },
                    // or r8, 1; mov rax, rcx; mov rdx, rcx; shr rdx, 3Fh; not rdx; inc rdx; idiv r8; ret
                    { "a division of a number extended by hand",
                      { 0x49, 0x83, 0xC8, 0x01, 0x48, 0x8B, 0xC1, 0x48, 0x8B, 0xD1, 0x48, 0xC1,
                        0xEA, 0x3F, 0x48, 0xF7, 0xD2, 0x48, 0xFF, 0xC2, 0x49, 0xF7, 0xF8, 0xC3 } },
                    // xor ebx, ebx; mov eax, ecx; ret
                    { "a register not put back", { 0x33, 0xDB, 0x8B, 0xC1, 0xC3 }, 0, "it does not restore rbx" },
                    { "a call that is the last thing done", { 0xFF, 0xE1 } }, // jmp rcx
                    // lea rax, [ rip ]; add rax, rcx; jmp rax
                    { "a place the caller chooses",
                      { 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0x48, 0x03, 0xC1, 0xFF, 0xE0 },
                      0,
                      "it goes to an address that depends on the input" },
                } );
        }

        /// @brief paths that must not join are kept apart at every place that both go through
        void check_kept_apart( ) {
            // lea r8, [ one ]; test ecx, ecx; je on; lea r8, [ two ]; on: jmp next; next: jmp check; check: test edx,
            // edx; je go; inc edx; go: jmp last; last: jmp r8; one: lea eax, [ rdx + 1 ]; ret; two: lea eax, [ rdx +
            // rdx * 2 ]; ret
            const auto got{ tried( { 0x4C, 0x8D, 0x05, 0x1A, 0,    0,    0,    0x85, 0xC9, 0x74, 0x07, 0x4C, 0x8D, 0x05,
                                     0x13, 0,    0,    0,    0xEB, 0x00, 0xEB, 0x00, 0x85, 0xD2, 0x74, 0x02, 0xFF, 0xC2,
                                     0xEB, 0x00, 0x41, 0xFF, 0xE0, 0x8D, 0x42, 0x01, 0xC3, 0x8D, 0x04, 0x52, 0xC3 } ) };

            expect_equal( "paths that a register decides: native", got.m_why, "" );
            expect_true( std::format( "in {} tries", got.m_tries ), got.m_tries <= 3 );

            // the same with a distance of 4 or 8 in the upper half of a word, and edx in the lower one: mov r8d, 4;
            // test ecx, ecx; je on; mov r8d, 8; on: shl r8, 20h; mov eax, edx; or r8, rax; mov [ rsp + 8 ], r8; ...;
            // last: mov r8, [ rsp + 8 ]; shr r8, 20h; lea rax, [ one - 4 ]; add r8, rax; jmp r8
            const auto packed{
                tried( { 0x41, 0xB8, 4,    0,    0,    0,    0x85, 0xC9, 0x74, 0x06, 0x41, 0xB8, 8,    0,    0,
                         0,    0x49, 0xC1, 0xE0, 0x20, 0x8B, 0xC2, 0x4C, 0x0B, 0xC0, 0x4C, 0x89, 0x44, 0x24, 0x08,
                         0xEB, 0x00, 0xEB, 0x00, 0x85, 0xD2, 0x74, 0x02, 0xFF, 0xC2, 0xEB, 0x00, 0x4C, 0x8B, 0x44,
                         0x24, 0x08, 0x49, 0xC1, 0xE8, 0x20, 0x48, 0x8D, 0x05, 2,    0,    0,    0,    0x4C, 0x03,
                         0xC0, 0x41, 0xFF, 0xE0, 0x8D, 0x42, 0x01, 0xC3, 0x8D, 0x04, 0x52, 0xC3 } ) };

            expect_equal( "paths that half a word decides: native", packed.m_why, "" );

            // each path packs its word before they join, and behind go it is copied: mov r8d, 4; shl r8, 20h; mov eax,
            // edx; or r8, rax; mov [ rsp + 8 ], r8; test ecx, ecx; je on; the same with 8; on: ...; go: mov r8, [ rsp +
            // 8 ]; mov [ rsp + 10h ], r8; test r9d, r9d; je over; inc edx; over: jmp last; last: mov r8, [ rsp + 10h ]
            const auto copied{
                tried( { 0x41, 0xB8, 4,    0,    0,    0,    0x49, 0xC1, 0xE0, 0x20, 0x8B, 0xC2, 0x4C, 0x0B, 0xC0,
                         0x4C, 0x89, 0x44, 0x24, 0x08, 0x85, 0xC9, 0x74, 0x14, 0x41, 0xB8, 8,    0,    0,    0,
                         0x49, 0xC1, 0xE0, 0x20, 0x8B, 0xC2, 0x4C, 0x0B, 0xC0, 0x4C, 0x89, 0x44, 0x24, 0x08, 0xEB,
                         0x00, 0xEB, 0x00, 0x85, 0xD2, 0x74, 0x02, 0xFF, 0xC2, 0xEB, 0x00, 0x4C, 0x8B, 0x44, 0x24,
                         0x08, 0x4C, 0x89, 0x44, 0x24, 0x10, 0x45, 0x85, 0xC9, 0x74, 0x02, 0xFF, 0xC2, 0xEB, 0x00,
                         0x4C, 0x8B, 0x44, 0x24, 0x10, 0x49, 0xC1, 0xE8, 0x20, 0x48, 0x8D, 0x05, 2,    0,    0,
                         0,    0x4C, 0x03, 0xC0, 0x41, 0xFF, 0xE0, 0x8D, 0x42, 0x01, 0xC3, 0x8D, 0x04, 0x52, 0xC3 } ) };

            expect_equal( "and that is copied at an earlier join: native", copied.m_why, "" );
        }

        /// @brief what a called function may change
        void check_calls( ) {
            constexpr std::uint32_t k_any{ 0 };

            // mov [ rsp + 30h ], ecx; lea rcx, [ rsp + 30h ]
            const bytes_t given{ 0x89, 0x4C, 0x24, 0x30, 0x48, 0x8D, 0x4C, 0x24, 0x30 };
            const bytes_t read_back{ 0x8B, 0x44, 0x24, 0x30 }; // mov eax, [ rsp + 30h ]
            const bytes_t kept{ 0x89, 0x4C, 0x24, 0x30 };

            const auto from_memory{ tried( around( given, k_any, read_back ) ) };
            const auto its_own{ tried( around( kept, k_any, read_back ) ) };

            expect_equal( "a word given away: native", from_memory.m_why, "" );
            expect_equal( "it is read after the call", std::to_string( from_memory.m_loads ), "1" );
            expect_equal( "a word whose address stays inside: native", its_own.m_why, "" );
            expect_equal( "it is what it was", std::to_string( its_own.m_loads ), "0" );

            // mov [ rsp + 20h ], 7; lea rax, [ rsp + 30h ]; and edx, most; again: mov [ rax ], ecx; sub rax, 8; sub
            // edx, 1; jns again; mov eax, [ rsp + 20h ]
            const auto comes_down{ []( const std::uint8_t most ) -> bytes_t {
                return { 0x48, 0x83, 0xEC, 0x38, 0xC7, 0x44, 0x24, 0x20, 7,    0,    0,    0,    0x48, 0x8D,
                         0x44, 0x24, 0x30, 0x83, 0xE2, most, 0x89, 0x08, 0x48, 0x83, 0xE8, 0x08, 0x83, 0xEA,
                         0x01, 0x79, 0xF5, 0x8B, 0x44, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x38, 0xC3 };
            } };

            check(
                { { "a pointer that comes down the stack four times at most", comes_down( 3 ), 1 },
                  { "one that may never stop", comes_down( 0xFF ), 0, "without an end in sight" } } );

            // mov [ rsp + 28h ], rbx; lea rcx, [ rsp + 28h ]: a stale copy of the caller's register is a buffer now
            const auto stale{ tried( around(
                { 0x48, 0x89, 0x5C, 0x24, 0x28, 0x48, 0x8D, 0x4C, 0x24, 0x28 }, k_any, { 0x8B, 0x44, 0x24, 0x28 } ) ) };

            expect_equal( "a saved register given away: native", stale.m_why, "" );
            expect_equal( "it is read again", std::to_string( stale.m_loads ), "1" );

            // mov dword [ rsp + 24h ], 5; mov [ rsp + 28h ], rbx; mov rax, [ rsp + 26h ]; mov [ rsp + 26h ], rax: the
            // register is saved, and written again together with two bytes below it
            const auto in_pieces{ [ & ]( const bytes_t& before, const bytes_t& after ) {
                bytes_t code{ 0xC7, 0x44, 0x24, 0x24, 5,    0,    0,    0,    0x48, 0x89, 0x5C, 0x24,
                              0x28, 0x48, 0x8B, 0x44, 0x24, 0x26, 0x48, 0x89, 0x44, 0x24, 0x26 };

                code.append_range( before );

                return tried( around( code, k_any, after ) );
            } };

            // xor ebx, ebx; lea rcx, [ rsp + 20h ]; ...; mov rbx, [ rsp + 28h ]; xor eax, eax
            const auto put_back{ in_pieces(
                { 0x33, 0xDB, 0x48, 0x8D, 0x4C, 0x24, 0x20 }, { 0x48, 0x8B, 0x5C, 0x24, 0x28, 0x33, 0xC0 } ) };

            // lea rcx, [ rsp + 2Eh ]; ...; mov eax, [ rsp + 2Ch ]
            const auto given_away{ in_pieces( { 0x48, 0x8D, 0x4C, 0x24, 0x2E }, { 0x8B, 0x44, 0x24, 0x2C } ) };

            expect_equal( "a register saved in pieces: native", put_back.m_why, "" );
            expect_equal( "it is not read again", std::to_string( put_back.m_loads ), "0" );
            expect_equal( "its last bytes given away: native", given_away.m_why, "" );
            expect_true( "all of it is read again", given_away.m_loads != 0 );
        }

        /// @brief words of the frame that a called function leaves alone although it knows an address in the frame
        void check_not_given( ) {
            constexpr std::uint32_t k_any{ 0 };

            // lea rax, [ one ]; test ecx, ecx; je met; lea rax, [ two ]; met: jmp on; on: mov [ rsp + 30h ], rax; lea
            // rcx, [ rsp + 28h ]; ...; jmp [ rsp + 30h ]; both follow a call, as places one returns to do
            const auto back{ tried( around(
                { 0x48, 0x8D, 0x05, 0x26, 0, 0,    0,    0x85, 0xC9, 0x74, 0x07, 0x48, 0x8D, 0x05, 0x2A,
                  0,    0,    0,    0xEB, 0, 0x48, 0x89, 0x44, 0x24, 0x30, 0x48, 0x8D, 0x4C, 0x24, 0x28 },
                k_any,
                { 0xFF, 0x64, 0x24, 0x30, 0xE8, 0,    0,    0,    0,               // jmp [ rsp + 30h ]; call
                  0xB8, 0x01, 0,    0,    0,    0x48, 0x83, 0xC4, 0x38, 0xC3,      // one: mov eax, 1; add rsp, 38h; ret
                  0xE8, 0,    0,    0,    0,    0xB8, 0x02, 0,    0,    0 } ) ) }; // call; two: mov eax, 2

            expect_equal( "one of two return addresses: native", back.m_why, "" );

            // rax = ecx ? rdx : one, by each way first; jmp on; on: the same, but for mov rax, [ rsp + 30h ]; test rax,
            // rax; setne al: a variable
            const std::array< bytes_t, 2 > paths{ {
                { 0x48, 0x8D, 0x05, 0x33, 0, 0, 0, 0x85, 0xC9, 0x74, 0x03, 0x48, 0x8B, 0xC2 },
                { 0x48, 0x8B, 0xC2, 0x85, 0xC9, 0x75, 0x07, 0x48, 0x8D, 0x05, 0x2C, 0, 0, 0 },
            } };

            for ( auto before : paths ) {
                plain( before, { 0xEB, 0, 0x48, 0x89, 0x44, 0x24, 0x30, 0x48, 0x8D, 0x4C, 0x24, 0x28 } );

                const auto either{ tried( around( before, k_any, { 0x48, 0x8B, 0x44, 0x24, 0x30, 0x33, 0xD2, 0x48, 0x85,
                                                                   0xC0, 0x0F, 0x95, 0xC0, 0x0F, 0xB6, 0xC0, 0x48, 0x83,
                                                                   0xC4, 0x38, 0xC3, 0xE8, 0,    0,    0,    0 } ) ) };

                expect_equal( "a return address or a variable: native", either.m_why, "" );
                expect_equal( "it is read after the call", std::to_string( either.m_loads ), "1" );
            }

            // push rbx; sub rsp, 30h; mov ebx, edx; lea rcx, [ rsp + 28h ]; call inner; mov eax, ebx; add rsp, 30h; pop
            // rbx; ret
            bytes_t outer{ 0x53, 0x48, 0x83, 0xEC, 0x30, 0x8B, 0xDA, 0x48, 0x8D, 0x4C, 0x24, 0x28 };

            to( outer, { 0xE8 }, k_vm_code );
            plain( outer, { 0x8B, 0xC3, 0x48, 0x83, 0xC4, 0x30, 0x5B, 0xC3 } );

            // inner, of the VM: push rbx; sub rsp, 20h; xor ebx, ebx; call [ slot ]; add rsp, 20h; pop rbx; ret
            bytes_t inner{ 0x53, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xDB };

            to( inner, { 0xFF, 0x15 }, k_slots - ( k_vm_code - k_text ) );
            plain( inner, { 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3 } );

            auto nested{ called( outer ) };

            std::ranges::copy( inner, nested.begin( ) + k_vm_code );

            // the frames of both functions. the last field has the size in words minus one, and the saved register
            const auto framed{ [ & ](
                                   const std::uint32_t entry, const std::uint32_t begin, const std::size_t size,
                                   const std::uint8_t words ) {
                const auto at{ k_table + 0x110 + 8 * entry };

                put( nested, k_table + 12 * entry,
                     std::array{ begin, begin + static_cast< std::uint32_t >( size ), at } );
                put( nested, at,
                     std::array< std::uint8_t, 8 >{ 1, 5, 2, 0, 5, static_cast< std::uint8_t >( words << 4U | 2U ), 1,
                                                    0x30 } );
            } };

            framed( 0, k_text, outer.size( ), 5 );
            framed( 2, k_vm_code, inner.size( ), 3 );

            put( nested, k_table + 12, std::array{ k_other_function, k_other_function + 1, k_table + 0x100 } );
            put( nested,
                 0x80
                     + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories )
                     + ( std::to_underlying( binary::pe::e_directory::exceptions ) * sizeof( std::uint64_t ) )
                     + 4,
                 std::uint32_t{ 36 } );

            const auto within{ tried_in( nested ) };

            expect_equal( "a variable of the frame before: native", within.m_why, "" );
            expect_equal( "what is saved behind it is not stored", std::to_string( within.m_stores ), "0" );
            expect_equal( "nor read again", std::to_string( within.m_loads ), "0" );

            // and one of its own: push rbx; sub rsp, 20h; lea rcx, [ rsp + 18h ]; call [ slot ]; mov eax, [ rsp + 18h
            // ]; the outer one takes that: mov ebx, eax
            bytes_t own{ 0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x8D, 0x4C, 0x24, 0x18 };

            to( own, { 0xFF, 0x15 }, k_slots - ( k_vm_code - k_text ) );
            plain( own, { 0x8B, 0x44, 0x24, 0x18, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3 } );

            std::ranges::copy( own, nested.begin( ) + k_vm_code );
            put( nested, k_text + 17, std::array< std::uint8_t, 2 >{ 0x90, 0x90 } ); // instead of mov eax, ebx

            framed( 2, k_vm_code, own.size( ), 3 );

            const auto inside{ tried_in( nested ) };

            expect_equal( "a variable of the inner frame: native", inside.m_why, "" );
            expect_equal(
                "it is read after the call, and what is saved beside it", std::to_string( inside.m_loads ), "2" );

            // of the VM: sub rsp, 38h; lea rax, [ rsp + C8h ]; mov [ rsp + 30h ], rax; lea rcx, [ rsp + 28h ]; ...
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38, 0x48, 0x8D, 0x84, 0x24, 0xC8, 0,    0,
                          0,    0x48, 0x89, 0x44, 0x24, 0x30, 0x48, 0x8D, 0x4C, 0x24, 0x28 };

            to( code, { 0xE8 }, k_other_function - ( k_vm_code - k_text ) );
            plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x38, 0xC3 } ); // xor eax, eax; add rsp, 38h; ret

            bytes_t enters{ };

            to( enters, { 0xE9 }, k_vm_code );

            auto file{ called( enters ) };

            std::ranges::copy( code, file.begin( ) + k_vm_code );

            // xor eax, eax; mov dword [ rcx ], 1; ret
            put( file, k_other_function,
                 std::array< std::uint8_t, 9 >{ 0x33, 0xC0, 0xC7, 0x01, 0x01, 0x00, 0x00, 0x00, 0xC3 } );
            put( file, k_table + 4, k_other_function + 9 );

            const auto past{ tried_in( file ) };

            expect_equal( "an address past all arguments: native", past.m_why, "" );
            expect_equal( "the function is called", std::to_string( past.m_calls ), "1" );
            expect_equal( "it is not stored", std::to_string( past.m_stores ), "0" );
        }

        /// @brief a register that a called function of the program does not read is no argument, whatever the VM leaves
        ///        in it
        void check_unread( ) {
            // sub rsp, 28h; mov edx, 12345678h; call the other function; add rsp, 28h; ret
            const bytes_t left{ 0x78, 0x56, 0x34, 0x12 };

            const auto calling{ [ &left ]( const bytes_t& other ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x28, 0xBA };

                code.append_range( left );

                to( code, { 0xE8 }, k_pair );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                auto file{ beside_a_pair( code, { 0x8B, 0xD0, 0xC3 }, false ) };

                std::ranges::copy( other, file.begin( ) + k_pair );

                return tried_in( file );
            } };

            const auto is_there{
                [ &left ]( const tried_t& t ) { return !std::ranges::search( t.m_code, left ).empty( ); } };

            // mov rdx, [ rcx + 8 ]; lea eax, [ rdx + 5 ]; ret, and mov rax, [ rcx + 8 ]; lea eax, [ rdx + 5 ]; ret
            const auto unread{ calling( { 0x48, 0x8B, 0x51, 0x08, 0x8D, 0x42, 0x05, 0xC3 } ) };
            const auto read{ calling( { 0x48, 0x8B, 0x41, 0x08, 0x8D, 0x42, 0x05, 0xC3 } ) };

            expect_equal( "a register it does not read: native", unread.m_why, "" );
            expect_equal( "the function is called", std::to_string( unread.m_calls ), "1" );
            expect_true( "it is not passed", !is_there( unread ) );
            expect_equal( "one it reads: native", read.m_why, "" );
            expect_true( "it is passed", is_there( read ) );
        }

        /// @brief registers after a call that the calling convention does not preserve
        void check_lost_in_calls( ) {
            constexpr std::uint32_t k_any{ 0 };

            const auto nothing{ instructions( tried( around( { }, k_any, { 0x33, 0xC0 } ) ).m_code ).size( ) };

            // the value is lost anyway, so the code need not save it
            const auto lost{ [ & ]( const std::string& name, const bytes_t& before, const bytes_t& after ) {
                const auto code{ around( before, k_any, after ) };
                const auto got{ tried_in( called( code, { 0xC3 } ) ) };

                expect_equal( name + ": native", got.m_why, "" );
                expect_true(
                    name + ", which the caller reads: refused",
                    tried( code ).m_why.contains( "chance decides what it returns" ) );

                const auto left{ instructions( got.m_code ).size( ) };

                expect_true(
                    std::format( "{}: {} instruction(s), {} without it", name, left, nothing ), left <= nothing );
            } };

            // mov r10d, ecx; ...; mov eax, r10d
            lost( "a register calls change", { 0x44, 0x8B, 0xD1 }, { 0x41, 0x8B, 0xC2 } );
            // cmp ecx, edx; ...; setz al; movzx eax, al
            lost( "the flags", { 0x3B, 0xCA }, { 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0 } );

            check(
                {
                    // mov [ rsp + 10h ], ecx; ...; mov eax, [ rsp + 10h ]: MulDiv happens to leave it alone
                    { "the home of the called one's arguments",
                      around( { 0x89, 0x4C, 0x24, 0x10 }, k_any, { 0x8B, 0x44, 0x24, 0x10 } ), 0, "it returns" },
                    // mov ebx, ecx; mov eax, ebx; ret
                    { "a register of the caller not put back",
                      { 0x8B, 0xD9, 0x8B, 0xC3, 0xC3 },
                      0,
                      "does not restore rbx" },
                } );
        }

        /// @brief tail calls of functions in the program
        void check_last_calls( ) {
            bytes_t passes{ 0x8D, 0x0C, 0x11 };       // lea ecx, [ rcx + rdx ]
            bytes_t vector{ 0x41, 0x0F, 0x10, 0x08 }; // movups xmm1, [ r8 ]

            to( passes, { 0xE9 }, k_other_function );
            to( vector, { 0xE9 }, k_other_function );

            auto adds{ called( passes ) };

            put( adds, k_other_function, std::array< std::uint8_t, 4 >{ 0x8D, 0x41, 0x05, 0xC3 } );
            put( adds, k_table + 4, k_other_function + 4 ); // lea eax, [ rcx + 5 ]; ret

            const auto last{ tried_in( adds ) };

            expect_equal( "a function gone to at the end: native", last.m_why, "" );
            expect_equal( "it is a call", std::to_string( last.m_calls ), "1" );

            auto takes_a_vector{ called( vector ) };

            put( takes_a_vector, k_other_function,
                 std::array< std::uint8_t, 6 >{ 0x33, 0xC0, 0x0F, 0x11, 0x09, 0xC3 } );
            put( takes_a_vector, k_table + 4, k_other_function + 6 ); // xor eax, eax; movups [ rcx ], xmm1; ret

            const auto whole{ tried_in( takes_a_vector ) };

            expect_true( "it takes a whole vector: " + whole.m_why, whole.m_why.contains( "passes a vector in xmm1" ) );

            // xorps xmm1, xmm1; cvtsi2sd xmm1, ecx; divsd xmm1, [ r8 ]. the upper half is 0, so this is no vector
            bytes_t quotient{ 0x0F, 0x57, 0xC9, 0xF2, 0x0F, 0x2A, 0xC9, 0xF2, 0x41, 0x0F, 0x5E, 0x08 };

            to( quotient, { 0xE9 }, k_other_function );

            auto takes_a_quotient{ called( quotient ) };

            put( takes_a_quotient, k_other_function,
                 std::array< std::uint8_t, 6 >{ 0x33, 0xC0, 0x0F, 0x11, 0x09, 0xC3 } );
            put( takes_a_quotient, k_table + 4, k_other_function + 6 ); // the same function

            expect_equal( "a number computed in half a register", tried_in( takes_a_quotient ).m_why, "" );

            // again: sub cl, 1; jns more; mov eax, edx; ret; more: jmp again
            bytes_t round{ 0x80, 0xE9, 0x01, 0x79, 0x03, 0x8B, 0xC2, 0xC3 };

            to( round, { 0xE9 }, k_text );

            auto listed{ called( round ) };

            put( listed, k_table, k_text );
            put( listed, k_table + 4, k_text + static_cast< std::uint32_t >( round.size( ) ) );

            const auto itself{ tried_in( listed ) };

            expect_equal( "its own beginning gone to: native", itself.m_why, "" );
            expect_equal( "it is a loop", std::to_string( itself.m_calls ), "0" );

            const auto image{ emulation::c_program::load( listed ) };

            if ( !image )
                return;

            // the run of the judge goes through the loop as well, and does not mistake the function for a called one
            emulation::c_emulator        emulator{ *image, emulation::e_call_mode::oracle };
            devirt::vmprotect::c_callees callees{ *image };
            std::vector< std::uint8_t >  scratch{ };
            const auto                   run{ devirt::recovery::run_with(
                emulator, devirt::recovery::own_calls_of( callees ), k_function, { .m_arguments = { 3, 7 } }, 100,
                scratch ) };

            expect_equal( "it comes back", run.m_error, "" );
            expect_equal( "from the last time round", std::to_string( run.m_result.m_rax ), "7" );
        }

        /// @brief a call that does not return. what follows it belongs to another function
        void check_no_return( ) {
            constexpr std::uint32_t k_sleep{ 8 };

            bytes_t code{ 0x85, 0xC9, 0x74, 0x0A }; // test ecx, ecx; je out

            plain( code, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
            to( code, { 0xFF, 0x15 }, k_slots + k_sleep );
            plain( code, { 0x8B, 0xC2, 0xC3 } ); // out: mov eax, edx; ret

            // the caller, right behind it: sub rsp, 28h; call [ Sleep ]
            bytes_t           after{ 0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15 };
            const auto        end{ k_caller + 5 + static_cast< std::uint32_t >( after.size( ) ) + 4 };
            const std::size_t at{ after.size( ) };

            after.resize( at + 4 );

            put( after, at, k_slots + k_sleep - end );

            after.push_back( 0xCC );

            auto file{ called( code, after ) };

            put( file, k_table, k_caller );
            put( file, k_table + 4, end );

            expect_equal( "a call that does not come back: native", tried_in( file ).m_why, "" );
        }

        /// @brief goes to a pointer that is read in one of two branches
        /// @param called with a call instead of a jump
        [[nodiscard]] bytes_t by_pointer( ) {
            return {
                0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
                0x85, 0xD2,             // test edx, edx
                0x74, 0x05,             // je second
                0x48, 0x8B, 0x01,       // mov rax, [ rcx ]
                0xEB, 0x04,             // jmp met
                0x48, 0x8B, 0x41, 0x08, // second: mov rax, [ rcx + 8 ]
                0xEB, 0x00,             // met: jmp on
                0xFF, 0xD0,             // on: call rax
                0x83, 0xC0, 0x01,       // add eax, 1
                0x48, 0x83, 0xC4, 0x28, 0xC3,
            };
        }

        void check_pointers( ) {
            check(
                {
                    { "a pointer to a function, read on two paths", by_pointer( ), 1 },
                    // mov eax, [ rcx + 10h ]; mov edx, [ rcx + 0Ch ]; sub edx, eax; mov eax, edx; ret: the compiler
                    // would read the second first, and fail there where rcx is -1
                    { "two reads by one pointer, one of which fails first",
                      { 0x8B, 0x41, 0x10, 0x8B, 0x51, 0x0C, 0x2B, 0xD0, 0x8B, 0xC2, 0xC3 } },
                } );
        }

        /// @brief an encoded pointer to a function, as from EncodePointer. it is called right after it was decoded, or
        ///        after two branches that decode one each
        void check_encoded_pointers( ) {
            // sub rsp, 28h; mov r8, [ rdx ]; mov rax, [ rcx ]; xor rax, r8; mov ecx, r8d; ror rax, cl; call rax; add
            // eax, 1; add rsp, 28h; ret
            const auto called_at_once{
                tried( { 0x48, 0x83, 0xEC, 0x28, 0x4C, 0x8B, 0x02, 0x48, 0x8B, 0x01, 0x49, 0x33, 0xC0, 0x41, 0x8B,
                         0xC8, 0x48, 0xD3, 0xC8, 0xFF, 0xD0, 0x83, 0xC0, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ) };

            expect_equal( "an encoded pointer to a function: native", called_at_once.m_why, "" );
            expect_equal( "an encoded pointer to a function: called", std::to_string( called_at_once.m_calls ), "1" );

            // sub rsp, 28h; test r8d, r8d; je other; mov rax, [ rcx ]; xor rax, [ rdx ]; jmp met; other: mov rax, [ rcx
            // + 8 ]; not rax; met: jmp on; on: call rax; add rsp, 28h; ret
            const auto after_two{ tried( { 0x48, 0x83, 0xEC, 0x28, 0x45, 0x85, 0xC0, 0x74, 0x08, 0x48, 0x8B,
                                           0x01, 0x48, 0x33, 0x02, 0xEB, 0x07, 0x48, 0x8B, 0x41, 0x08, 0x48,
                                           0xF7, 0xD0, 0xEB, 0x00, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ) };

            expect_equal( "one of two encoded: native", after_two.m_why, "" );
            expect_equal( "one of two encoded: paths join", std::to_string( after_two.m_places ), "1" );

            // sub rsp, 28h; xor eax, eax; test r8d, r8d; je met; mov rax, [ rcx ]; met: jmp on; on: test rax, rax; je
            // out; call rax; out: add rsp, 28h; ret
            const auto or_none{
                tried( { 0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0x45, 0x85, 0xC0, 0x74, 0x03, 0x48, 0x8B, 0x01,
                         0xEB, 0x00, 0x48, 0x85, 0xC0, 0x74, 0x02, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ) };

            expect_equal( "a function or none: native", or_none.m_why, "" );
            expect_equal( "a function or none: in one try", std::to_string( or_none.m_tries ), "1" );

            // sub rsp, 28h; lea rax, [ rip ]; add rax, [ rcx ]; call rax; add rsp, 28h; ret
            const auto of_image{ tried( { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00,
                                          0x48, 0x03, 0x01, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ) };

            expect_true(
                "a place near the code: " + of_image.m_why, of_image.m_why.contains( "depends on the input" ) );
        }

        /// @brief a large frame with addresses passed to others, and a number that happens to be close to one of them
        void check_large_frame( ) {
            // sub rsp, 12158h; mov [ rsp + 30h ], ecx; lea rcx, [ rsp + 30h ]; lea rdx, [ rsp + 12000h ]; call [ slot 0
            // ]; mov eax, [ rsp + 30h ]; add rsp, 12158h; ret
            bytes_t code{ 0x48, 0x81, 0xEC, 0x58, 0x21, 0x01, 0x00, 0x89, 0x4C, 0x24, 0x30, 0x48,
                          0x8D, 0x4C, 0x24, 0x30, 0x48, 0x8D, 0x94, 0x24, 0x00, 0x20, 0x01, 0x00 };

            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x8B, 0x44, 0x24, 0x30, 0x48, 0x81, 0xC4, 0x58, 0x21, 0x01, 0x00, 0xC3 } );

            const auto large{ tried_in( called( code ) ) };

            expect_equal( "a frame of 74 KiB: native", large.m_why, "" );
            expect_equal( "a frame of 74 KiB: read again after the call", std::to_string( large.m_loads ), "1" );

            // lea eax, [ rcx + 5AD00000h ]; ret: as the low half of an address of the emulated stack is
            const auto by_chance{ tried( { 0x8D, 0x81, 0x00, 0x00, 0xD0, 0x5A, 0xC3 } ) };

            expect_equal( "a number that is no address: native", by_chance.m_why, "" );
        }

        /// @brief writes a buffer in the frame backwards from its end, like a number that is converted to text
        [[nodiscard]] bytes_t written_backwards( ) {
            return {
                0x48, 0x83, 0xEC, 0x28,       // sub rsp, 28h
                0x0F, 0xB6, 0xC9,             // movzx ecx, cl
                0x4C, 0x8D, 0x4C, 0x24, 0x20, // lea r9, [ rsp + 20h ]
                0x49, 0x83, 0xE9, 0x01,       // again: sub r9, 1
                0x41, 0x88, 0x09,             // mov [ r9 ], cl
                0xD1, 0xE9,                   // shr ecx, 1
                0x75, 0xF5,                   // jne again
                0x41, 0x0F, 0xB6, 0x01,       // movzx eax, byte [ r9 ]
                0x0F, 0xB6, 0x54, 0x24, 0x1F, // movzx edx, byte [ rsp + 1Fh ]
                0x8D, 0x04, 0xC2,             // lea eax, [ rdx + rax * 8 ]
                0x48, 0x83, 0xC4, 0x28, 0xC3, // add rsp, 28h; ret
            };
        }

        /// @brief overwrites the low byte of a register with an address in the frame
        [[nodiscard]] bytes_t byte_in_an_address( ) {
            return {
                0x48, 0x8B, 0xC2,             // mov rax, rdx
                0x45, 0x85, 0xC0,             // test r8d, r8d
                0x74, 0x07,                   // je met
                0x48, 0x8D, 0x44, 0x24, 0xF0, // lea rax, [ rsp - 10h ]
                0x8A, 0xC1,                   // mov al, cl
                0xEB, 0x00,                   // met: jmp on
                0x0F, 0xB6, 0xC0, 0xC3,       // on: movzx eax, al; ret
            };
        }

        /// @brief the same with only four bits of the input
        [[nodiscard]] bytes_t four_bits_in_an_address( ) {
            return {
                0x48, 0x8D, 0x44, 0x24, 0xF0, // lea rax, [ rsp - 10h ]
                0x80, 0xE1, 0x0F,             // and cl, 0Fh
                0x8A, 0xC1, 0xC3,             // mov al, cl; ret
            };
        }

        /// @brief a called function fills a variable that has a stack cookie behind it
        [[nodiscard]] bytes_t guarded( ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38 }; // sub rsp, 38h

            to( code, { 0x48, 0x8B, 0x05 }, k_data );        // mov rax, [ cookie ]
            plain( code, { 0x48, 0x33, 0xC4 } );             // xor rax, rsp
            plain( code, { 0x48, 0x89, 0x44, 0x24, 0x28 } ); // mov [ rsp + 28h ], rax
            plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x20 } ); // lea rcx, [ rsp + 20h ]
            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x48, 0x8B, 0x4C, 0x24, 0x28 } ); // mov rcx, [ rsp + 28h ]
            plain( code, { 0x48, 0x33, 0xCC } );             // xor rcx, rsp
            to( code, { 0x48, 0x3B, 0x0D }, k_data );        // cmp rcx, [ cookie ]
            plain( code, { 0x75, 0x09 } );                   // jne bad
            plain( code, { 0x8B, 0x44, 0x24, 0x20 } );       // mov eax, [ rsp + 20h ]
            plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } ); // add rsp, 38h; ret
            plain( code, { 0xB9, 0x02, 0, 0, 0 } );          // bad: mov ecx, 2
            plain( code, { 0xCD, 0x29 } );                   // int 29h

            return code;
        }

        void check_frame_addresses( ) {
            check(
                {
                    { "what guards the frame is left as it is", guarded( ) },
                    // mov eax, [ rcx - 208h ]; add eax, edx; ret
                    { "an object that begins before what points to it",
                      { 0x8B, 0x81, 0xF8, 0xFD, 0xFF, 0xFF, 0x03, 0xC2, 0xC3 } },
                    { "a buffer filled from its end", written_backwards( ), 1 },
                    { "a byte put into an address of the frame", byte_in_an_address( ), 1 },
                    { "four bits put into one that is left over", four_bits_in_an_address( ) },
                } );

            // with sub r9, 1 and with add r9, -1
            for ( const auto kind : { std::uint8_t{ 0xE9 }, std::uint8_t{ 0xC1 } } ) {
                const auto by{ static_cast< std::uint8_t >( kind == 0xE9 ? 1 : 0xFF ) };

                // sub rsp, 28h; movzx ecx, cl; mov r9, rsp; again: one down; shr ecx, 1; jne again; mov [ rdx ], r9;
                // add rsp, 28h; ret
                bytes_t below{ 0x48, 0x83, 0xEC, 0x28, 0x0F, 0xB6, 0xC9, 0x4C, 0x8B, 0xCC };

                plain( below, { 0x49, 0x83, kind, by, 0xD1, 0xE9, 0x75, 0xF8, 0x4C, 0x89, 0x0A } );
                plain( below, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                const auto image{ emulation::c_program::load( called( below ) ) };

                diagnostics::c_journal log{ };

                const auto lifted{ devirt::recovery::blocks::lift( *image, k_function, nullptr, log ) };
                const auto why{ lifted ? std::string{ } : lifted.error( ).m_why };

                expect_true(
                    "an address below the frame given away: " + why,
                    why.contains( "from an address that depends on the input" ) );
            }
        }

        /// @brief functions that need a particular input to do anything
        void check_first_inputs( ) {
            constexpr std::uint32_t k_next{ 16 };

            // sub rsp, 28h; again: call [ next ]; test rax, rax; je out; mov dword [ rax ], 1; jmp again; out: add rsp,
            // 28h; ret
            bytes_t list{ 0x48, 0x83, 0xEC, 0x28 };

            to( list, { 0xFF, 0x15 }, k_slots + k_next );
            plain( list, { 0x48, 0x85, 0xC0, 0x74, 0x08, 0xC7, 0x00, 0x01, 0, 0, 0, 0xEB, 0xED } );
            plain( list, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            // push rbx; push rsi; sub rsp, 28h; mov rbx, rcx; mov rsi, rdx; again: cmp rbx, rsi; je out; mov rcx, rbx;
            // call [ slot 0 ]; add rbx, 170h; jmp again; out: add rsp, 28h; pop rsi; pop rbx; ret
            bytes_t range{ 0x53, 0x56, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0xD9, 0x48, 0x8B, 0xF2 };

            plain( range, { 0x48, 0x3B, 0xDE, 0x74, 0x12, 0x48, 0x8B, 0xCB } );
            to( range, { 0xFF, 0x15 }, k_slots );
            plain( range, { 0x48, 0x81, 0xC3, 0x70, 0x01, 0, 0, 0xEB, 0xE9 } );
            plain( range, { 0x48, 0x83, 0xC4, 0x28, 0x5E, 0x5B, 0xC3 } );

            check(
                {
                    // mov eax, [ rcx ]; again: cmp eax, edx; jge out; add eax, eax; jmp again; out: ret
                    { "a number doubled until it is enough, for ever where it is 0",
                      { 0x8B, 0x01, 0x39, 0xD0, 0x7D, 0x04, 0x01, 0xC0, 0xEB, 0xF8, 0xC3 },
                      2 },
                    // lea eax, [ rdx - 1 ]; cdqe; mov byte [ rcx + rax ], 0; ret
                    { "a length that is no pointer", { 0x8D, 0x42, 0xFF, 0x48, 0x98, 0xC6, 0x04, 0x01, 0, 0xC3 } },
                    { "a list a called function goes through", list, 1 },
                    { "a range that ends where an argument points", range, 2 },
                } );
        }

        /// @brief code that saves a register has unwind information for it
        void check_unwound( ) {
            // mov eax, ecx; mov r8d, edx; cdq; idiv r8d; ret
            const auto divides{ tried( { 0x8B, 0xC1, 0x44, 0x8B, 0xC2, 0x99, 0x41, 0xF7, 0xF8, 0xC3 } ) };

            expect_equal( "a division: native", divides.m_why, "" );
            expect_true( "an exception gets through it", divides.m_unwound );
        }

        /// @brief the number of locked instructions in the new code for @p code
        [[nodiscard]] std::size_t changes_at_once( const bytes_t& code ) {
            const auto is_one{ []( const auto& i ) {
                const auto in_memory{ std::ranges::any_of( i.operands( ), []( const auto& op ) {
                    return op.m_kind == arch::x64::e_operand_kind::memory;
                } ) };

                return in_memory && ( i.m_locked || i.m_mnemonic == arch::x64::e_mnemonic::xchg );
            } };

            return static_cast< std::size_t >( std::ranges::count_if( instructions( tried( code ).m_code ), is_one ) );
        }

        /// @brief a function that ends the program in one branch: test ecx, ecx; je out; mov ecx, edx; @p end; out: ...
        ///        the new code has to give the same reason
        void check_ends( ) {
            const std::vector< std::pair< std::string, bytes_t > > cases{ { "a fast fail", { 0xCD, 0x29 } },
                                                                          { "no instruction", { 0x0F, 0x0B } },
                                                                          { "a breakpoint", { 0xCC } } };

            for ( const auto& [ name, end ] : cases ) {
                bytes_t code{ 0x85, 0xC9, 0x74, static_cast< std::uint8_t >( 2 + end.size( ) ), 0x8B, 0xCA };

                code.append_range( end );

                plain( code, { 0xB8, 0x05, 0, 0, 0, 0xC3 } );

                const auto got{ tried( code ) };

                expect_equal( name + ": native", got.m_why, "" );
            }

            // movzx eax, cl; cmp eax, 4; jae out; cmp eax, 5; jae never; inc eax; ret; never: mov rax, [ rsp + rax * 8
            // + 8 ]; ret; out: xor eax, eax; ret
            expect_equal(
                "a read of the stack that is never reached: native",
                tried( { 0x0F, 0xB6, 0xC1, 0x83, 0xF8, 0x04, 0x73, 0x0E, 0x83, 0xF8, 0x05, 0x73, 0x03,
                         0xFF, 0xC0, 0xC3, 0x48, 0x8B, 0x44, 0xC4, 0x08, 0xC3, 0x33, 0xC0, 0xC3 } )
                    .m_why,
                "" );

            // the reason is in ecx
            const auto image{ emulation::c_program::load(
                called( { 0x85, 0xC9, 0x74, 0x04, 0x8B, 0xCA, 0xCD, 0x29, 0xB8, 0x05, 0, 0, 0, 0xC3 } ) ) };

            diagnostics::c_journal log{ };

            const auto lifted{ devirt::recovery::blocks::lift( *image, k_function, nullptr, log ) };

            expect_equal( "a fast fail: recovered", lifted ? "" : lifted.error( ).m_why, "" );

            if ( !lifted )
                return;

            const auto& nodes{ ( *lifted )->m_tree.nodes( ) };
            const auto  failed{
                std::ranges::find( nodes, arch::e_trap::fail_fast, &devirt::model::c_effect_tree::node_t::m_trap ) };

            expect_true( "a fast fail: an end of its own", failed != nodes.end( ) );

            if ( failed != nodes.end( ) && failed->m_rax != symbolic::k_none )
                expect_equal( "a fast fail: its reason", ( *lifted )->m_arena.print( failed->m_rax, 100 ), "(rdx).32" );
            else
                expect_true( "a fast fail: a reason", false );
        }

        /// @brief a program where another function begins right behind @p code
        /// @param head of the unwind data of that function
        [[nodiscard]] bytes_t running_into( bytes_t code, const bytes_t& next, const std::uint32_t head = 1 ) {
            constexpr std::uint32_t k_head{ k_table + 0x110 };

            const auto begin{ k_text + static_cast< std::uint32_t >( code.size( ) ) };

            code.append_range( next );

            auto out{ called( code ) };

            list_functions(
                out, { { begin, begin + static_cast< std::uint32_t >( next.size( ) ) },
                       { k_other_function, k_other_function + 1 } } );
            put( out, k_table + 8, k_head );
            put( out, k_head, head );

            return out;
        }

        /// @brief paths that run into the next function. only after a call that does not return is the frame still
        ///        there
        void check_past_the_end( ) {
            constexpr std::uint32_t k_chained_head{ 0x21 };

            // sub rsp, 38h; test ecx, ecx; je over; mov eax, 5; add rsp, 38h; ret; over: ...
            const auto over{ []( const bytes_t& then ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x38, 0x85, 0xC9, 0x74, 0x0A, 0xB8,
                              0x05, 0,    0,    0,    0x48, 0x83, 0xC4, 0x38, 0xC3 };

                code.append_range( then );

                return code;
            } };

            const auto calls{ [ & ]( const bytes_t& then ) {
                auto code{ over( { } ) };

                to( code, { 0xFF, 0x15 }, k_slots + 8 );

                code.append_range( then );

                return code;
            } };

            const bytes_t with_the_frame{ 0xB8, 0x4D, 0, 0, 0, 0x48, 0x83, 0xC4, 0x38, 0xC3 }; // mov eax, 77; ...
            const bytes_t without{ 0xB8, 0x4D, 0, 0, 0, 0xC3 };

            // push rbx; sub rsp, 20h; mov eax, 77; add rsp, 20h; pop rbx; ret
            const bytes_t with_its_own{ 0x53, 0x48, 0x83, 0xEC, 0x20, 0xB8, 0x4D, 0,
                                        0,    0,    0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3 };

            auto with_a_variable{ calls( { } ) };

            to( with_a_variable, { 0x89, 0x05 }, k_data ); // mov [ data ], eax; nop

            with_a_variable.push_back( 0x90 );

            struct past_t {
                std::string m_name{ };
                bytes_t     m_file{ };
                std::size_t m_lost{ };
            };

            const std::vector< past_t > cases{
                { "behind a call", running_into( calls( { 0x90 } ), with_the_frame ), 1 },
                { "without padding", running_into( calls( { 0x89, 0x4C, 0x24, 0x40 } ), with_the_frame ), 0 },
                { "behind a call and a variable", running_into( with_a_variable, with_the_frame ), 0 },
                { "with the frame closed", running_into( calls( { 0x48, 0x83, 0xC4, 0x38, 0x90 } ), without ), 0 },
                { "into a part of the same", running_into( calls( { 0x90 } ), with_the_frame, k_chained_head ), 0 },
                { "without a call", running_into( over( { 0x90 } ), with_the_frame ), 0 },
                { "behind a call by a pointer", running_into( over( { 0xFF, 0xD2, 0x90 } ), with_the_frame ), 0 },
                { "without padding, to its end", running_into( calls( { } ), with_its_own ), 1 },
            };

            for ( const auto& [ name, file, lost ] : cases ) {
                const auto got{ tried_in( file ) };

                expect_equal(
                    "past the end, " + name + ": paths lost in a call", std::to_string( got.m_lost ),
                    std::to_string( lost ) );
                expect_equal( "past the end, " + name + ": native", got.m_why, "" );
                expect_true(
                    "past the end, " + name + ": judged behind the call", got.m_goes_on == ( got.m_calls > lost ) );
            }

            // sub rsp, 38h; call [ slot1 ]; test eax, eax; je over; add rsp, 38h; ret; over: call [ slot1 ]
            bytes_t twice{ 0x48, 0x83, 0xEC, 0x38 };

            to( twice, { 0xFF, 0x15 }, k_slots + 8 );
            plain( twice, { 0x85, 0xC0, 0x74, 0x05, 0x48, 0x83, 0xC4, 0x38, 0xC3 } );
            to( twice, { 0xFF, 0x15 }, k_slots + 8 );

            const auto got{ tried_in( running_into( twice, with_its_own ) ) };

            expect_equal( "past the end, where another call comes back", std::to_string( got.m_lost ), "1" );
            expect_equal( "past the end, where another call comes back: native", got.m_why, "" );
        }

        /// @brief compares the first word of the image with a constant. the constant follows the displacement, so
        ///        without its size the address would be before the image
        void check_first_word( ) {
            constexpr std::uint32_t k_number{ 2 }; ///< its size

            bytes_t code{ };

            to( code, { 0x66, 0x81, 0x3D }, 0U - k_number );                         // cmp word [ image ], 'MZ'
            plain( code, { 0x4D, 0x5A, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 } ); // sete al; movzx eax, al; ret

            const auto got{ tried( code ) };

            expect_equal( "the first word of the image: native", got.m_why, "" );
            expect_equal( "it is read", std::to_string( got.m_loads ), "1" );
        }

        /// @brief a change that is atomic for other threads stays atomic
        void check_atomics( ) {
            const std::vector< std::pair< std::string, bytes_t > > cases{
                { "an exchange, without the prefix", { 0x87, 0x11, 0x8B, 0xC2, 0xC3 } },  // xchg [ rcx ], edx; ...
                { "bits set", { 0xF0, 0x83, 0x09, 0x02, 0xC3 } },                         // lock or [ rcx ], 2
                { "a number added", { 0xF0, 0x0F, 0xC1, 0x11, 0x8D, 0x42, 0x01, 0xC3 } }, // lock xadd [ rcx ], edx
                // mov eax, r8d; lock cmpxchg [ rcx ], edx; ret
                { "one taken if it is as expected", { 0x41, 0x8B, 0xC0, 0xF0, 0x0F, 0xB1, 0x11, 0xC3 } },
                // lock btc [ rcx ], 3; setc al; movzx eax, al; ret
                { "a bit turned over", { 0xF0, 0x0F, 0xBA, 0x39, 0x03, 0x0F, 0x92, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 } },
            };

            for ( const auto& [ name, code ] : cases ) {
                expect_equal( name + ": native", tried( code ).m_why, "" );
                expect_equal( name + ": at once", std::to_string( changes_at_once( code ) ), "1" );
            }
        }

        /// @brief cmps and scas with a repeat prefix
        void check_repeated_comparisons( ) {
            // push rdi; mov rdi, rcx; xor eax, eax; or rcx, -1; repne scasb; not rcx; lea rax, [ rcx - 1 ]; pop rdi;
            // ret
            const bytes_t length{ 0x57, 0x48, 0x8B, 0xF9, 0x33, 0xC0, 0x48, 0x83, 0xC9, 0xFF, 0xF2,
                                  0xAE, 0x48, 0xF7, 0xD1, 0x48, 0x8D, 0x41, 0xFF, 0x5F, 0xC3 };
            // push rsi; push rdi; mov rsi, rcx; mov rdi, rdx; mov rcx, r8; xor eax, eax; repe cmpsb; je same; sbb eax,
            // eax; or eax, 1; same: pop rdi; pop rsi; ret
            const bytes_t order{ 0x56, 0x57, 0x48, 0x8B, 0xF1, 0x48, 0x8B, 0xFA, 0x49, 0x8B, 0xC8, 0x33, 0xC0,
                                 0xF3, 0xA6, 0x74, 0x05, 0x1B, 0xC0, 0x83, 0xC8, 0x01, 0x5F, 0x5E, 0xC3 };
            // push rdi; mov rdi, rcx; mov eax, edx; mov rcx, r8; test rcx, rcx; je nowhere; repne scasw; jne nowhere;
            // lea rax, [ rdi - 2 ]; pop rdi; ret; nowhere: xor eax, eax; pop rdi; ret
            const bytes_t find{ 0x57, 0x48, 0x8B, 0xF9, 0x8B, 0xC2, 0x49, 0x8B, 0xC8, 0x48,
                                0x85, 0xC9, 0x74, 0x0B, 0xF2, 0x66, 0xAF, 0x75, 0x06, 0x48,
                                0x8D, 0x47, 0xFE, 0x5F, 0xC3, 0x33, 0xC0, 0x5F, 0xC3 };

            for ( const auto& [ name, code ] :
                  { std::pair{ "the length of a string", length }, std::pair{ "which of two is less", order },
                    std::pair{ "a word looked for", find } } ) {
                const auto got{ tried( code ) };

                expect_equal( std::format( "{}: native", name ), got.m_why, "" );
                expect_true( std::format( "{}: it is a loop", name ), got.m_loads != 0 && got.m_places != 0 );
            }

            // push rdi; mov eax, 636261h; push rax; mov rdi, rsp; mov ecx, 8; mov al, 63h; repne scasb; mov eax, ecx;
            // pop rcx; pop rdi; ret
            const auto known{ tried( { 0x57, 0xB8, 0x61, 0x62, 0x63, 0x00, 0x50, 0x48, 0x89, 0xE7, 0xB9, 0x08,
                                       0x00, 0x00, 0x00, 0xB0, 0x63, 0xF2, 0xAE, 0x8B, 0xC1, 0x59, 0x5F, 0xC3 } ) };

            expect_equal( "in what is known: native", known.m_why, "" );
            expect_true( "nothing is left of it", known.m_loads == 0 && known.m_places == 0 && known.m_ends == 1 );

            // push rdi; mov rdi, rcx; repne scasb of [ edi ]; pop rdi; ret
            expect_true(
                "with 32-bit addresses",
                tried( { 0x57, 0x48, 0x8B, 0xF9, 0x67, 0xF2, 0xAE, 0x5F, 0xC3 } ).m_why.contains( "not modelled" ) );
        }

        /// @brief fences stay in the new code
        void check_fences( ) {
            for ( const auto& [ name, fence ] : { std::pair{ "mfence", bytes_t{ 0x0F, 0xAE, 0xF0 } },
                                                  std::pair{ "sfence", bytes_t{ 0x0F, 0xAE, 0xF8 } } } ) {
                bytes_t code{ 0x89, 0x11 }; // mov [ rcx ], edx

                code.append_range( fence );
                code.append_range( bytes_t{ 0x8B, 0x01, 0xC3 } ); // mov eax, [ rcx ]; ret

                const auto got{ tried( code ) };

                expect_equal( std::format( "{}: native", name ), got.m_why, "" );
                expect_true( std::format( "{} is kept", name ), std::ranges::contains_subrange( got.m_code, fence ) );
                expect_true( std::format( "{}: memory is read again behind it", name ), got.m_loads == 1 );
            }
        }

        /// @brief loop and jrcxz are refused, and do not make the lifter run forever
        void check_jumps_by_rcx( ) {
            constexpr std::string_view k_why{ "it has a jump that is not modelled" };

            check(
                {
                    { "loop", { 0x33, 0xC0, 0xE2, 0xFC, 0xC3 }, 0, std::string{ k_why } }, // xor eax, eax; loop -2; ret
                    { "loope", { 0x33, 0xC0, 0xE1, 0xFC, 0xC3 }, 0, std::string{ k_why } }, // the same with ZF
                    { "jrcxz", { 0x33, 0xC0, 0xE3, 0x02, 0x8B, 0xC1, 0xC3 }, 0, std::string{ k_why } },
                } );
        }

        [[nodiscard]] bool asks( const tried_t& of, const arch::x64::e_mnemonic what ) {
            return std::ranges::contains( instructions( of.m_code ), what, &arch::x64::instruction_t::m_mnemonic );
        }

        /// @brief instructions with floating-point numbers stay as they are in the new code
        void check_floating_point( ) {
            // movups xmm0, [ rcx ]; movups xmm1, [ rcx ]; movhps xmm0, [ rdx ]; movlps xmm1, [ rdx + 8 ]; movlps [ r8
            // ], xmm0; movhps [ r8 + 8 ], xmm0; movhps [ r8 + 10h ], xmm1; movlps [ r8 + 18h ], xmm1; xor eax, eax; ret
            const auto halves{ tried( { 0x0F, 0x10, 0x01, 0x0F, 0x10, 0x09, 0x0F, 0x16, 0x02, 0x0F, 0x12, 0x4A,
                                        0x08, 0x41, 0x0F, 0x13, 0x00, 0x41, 0x0F, 0x17, 0x40, 0x08, 0x41, 0x0F,
                                        0x17, 0x48, 0x10, 0x41, 0x0F, 0x13, 0x48, 0x18, 0x33, 0xC0, 0xC3 } ) };

            expect_equal( "halves of a vector and memory: native", halves.m_why, "" );
            expect_equal( "each half is stored", std::to_string( halves.m_stores ), "4" );

            struct kept_t {
                std::string m_name{ };
                bytes_t     m_code{ };
                bytes_t     m_kept{ }; ///< the part of it that has to be in the new code
            };

            // the result is passed to a call, because a function without calls would preserve more registers than the
            // new code does
            const std::vector< kept_t > cases{
                // pxor xmm0, xmm0; cvtsi2sd xmm0, ecx; mulsd xmm0, [ rdx ]; cvttsd2si ecx, xmm0
                { "a product with memory",
                  { 0x66, 0x0F, 0xEF, 0xC0, 0xF2, 0x0F, 0x2A, 0xC1, 0xF2, 0x0F, 0x59, 0x02, 0xF2, 0x0F, 0x2C, 0xC8 },
                  { 0xF2, 0x0F, 0x59 } },
                // the same with [ r8 ]
                { "at a register with a prefix",
                  { 0x66, 0x0F, 0xEF, 0xC0, 0xF2, 0x0F, 0x2A, 0xC1, 0xF2, 0x41, 0x0F, 0x59, 0x00, 0xF2, 0x0F, 0x2C,
                    0xC8 },
                  { 0xF2, 0x40, 0x0F, 0x59 } },
                // pxor xmm0, xmm0; cvtsi2sd xmm0, qword [ rdx ]; sqrtsd xmm0, xmm0; cvttsd2si rcx, xmm0
                { "an integer in memory",
                  { 0x66, 0x0F, 0xEF, 0xC0, 0xF2, 0x48, 0x0F, 0x2A, 0x02, 0xF2, 0x0F, 0x51, 0xC0, 0xF2, 0x48, 0x0F,
                    0x2C, 0xC8 },
                  { 0xF2, 0x0F, 0x51 } },
                // movsd xmm0, [ rcx ]; comisd xmm0, [ rdx ]; seta cl; movzx ecx, cl
                { "a comparison",
                  { 0xF2, 0x0F, 0x10, 0x01, 0x66, 0x0F, 0x2F, 0x02, 0x0F, 0x97, 0xC1, 0x0F, 0xB6, 0xC9 },
                  { 0x66, 0x0F, 0x2F } },
                // vmovd xmm0, ecx; vpinsrd xmm0, xmm0, edx, 1; vmovq rcx, xmm0
                { "a part put in",
                  { 0xC5, 0xF9, 0x6E, 0xC1, 0xC4, 0xE3, 0x79, 0x22, 0xC2, 0x01, 0xC4, 0xE1, 0xF9, 0x7E, 0xC1 },
                  { 0x22 } },
                // vmovd xmm0, ecx; vpaddsw xmm0, xmm0, [ r8 ]; vmovd ecx, xmm0
                { "memory at a register with a prefix of three bytes",
                  { 0xC5, 0xF9, 0x6E, 0xC1, 0xC4, 0xC1, 0x79, 0xED, 0x00, 0xC5, 0xF9, 0x7E, 0xC1 },
                  { 0xC4, 0xE1 } },
                // vmovss xmm0, dword [ rcx ]; vaddss xmm0, xmm0, [ rdx ]; vmovd ecx, xmm0
                { "a sum in the later form",
                  { 0xC5, 0xFA, 0x10, 0x01, 0xC5, 0xFA, 0x58, 0x02, 0xC5, 0xF9, 0x7E, 0xC1 },
                  { 0x58 } },
                // movq xmm0, rcx; movq xmm1, rdx; pshufb xmm0, xmm1; movq rcx, xmm0
                { "bytes chosen by the input",
                  { 0x66, 0x48, 0x0F, 0x6E, 0xC1, 0x66, 0x48, 0x0F, 0x6E, 0xCA,
                    0x66, 0x0F, 0x38, 0x00, 0xC1, 0x66, 0x48, 0x0F, 0x7E, 0xC1 },
                  { 0x0F, 0x38, 0x00 } },
                // movapd xmm5, xmm2; mulsd xmm5, [ rdx ]; cvttsd2si ecx, xmm5
                { "a copy of a whole register it was given",
                  { 0x66, 0x0F, 0x28, 0xEA, 0xF2, 0x0F, 0x59, 0x2A, 0xF2, 0x0F, 0x2C, 0xCD },
                  { 0xF2, 0x0F, 0x59 } },
                // movsd [ rsp + 20h ], xmm6; cvtsi2sd xmm6, ecx; cvttsd2si ecx, xmm6; movlpd xmm6, [ rsp + 20h ]
                { "half of a register kept over",
                  { 0xF2, 0x0F, 0x11, 0x74, 0x24, 0x20, 0xF2, 0x0F, 0x2A, 0xF1,
                    0xF2, 0x0F, 0x2C, 0xCE, 0x66, 0x0F, 0x12, 0x74, 0x24, 0x20 },
                  { 0xF2, 0x0F, 0x2C } },
                // rorx ecx, edx, 7
                { "a turn without flags", { 0xC4, 0xE3, 0x7B, 0xF0, 0xCA, 0x07 }, { 0xF0 } },
            };

            for ( const auto& [ name, code, kept ] : cases ) {
                const auto got{ tried( around( code, 0, { } ) ) };

                expect_equal( name + ": native", got.m_why, "" );
                expect_true( name + ": kept", !std::ranges::search( got.m_code, kept ).empty( ) );
            }
        }

        /// @brief non-temporal stores become ordinary ones
        void check_stores_past_the_cache( ) {
            // and rcx, -10h; prefetchnta [ rdx ]; movups xmm0, [ rdx ]; then the stores to [ rcx ] and behind it, and
            // xmm1 read back from there; movups [ r9 ], xmm1; sfence; xor eax, eax; ret
            const auto with{ []( const bytes_t& moves ) {
                bytes_t code{ 0x48, 0x83, 0xE1, 0xF0, 0x0F, 0x18, 0x02, 0x0F, 0x10, 0x02 };

                code.append_range( moves );
                code.append_range( bytes_t{ 0x41, 0x0F, 0x11, 0x09, 0x0F, 0xAE, 0xF8, 0x33, 0xC0, 0xC3 } );

                return tried( code );
            } };

            // movaps [ rcx ], xmm0; movdqa [ rcx + 10h ], xmm0; movapd [ rcx + 20h ], xmm0; mov [ rcx + 30h ], r8;
            // movdqa xmm1, [ rcx + 20h ]
            const auto plainly{ with( { 0x0F, 0x29, 0x01, 0x66, 0x0F, 0x7F, 0x41, 0x10, 0x66, 0x0F, 0x29,
                                        0x41, 0x20, 0x4C, 0x89, 0x41, 0x30, 0x66, 0x0F, 0x6F, 0x49, 0x20 } ) };

            expect_equal( "stores through the cache: native", plainly.m_why, "" );

            const std::pair< std::string_view, bytes_t > past[]{
                // movntps; movntdq; movntpd; movnti; movntdqa
                { "past the cache", { 0x0F, 0x2B, 0x01, 0x66, 0x0F, 0xE7, 0x41, 0x10, 0x66, 0x0F, 0x2B, 0x41,
                                      0x20, 0x4C, 0x0F, 0xC3, 0x41, 0x30, 0x66, 0x0F, 0x38, 0x2A, 0x49, 0x20 } },
                // vmovntps; vmovntdq; vmovntpd; movnti; vmovntdqa
                { "past the cache, in the later form",
                  { 0xC5, 0xF8, 0x2B, 0x01, 0xC5, 0xF9, 0xE7, 0x41, 0x10, 0xC5, 0xF9, 0x2B, 0x41,
                    0x20, 0x4C, 0x0F, 0xC3, 0x41, 0x30, 0xC4, 0xE2, 0x79, 0x2A, 0x49, 0x20 } },
            };

            for ( const auto& [ name, moves ] : past ) {
                const auto got{ with( moves ) };

                expect_equal( std::format( "stores {}: native", name ), got.m_why, "" );
                expect_true( std::format( "stores {}: the same code", name ), got.m_code == plainly.m_code );
            }
        }

        /// @brief imported functions the new code cannot call: one that takes whole vectors by its name, nobody knows
        ///        how many, and setjmp, which comes back
        void check_calls_refused( ) {
            constexpr std::string_view k_name{ "MulDiv" };

            for ( const auto& [ name, reason ] : {
                      std::pair{ k_name, "" },
                      std::pair{ std::string_view{ "Mul@@8" }, "Mul@@8, which takes whole vectors" },
                      std::pair{ std::string_view{ "setjmp" }, "setjmp, which comes back a second time" },
                  } ) {
                auto       file{ called( around( { }, 0, { } ) ) };
                const auto at{ std::ranges::search( file, k_name ) };

                std::ranges::copy( name, at.begin( ) );

                const auto why{ tried_in( file ).m_why };

                expect_true( std::format( "{}: {}", name, why ), why.empty( ) == ( name == k_name ) );
                expect_true( std::format( "{}: the reason", name ), why.contains( reason ) );
            }
        }

        /// @brief functions that pass the address of their own arguments to others, or read them through a pointer
        void check_arguments_in_place( ) {
            // mov [ rsp + 10h ], rdx; mov [ rsp + 18h ], r8; mov [ rsp + 20h ], r9; then the rest
            const auto keeps{ []( const bytes_t& rest ) {
                bytes_t out{ 0x48, 0x89, 0x54, 0x24, 0x10, 0x4C, 0x89, 0x44, 0x24, 0x18, 0x4C, 0x89, 0x4C, 0x24, 0x20 };

                out.append_range( rest );

                return out;
            } };

            check(
                {
                    // mov [ rsp + 48h ], rdx; mov [ rsp + 50h ], r8; mov [ rsp + 58h ], r9; lea rdx, [ rsp + 48h ]
                    { "a list of them", around(
                                            { 0x48, 0x89, 0x54, 0x24, 0x48, 0x4C, 0x89, 0x44, 0x24, 0x50,
                                              0x4C, 0x89, 0x4C, 0x24, 0x58, 0x48, 0x8D, 0x54, 0x24, 0x48 },
                                            0, { } ) },
                    // and ecx, 7; mov eax, [ rsp + rcx * 8 + 10h ]; ret
                    { "one the input chooses", keeps( { 0x83, 0xE1, 0x07, 0x8B, 0x44, 0xCC, 0x10, 0xC3 } ) },
                    // lea r8, [ rsp + 10h ]; xor eax, eax; and ecx, 7; inc ecx; again: add eax, [ r8 ]; add r8, 8; dec
                    // ecx; jne again; ret
                    { "one after another",
                      keeps( { 0x4C, 0x8D, 0x44, 0x24, 0x10, 0x33, 0xC0, 0x83, 0xE1, 0x07, 0xFF, 0xC1,
                               0x41, 0x03, 0x00, 0x49, 0x83, 0xC0, 0x08, 0xFF, 0xC9, 0x75, 0xF5, 0xC3 } ),
                      2 },
                    // inc dword [ rsp + 60h ]; lea rcx, [ rsp + 60h ]; the call; add eax, [ rsp + 60h ]
                    { "one on the stack, changed before it is given away",
                      around(
                          { 0xFF, 0x44, 0x24, 0x60, 0x48, 0x8D, 0x4C, 0x24, 0x60 }, 0, { 0x03, 0x44, 0x24, 0x60 } ) },
                    // lea rcx, [ rsp + 60h ]; the call; mov eax, [ rsp + 60h ]
                    { "one given away and read again",
                      around( { 0x48, 0x8D, 0x4C, 0x24, 0x60 }, 0, { 0x8B, 0x44, 0x24, 0x60 } ) },
                } );

            // test ecx, ecx; je other; sub rsp, 28h; lea rcx, [ rsp + 50h ]; call [ slot 0 ]; add rsp, 28h; ret; other:
            // inc dword [ rsp + 28h ]; jmp [ slot 0 ]
            bytes_t hands_on{ 0x85, 0xC9, 0x74, 0x14, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8D, 0x4C, 0x24, 0x50 };

            to( hands_on, { 0xFF, 0x15 }, k_slots );
            plain( hands_on, { 0x48, 0x83, 0xC4, 0x28, 0xC3, 0xFF, 0x44, 0x24, 0x28 } );
            to( hands_on, { 0xFF, 0x25 }, k_slots );

            for ( const auto ends_exceptions : { false, true } )
                expect_equal(
                    std::format( "one changed for a function jumped to, {}", ends_exceptions ? "a jump" : "a call" ),
                    tried_in( called( hands_on ), ends_exceptions ).m_why, "" );
        }

        /// @brief cpuid stays in the new code, another processor gives another answer
        void check_processor( ) {
            // push rbx; mov eax, 1; xor ecx, ecx; cpuid; mov eax, ecx; shr eax, 1Bh; and eax, 1; pop rbx; ret
            const auto told{ tried( { 0x53, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x33, 0xC9, 0x0F, 0xA2,
                                      0x8B, 0xC1, 0xC1, 0xE8, 0x1B, 0x83, 0xE0, 0x01, 0x5B, 0xC3 } ) };

            expect_equal( "cpuid: native", told.m_why, "" );
            expect_true( "cpuid: asked", asks( told, arch::x64::e_mnemonic::cpuid ) );

            // xor ecx, ecx; xgetbv; and eax, 6; ret
            const auto kept{ tried( { 0x33, 0xC9, 0x0F, 0x01, 0xD0, 0x83, 0xE0, 0x06, 0xC3 } ) };

            expect_equal( "xgetbv: native", kept.m_why, "" );
            expect_true( "xgetbv: asked", asks( kept, arch::x64::e_mnemonic::xgetbv ) );
        }

        /// @brief the shared page of the system is read again each time, because it may have changed
        void check_shared_page( ) {
            // movzx eax, byte [ 7FFE027Eh ]; movzx ecx, byte [ 7FFE027Eh ]; sub eax, ecx; ret
            const auto got{ tried(
                { 0x0F, 0xB6, 0x04, 0x25, 0x7E, 0x02, 0xFE, 0x7F, 0x0F, 0xB6, 0x0C, 0x25, 0x7E, 0x02, 0xFE, 0x7F, 0x2B,
                  0xC1, 0xC3 } ) };

            expect_equal( "a byte the system changes: native", got.m_why, "" );

            std::size_t reads{ };

            for ( auto left{ std::span{ std::as_const( got.m_code ) } }; !left.empty( ); ) {
                const auto i{ arch::x64::decode( left ) };

                // the exception data follows the unwind codes
                if ( !i || i->m_flow == arch::x64::e_control_flow::ret )
                    break;

                reads += i->m_mnemonic != arch::x64::e_mnemonic::lea
                              && std::ranges::contains(
                                  i->m_operands, arch::x64::e_operand_kind::memory, &arch::x64::operand_t::m_kind )
                           ? 1
                           : 0;

                left = left.subspan( i->m_length );
            }

            expect_equal( "a byte the system changes: read twice", std::to_string( reads ), "2" );

            // cmp byte [ 7FFE027Eh ], 7; sete al; movzx eax, al; ret
            const auto told{
                tried( { 0x80, 0x3C, 0x25, 0x7E, 0x02, 0xFE, 0x7F, 0x07, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 } ) };

            expect_equal( "a byte the system changes: compared", told.m_why, "" );
        }

        void check_thread_variables( ) {
            const auto good{ thread_directory( ) };
            const auto file{ with_thread_variables( good ) };
            const auto image{ emulation::c_program::load( file ) };
            const auto own{ image ? image->pe( ).thread_variables( ) : std::nullopt };

            expect_true( "variables of a thread: found", own.has_value( ) );

            if ( !own )
                return;

            expect_true( "with the zeroes behind them", own->m_bytes.size( ) == 0x18 && own->m_bytes[ 4 ] == 0x22 );
            expect_true( "whose of the thread's they are", own->m_index == 3 );
            expect_true(
                "which one is no input", image->is_set_by_system( k_base + k_thread_index, 4 )
                                             && !image->is_set_by_system( k_base + k_thread_index + 4, 4 ) );

            emulation::c_emulator emulator{ *image, emulation::e_call_mode::record };

            const auto ran{ emulator.call_partial( k_function, std::vector< std::uint64_t >{ 0, 7, 0, 0 }, 10'000 ) };

            expect_true( "a run reads its own", ran.m_error.empty( ) && ran.m_result.m_rax == 0x22 );

            const auto got{ tried_in( file ) };

            expect_equal( "a function that reads one: native", got.m_why, "" );

            // the linker of delphi leaves -1 there, and the loader replaces it
            auto unnumbered{ file };

            put( unnumbered, k_thread_index, std::array{ UINT32_MAX, 0x5A5A'5A5AU } );

            const auto numbered{ emulation::c_program::load( unnumbered ) };
            const auto word{ [ & ]( const std::uint32_t rva ) {
                return numbered ? numbered->pe( ).read< std::uint32_t >( binary::c_rva{ rva } ).value_or( 1 ) : 1U;
            } };

            expect_true( "the loader numbers them", word( k_thread_index ) == 0 );
            expect_true( "and writes nothing else", word( k_thread_index + 4 ) == 0x5A5A'5A5A );
            expect_true(
                "a run finds them",
                numbered
                    && emulation::c_emulator{ *numbered, emulation::e_call_mode::record }
                               .call_partial( k_function, std::vector< std::uint64_t >{ 0, 7, 0, 0 }, 10'000 )
                               .m_result.m_rax
                           == 0x22 );

            auto no_end{ good };
            auto too_many{ good };
            auto elsewhere{ good };

            no_end.m_end      = no_end.m_begin - 1;
            too_many.m_zeroes = UINT32_MAX;
            elsewhere.m_index += 0x1000'0000;

            for ( const auto& [ name, bad ] :
                  { std::pair{ "an end before the beginning", no_end }, std::pair{ "more than there can be", too_many },
                    std::pair{ "an index out of the image", elsewhere } } ) {
                const auto wrong{ emulation::c_program::load( with_thread_variables( bad ) ) };

                expect_true( name, wrong && !wrong->pe( ).thread_variables( ) && wrong->thread_memory( ) == nullptr );
            }
        }

        /// @brief the x87 stack is only supported for copies and conversions
        void check_x87( ) {
            check(
                {
                    { "ten bytes copied", { 0xDB, 0x29, 0xDB, 0x3A, 0x33, 0xC0, 0xC3 } }, // fld; fstp
                    { "their sign turned",
                      { 0xDB, 0x29, 0xD9, 0xE0, 0xDB, 0x3A, 0x33, 0xC0, 0xC3 } }, // fld; fchs; fstp
                    // fld1; fldz; fstp xword [ rcx ]; fstp xword [ rdx ]
                    { "two at a time", { 0xD9, 0xE8, 0xD9, 0xEE, 0xDB, 0x39, 0xDB, 0x3A, 0x33, 0xC0, 0xC3 } },
                    // fld qword [ rcx ]; fstp xword [ rdx ]
                    { "one widened", { 0xDD, 0x01, 0xDB, 0x3A, 0x33, 0xC0, 0xC3 } },
                    // fld dword [ rcx ]; fstp qword [ rdx ]
                    { "one of another format", { 0xD9, 0x01, 0xDD, 0x1A, 0x33, 0xC0, 0xC3 } },
                    // fld xword [ rcx ]; fstp dword [ rdx ]
                    { "one narrowed", { 0xDB, 0x29, 0xD9, 0x1A, 0x33, 0xC0, 0xC3 } },
                    { "the stack emptied", { 0xD9, 0xEE, 0xDB, 0xE3, 0x33, 0xC0, 0xC3 } }, // fldz; fninit
                    { "one taken off", { 0xDB, 0x29, 0xDD, 0xD8, 0x33, 0xC0, 0xC3 } },     // fld; fstp st( 0 )
                    { "a root of one",
                      { 0xDB, 0x29, 0xD9, 0xFA, 0xDB, 0x3A, 0x33, 0xC0, 0xC3 },
                      0,
                      "it computes with the x87 stack" },
                    { "one left there", { 0xD9, 0xEE, 0xC3 }, 0, "it leaves something on the x87 stack" },
                    { "none to take", { 0xDB, 0x3A, 0xC3 }, 0, "it takes from an empty x87 stack" },
                } );
        }

        /// @brief memory without a write in between is read once, so a check of it also holds for the second read
        void check_read_again( ) {
            const auto uses{ []( const bytes_t& code ) {
                return std::ranges::count_if( instructions( tried( code ).m_code ), []( const auto& i ) {
                    return std::ranges::any_of( i.operands( ), []( const auto& op ) {
                        return op.m_kind == arch::x64::e_operand_kind::memory;
                    } );
                } );
            } };

            // mov eax, [ rcx ]; imul eax, [ rcx ]; ret
            expect_true( "read twice", uses( { 0x8B, 0x01, 0x0F, 0xAF, 0x01, 0xC3 } ) == 1 );
            // with movzx edx, byte [ rcx ]; add eax, edx before the end
            expect_true(
                "a part of it read again",
                uses( { 0x8B, 0x01, 0x0F, 0xAF, 0x01, 0x0F, 0xB6, 0x11, 0x03, 0xC2, 0xC3 } ) == 1 );
            // with mov [ rdx ], r8d between the two
            expect_true( "written meanwhile", uses( { 0x8B, 0x01, 0x44, 0x89, 0x02, 0x0F, 0xAF, 0x01, 0xC3 } ) == 3 );
            // mov eax, [ rcx ]; again: test eax, eax; jne out; mov eax, [ rcx ]; jmp again; out: ret
            const auto waits{ tried( { 0x8B, 0x01, 0x85, 0xC0, 0x75, 0x04, 0x8B, 0x01, 0xEB, 0xF8, 0xC3 } ) };

            expect_true( "waited for in a loop", waits.m_loads == 2 );
        }

        /// @brief _ReturnAddress in the new code
        void check_return_addresses( ) {
            // mov rax, [ rsp ]; mov [ rcx ], rax; ret
            const auto got{ tried( { 0x48, 0x8B, 0x04, 0x24, 0x48, 0x89, 0x01, 0xC3 } ) };

            expect_equal( "its return address stored: native", got.m_why, "" );
        }

        /// @brief data of the thread (gs) is read from where it is
        void check_thread( ) {
            constexpr std::uint8_t k_gs{ 0x65 };

            // mov rax, gs:[ 30h ]; mov rax, [ rax + 8 ]; ret
            const auto got{ tried( { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0, 0x48, 0x8B, 0x40, 0x08, 0xC3 } ) };

            expect_equal( "the thread's stack: native", got.m_why, "" );
            expect_true( "read through gs", std::ranges::contains( got.m_code, k_gs ) );
        }

        /// @brief a variable that contains its own address. the first call gets a pointer to it, the second one what @p
        ///        as takes from it
        [[nodiscard]] bytes_t half_after_a_call( const bytes_t& as ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38 }; // sub rsp, 38h

            plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x28 } ); // lea rcx, [ rsp + 28h ]
            plain( code, { 0x48, 0x89, 0x09 } );             // mov [ rcx ], rcx
            to( code, { 0xFF, 0x15 }, k_slots );

            code.append_range( as );

            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } ); // add rsp, 38h; ret

            return code;
        }

        /// @brief numbers computed from an address in the stack have to change with the stack
        void check_numbers_of_the_stack( ) {
            constexpr std::uint32_t k_any{ 0 };

            check(
                {
                    // and ecx, 7; lea rax, [ rsp + 220h ]; neg rax; again: add rax, rdx; sub ecx, 1; jns again; lea
                    // rdx, [ rsp + 20h ]; add rax, rdx: a distance from past the frame
                    { "an address past the frame taken away",
                      { 0x48, 0x83, 0xEC, 0x38, 0x83, 0xE1, 0x07, 0x48, 0x8D, 0x84, 0x24, 0x20, 0x02, 0,
                        0,    0x48, 0xF7, 0xD8, 0x48, 0x01, 0xD0, 0x83, 0xE9, 0x01, 0x79, 0xF8, 0x48, 0x8D,
                        0x94, 0x24, 0x20, 0,    0,    0,    0x48, 0x01, 0xD0, 0x48, 0x83, 0xC4, 0x38, 0xC3 },
                      2 },
                    { "half of an address", half_after_a_call( { 0x8B, 0x4C, 0x24, 0x2C } ) }, // mov ecx, [ rsp + 2Ch ]
                    // lea rcx, [ rsp + 30h ]; shr rcx, 20h: the code would have the number it was here
                    { "half of an address, passed as a number",
                      around( { 0x48, 0x8D, 0x4C, 0x24, 0x30, 0x48, 0xC1, 0xE9, 0x20 }, k_any, { } ), 0,
                      "depends on its stack" },
                    // mov [ rsp + 30h ], edx; lea rcx, [ rsp + 30h ]; xor rcx, 5A5A1234h; ...; mov eax, [ rsp + 30h ]
                    { "an encoded address",
                      around(
                          { 0x89, 0x54, 0x24, 0x30, 0x48, 0x8D, 0x4C, 0x24, 0x30, 0x48, 0x81, 0xF1, 0x34, 0x12, 0x5A,
                            0x5A },
                          k_any, { 0x8B, 0x44, 0x24, 0x30 } ),
                      0, "depends on its stack" },
                } );
        }

        constexpr std::uint32_t k_helper{ k_text + 0x400 };

        /// @brief a function that allocates ecx bytes on the stack and calls MulDiv with their address
        /// @param helper is called before that
        /// @param before code in front of the allocation
        /// @param after code behind it
        [[nodiscard]] tried_t taking( const bytes_t& helper, const bytes_t& before = { }, const bytes_t& after = { } ) {
            // push rbp; sub rsp, 30h; lea rbp, [ rsp + 30h ]; mov eax, ecx; and eax, 0FF0h; add rax, 10h
            bytes_t code{ 0x55, 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8D, 0x6C, 0x24, 0x30, 0x8B,
                          0xC1, 0x25, 0xF0, 0x0F, 0,    0,    0x48, 0x83, 0xC0, 0x10 };

            to( code, { 0xE8 }, k_helper );

            code.append_range( before );

            // sub rsp, rax; lea r8, [ rsp + 20h ]; mov [ r8 ], edx; mov rcx, r8
            plain( code, { 0x48, 0x2B, 0xE0, 0x4C, 0x8D, 0x44, 0x24, 0x20, 0x41, 0x89, 0x10, 0x49, 0x8B, 0xC8 } );

            code.append_range( after );

            to( code, { 0xFF, 0x15 }, k_slots );

            // mov eax, [ rsp + 20h ]; mov rsp, rbp; pop rbp; ret
            plain( code, { 0x8B, 0x44, 0x24, 0x20, 0x48, 0x8B, 0xE5, 0x5D, 0xC3 } );

            auto file{ called( code ) };

            std::ranges::copy( helper, file.begin( ) + k_helper );

            return tried_in( file );
        }

        void check_taken( ) {
            const auto taken{ taking( k_probe ) };

            expect_equal( "memory taken from the stack: native", taken.m_why, "" );
            expect_equal( "one store into it", std::to_string( taken.m_stores ), "1" );

            // test edx, edx; je over; mov eax, edx; and eax, 0FF0h; add rax, 20h; call helper: another size on one way
            constexpr std::size_t k_before{ 26 }; // the code it is put behind
            bytes_t               other_size( k_before );

            plain( other_size, { 0x85, 0xD2, 0x74, 0x10, 0x8B, 0xC2, 0x25, 0xF0, 0x0F, 0, 0, 0x48, 0x83, 0xC0, 0x20 } );
            to( other_size, { 0xE8 }, k_helper );

            other_size.erase( other_size.begin( ), other_size.begin( ) + k_before );

            expect_equal( "one of two sizes: native", taking( k_probe, other_size ).m_why, "" );

            // mov [ rsp - 8 ], rdx: where the memory is to be
            const auto below{ taking( k_probe, { 0x48, 0x89, 0x54, 0x24, 0xF8 } ) };

            expect_equal( "left below before it is taken: native", below.m_why, "" );
            expect_equal( "it is not stored", std::to_string( below.m_stores ), "1" );

            // mov [ rsp - 8 ], rdx; ...; xor r9d, r9d; again: mov [ r8 + r9 ], r9b; inc r9d; cmp r9d, edx; jb again
            const auto filled{ taking(
                k_probe, { 0x48, 0x89, 0x54, 0x24, 0xF8 },
                { 0x45, 0x33, 0xC9, 0x47, 0x88, 0x0C, 0x08, 0x41, 0xFF, 0xC1, 0x44, 0x3B, 0xCA, 0x72, 0xF4 } ) };

            expect_equal( "filled in a loop: native", filled.m_why, "" );
            // dl before the loop and in the loop, and the rest of edx before each
            expect_equal( "nor of that behind the loop", std::to_string( filled.m_stores ), "4" );

            // and edx, 0Fh; lea r10d, [ rdx + r8 + 1 ]; again: add r8, 1; mov r9d, r10d; mov byte [ r8 - 1 ], 30h; sub
            // r9d, r8d; test r9d, r9d; jg again
            const auto counted{ taking( k_probe, { }, { 0x83, 0xE2, 0x0F, 0x46, 0x8D, 0x54, 0x02, 0x01, 0x49, 0x83,
                                                        0xC0, 0x01, 0x45, 0x8B, 0xCA, 0x41, 0xC6, 0x40, 0xFF, 0x30,
                                                        0x45, 0x2B, 0xC8, 0x45, 0x85, 0xC9, 0x7F, 0xEC } ) };

            expect_equal( "filled as far as the lower halves of its addresses say: native", counted.m_why, "" );

            auto keeps_no_register{ k_probe };

            keeps_no_register[ 0x42 ] = 0x24; // mov r12, [ rsp ]

            // the judge would also reject the code, but the lifter has to refuse first
            for ( const auto& [ name, helper ] : { std::pair{ "a function that touches nothing", bytes_t{ 0xC3 } },
                                                   std::pair{ "one that changes a register", keeps_no_register } } )
                expect_true( name, taking( helper ).m_why.contains( "at an address that depends on the input" ) );
        }

    } // namespace

    static int run( ) {
        check_paths( );
        check_pushes( );
        check_places( );
        check_ends_of_tables( );
        check_uncounted_tables( );
        check_rare_values( );
        check_kept_apart( );
        check_calls( );
        check_not_given( );
        check_unread( );
        check_lost_in_calls( );
        check_last_calls( );
        check_no_return( );
        check_pointers( );
        check_encoded_pointers( );
        check_large_frame( );
        check_frame_addresses( );
        check_first_inputs( );
        check_unwound( );
        check_ends( );
        check_past_the_end( );
        check_first_word( );
        check_atomics( );
        check_jumps_by_rcx( );
        check_repeated_comparisons( );
        check_fences( );
        check_floating_point( );
        check_stores_past_the_cache( );
        check_calls_refused( );
        check_arguments_in_place( );
        check_processor( );
        check_shared_page( );
        check_thread_variables( );
        check_x87( );
        check_read_again( );
        check_return_addresses( );
        check_thread( );
        check_numbers_of_the_stack( );
        check_taken( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
