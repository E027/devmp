#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <initializer_list>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/pe/file.hpp"
#include "binary/windows/pe.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/kept_registers.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    namespace {

        constexpr std::uint32_t k_report{ k_text + 0x40 }; ///< one that writes rax
        constexpr std::uint32_t k_quiet{ k_text + 0x50 };  ///< and one that does not
        constexpr std::uint32_t k_asked{ k_text + 0x60 };  ///< one that writes rax, for k_report to call

        // pointers to k_report
        constexpr std::uint32_t k_constant{ k_imports + 0x800 };
        constexpr std::uint32_t k_variable{ k_data + 0x800 };

        /// @brief unwind data with one step in the prologue (UNWIND_CODE), and the flags
        struct prologue_t {
            std::uint8_t m_end{ 4 };     ///< of its instruction
            std::uint8_t m_step{ 0x42 }; ///< takes 28h of the stack
            std::uint8_t m_flags{ };

            std::array< std::uint8_t, 2 > m_before{ }; ///< a step before that, if it has an end
        };

        /// @brief a program with two functions in its table, @p first at the start of the text and @p second at
        ///        k_report
        /// @param told the unwind data of the first
        /// @param told_of_second the unwind data of the second
        [[nodiscard]] bytes_t two_with_frames(
            const bytes_t&    first,
            const bytes_t&    second,
            const prologue_t& told            = { },
            const prologue_t& second_prologue = { } ) {
            constexpr std::uint32_t k_unwind{ k_table + 0x100 };
            constexpr std::uint32_t k_of_the_first{ k_table + 0x120 };

            auto text{ first };

            text.resize( k_report - k_text, 0xCC );
            text.append_range( second );

            auto file{ called( text ) };

            list_functions( file, { { k_text, k_report }, { k_report, k_report + 0x10 } } );
            put( file, k_table + 8, k_of_the_first );

            for ( const auto& [ at, of ] :
                  { std::pair{ k_unwind, second_prologue }, std::pair{ k_of_the_first, told } } ) {
                const auto steps{ static_cast< std::uint8_t >( of.m_before.front( ) != 0 ? 2 : 1 ) };

                put( file, at,
                     std::array< std::uint8_t, 8 >{ static_cast< std::uint8_t >( 1U | of.m_flags ), of.m_end, steps, 0,
                                                    of.m_end, of.m_step, of.m_before.front( ), of.m_before.back( ) } );
                put( file, at + 8, std::array{ k_report, k_report + 0x10, k_unwind } );
            }

            for ( std::uint32_t at{ k_vm_code }; const auto b : bytes_t{ 0x8D, 0x41, 0x01, 0xC3 } )
                put( file, at++, b ); // lea eax, [ rcx + 1 ]; ret

            return file;
        }

        [[nodiscard]] bool has_lost( const bytes_t& code, const prologue_t& told = { } ) {
            const auto image{ emulation::c_program::load( two_with_frames( code, { 0xC3 }, told ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image && devirt::vmprotect::has_lost_its_code( *image, k_function );
        }

        /// @brief the prologue shows whether the protector has moved the code of a function away
        void check_lost_code( ) {
            constexpr std::uint8_t k_chained{ 0x20 };    // UNW_FLAG_CHAININFO
            constexpr std::uint8_t k_pushes_rbx{ 0x30 }; // UWOP_PUSH_NONVOL
            constexpr std::uint8_t k_stores_rbx{ 0x34 }; // UWOP_SAVE_NONVOL

            const bytes_t takes{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            // test ecx, ecx; je done
            bytes_t leaves_first{ 0x85, 0xC9, 0x74, 0x04 };

            leaves_first.append_range( takes );

            bytes_t called_first{ };
            bytes_t jumps{ };
            bytes_t says_first{ 0x51 }; // push rcx

            to( called_first, { 0xE8 }, k_vm_code );
            to( jumps, { 0xE9 }, k_vm_code );
            to( says_first, { 0xE8 }, k_vm_code );

            // mov eax, 1000h; call look; sub rsp, rax
            bytes_t takes_much{ 0xB8, 0x00, 0x10, 0x00, 0x00 };

            to( takes_much, { 0xE8 }, k_report );
            plain( takes_much, { 0x48, 0x2B, 0xE0 } );

            expect_true( "it is there", !has_lost( takes ) );
            expect_true( "behind a return", !has_lost( leaves_first, { .m_end = 8 } ) );
            expect_true( "an amount in a register is not known", !has_lost( takes_much, { .m_end = 13 } ) );
            expect_true( "a push", !has_lost( { 0x53, 0xC3 }, { .m_end = 1, .m_step = k_pushes_rbx } ) );
            expect_true( "a further part of a function has none", !has_lost( jumps, { .m_flags = k_chained } ) );
            expect_true( "one that takes nothing", !has_lost( jumps, { .m_end = 5, .m_step = k_stores_rbx } ) );

            expect_true( "a call instead", has_lost( called_first ) );
            expect_true( "a jump instead", has_lost( jumps ) );
            expect_true( "another push, and a call", has_lost( says_first ) );
            expect_true( "less of the stack", has_lost( { 0x48, 0x83, 0xEC, 0x20 } ) );
            expect_true( "no instruction ends there", has_lost( { 0x90, 0x48, 0x83, 0xEC, 0x28 } ) );
            expect_true( "no instruction", has_lost( { 0x06, 0x06, 0x06, 0x06 } ) );
            expect_true(
                "a push of another register", has_lost( { 0x51, 0xC3 }, { .m_end = 1, .m_step = k_pushes_rbx } ) );

            // push rbx, then sub rsp, 28h or a call of the protector's
            const prologue_t two{ .m_end = 5, .m_before = { 1, k_pushes_rbx } };
            const bytes_t    both{ 0x53, 0x48, 0x83, 0xEC, 0x28 };
            bytes_t          one_by_chance{ 0x53 };

            to( one_by_chance, { 0xE8 }, k_vm_code );

            expect_true( "both steps are there", !has_lost( both, two ) );
            expect_true( "one of the two may be there by chance", has_lost( one_by_chance, two ) );

            // of a call at the start of the first one
            const auto is_between_pieces{ []( const bytes_t& code, const std::uint32_t to,
                                              const bytes_t&    second          = { 0xC3 },
                                              const prologue_t& second_prologue = { } ) {
                const auto image{ emulation::c_program::load( two_with_frames( code, second, { }, second_prologue ) ) };

                return image && devirt::vmprotect::is_between_pieces( *image, k_function, binary::c_rva{ to } );
            } };

            bytes_t calls_report{ };
            bytes_t keeps{ takes };

            to( calls_report, { 0xE8 }, k_report );

            // the second is a further part of the first: test ecx, ecx; je back
            const auto goes_back{ []( const std::uint8_t by, const bool is_part ) {
                constexpr std::uint32_t k_unwind{ k_table + 0x100 };

                auto file{ two_with_frames( { 0x90, 0x90, 0xC3 }, { 0x85, 0xC9, 0x74, by, 0xC3 } ) };

                if ( is_part ) {
                    put( file, k_unwind, std::uint32_t{ k_chained | 1U } );
                    put( file, k_unwind + 4, std::array{ k_text, k_report, k_table + 0x120 } );
                }

                const auto image{ emulation::c_program::load( std::move( file ) ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                return image ? devirt::vmprotect::branch_into_lost_code( *image, k_function ) : std::nullopt;
            } };

            constexpr auto k_to_second_byte{ static_cast< std::uint8_t >( k_text + 1 - ( k_report + 4 ) ) };

            const auto lost{ goes_back( k_to_second_byte, true ) };

            expect_true( "a part apart goes back", lost && lost->m_from == binary::c_rva{ k_report + 2 } );
            expect_true( "into the first one", lost && lost->m_to == binary::c_rva{ k_text + 1 } );
            expect_true( "to the beginning: a call of it", !goes_back( k_to_second_byte - 1U, true ) );
            expect_true( "it stays where it is", !goes_back( 0, true ) );
            expect_true( "it is another function", !goes_back( k_to_second_byte, false ) );

            expect_true( "a call from where a function was", is_between_pieces( calls_report, k_report ) );
            expect_true( "it does not go there", !is_between_pieces( calls_report, k_report + 1 ) );
            expect_true( "nothing goes there by itself", !is_between_pieces( { 0xFF, 0xD0 }, k_report ) );
            expect_true( "the function is there", !is_between_pieces( keeps, k_text + 4 ) );
            expect_true( "what it calls is", !is_between_pieces( calls_report, k_report, takes ) );
            expect_true(
                "a push there may be by chance",
                is_between_pieces( calls_report, k_report, { 0x53, 0xC3 }, { .m_end = 1, .m_step = k_pushes_rbx } ) );
            expect_true( "two steps are not", !is_between_pieces( calls_report, k_report, both, two ) );

            const auto calls{ []( const bytes_t& code, const std::size_t from ) {
                const auto image{ emulation::c_program::load( two_with_frames( code, { 0x33, 0xC0, 0xC3 }, { } ) ) };

                if ( !image )
                    return false;

                const auto at{ [ & ]( const std::size_t rva ) {
                    return image->address_of( binary::c_rva{ static_cast< std::uint32_t >( rva ) } );
                } };

                return devirt::vmprotect::c_callees{ *image }.is_called(
                    at( k_report ),
                    { .m_returns_to = at( k_vm_code ), .m_from = at( k_text + from ), .m_entry = at( k_text ) } );
            } };

            to( keeps, { 0xE8 }, k_report );

            expect_true( "a function calls the other", calls( keeps, takes.size( ) ) );
            expect_true( "a piece of the protector's goes on there", !calls( calls_report, 0 ) );
        }

        /// @brief the functions found where @p first goes on to the second one, which goes into the VM
        [[nodiscard]] std::string found_with( const bytes_t& first, const prologue_t& told ) {
            bytes_t second{ };

            to( second, { 0xE9 }, k_vm_code );

            const auto image{ emulation::c_program::load( two_with_frames( first, second, told ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return { };

            const std::vector< std::uint64_t > arguments{ 3, 5 };
            std::string                        out{ };

            for ( const auto& f : devirt::vmprotect::discover_vm_functions( *image, arguments, 1000, 1 ) )
                out += std::format( "{:#x} ", f.m_head_rva );

            return out;
        }

        /// @brief a virtual function goes into the VM through code that the protector put where another one was
        void check_found_through_another( ) {
            bytes_t stub{ };
            bytes_t goes_on{ 0x85, 0xC9, 0x74, 0x0D, 0x48, 0x83, 0xEC, 0x28 }; // test ecx, ecx; je done; sub rsp, 28h

            to( stub, { 0xE9 }, k_report );
            plain( goes_on, { 0x48, 0x83, 0xC4, 0x28 } ); // add rsp, 28h
            to( goes_on, { 0xE9 }, k_report );            // jmp second
            plain( goes_on, { 0xC3 } );                   // done: ret

            expect_equal( "what is left of that one is none", found_with( stub, { } ), "0x1000 " );
            expect_equal( "a function goes on to a virtual one", found_with( goes_on, { .m_end = 8 } ), "0x1040 " );
        }

        /// @brief whether @p code, at the start of the text, is a function the VM calls; @p listed: the function in the
        ///        exception table. a jump to k_report listed there is one to another function; @p report: its code
        [[nodiscard]] bool is_called(
            const bytes_t&      code,
            const std::uint32_t listed = k_report,
            const bytes_t&      report = { 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 } ) { // mov eax, 5; ret
            auto text{ code };

            text.resize( k_report - k_text, 0xCC );
            text.append_range( report );
            text.resize( k_quiet - k_text, 0xCC );
            text.append_range( bytes_t{ 0x89, 0x0A, 0xC3 } ); // mov [ rdx ], ecx; ret
            text.resize( k_asked - k_text, 0xCC );
            text.append_range( bytes_t{ 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 } );

            auto file{ program( text ) };

            put( file, k_constant, k_base + k_report );
            put( file, k_variable, k_base + k_report );
            put( file, k_table, listed );
            put( file, k_table + 4,
                 listed + static_cast< std::uint32_t >( listed == k_text ? code.size( ) : report.size( ) ) );

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image
                && devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( k_function ), { image->address_of( binary::c_rva{ k_vm_code } ) } );
        }

        /// @brief functions that each call the next one, and the last only writes to memory
        void check_nested( ) {
            constexpr unsigned      k_calls{ 6 }; ///< deeper than the search for the arguments goes
            constexpr std::uint32_t k_size{ 14 };

            bytes_t                                                  text{ };
            std::vector< std::pair< std::uint32_t, std::uint32_t > > listed{ };

            for ( unsigned i{ }; i < k_calls; ++i ) {
                const auto next{ k_text + ( i + 1 ) * k_size };

                plain( text, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
                to( text, { 0xE8 }, next );
                plain( text, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

                listed.emplace_back( next - k_size, next );
            }

            plain( text, { 0x89, 0x0A, 0xC3 } ); // mov [ rdx ], ecx; ret

            auto file{ program( text ) };

            list_functions( file, listed );

            const auto image{ emulation::c_program::load( std::move( file ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );
            expect_true(
                "none of them writes rax, so the caller may count on it",
                image
                    && !devirt::vmprotect::c_callees{ *image }.is_called(
                        image->address_of( k_function ), { image->address_of( binary::c_rva{ k_vm_code } ) } ) );
        }

        void check_result( ) {
            bytes_t cookie{ };

            to( cookie, { 0x48, 0x3B, 0x0D }, k_data ); // cmp rcx, [ cookie ]
            plain( cookie, { 0x75, 0x01, 0xC3 } );      // jne bad; ret
            to( cookie, { 0xE9 }, k_report );           // bad: jmp report

            expect_true( "a check of a cookie keeps rax: its caller counts on it", !is_called( cookie ) );
            expect_true( "with a tail that is its own it uses rax", is_called( cookie, k_other_function ) );

            bytes_t asks_windows{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            to( asks_windows, { 0xE8 }, k_asked - ( k_report - k_text ) ); // call asked
            plain( asks_windows, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );       // add rsp, 28h; ret

            expect_true(
                "what the report of a wrong cookie calls does not matter",
                !is_called( cookie, k_report, asks_windows ) );

            bytes_t freeing{ };

            plain( freeing, { 0x48, 0x85, 0xC9, 0x75, 0x01, 0xC3 } ); // test rcx, rcx; jne on; ret
            to( freeing, { 0xFF, 0x25 }, k_data );                    // on: jmp [ import ]

            expect_true( "one that ends in an import on some path: rax is undefined after it", is_called( freeing ) );

            bytes_t passed_on{ };

            to( passed_on, { 0x89, 0x0A, 0xE9 }, k_report ); // mov [ rdx ], ecx; jmp report

            expect_true( "one whose every path ends in a function with a result", is_called( passed_on ) );
            expect_true( "or in one that calls such a function", is_called( passed_on, k_report, asks_windows ) );

            // if ( ecx ) *rdx = ecx + 1;
            const bytes_t on_some_path{ 0x85, 0xC9, 0x74, 0x05, 0x8D, 0x41, 0x01, 0x89, 0x02, 0xC3 };

            expect_true( "a function without a result that uses rax on some path", is_called( on_some_path ) );

            // if ( ecx ) report( );, its frame made on that way only
            bytes_t calling{ };

            plain( calling, { 0x85, 0xC9, 0x74, 0x0D } );       // test ecx, ecx; je done
            plain( calling, { 0x48, 0x83, 0xEC, 0x28 } );       // sub rsp, 28h
            to( calling, { 0xE8 }, k_report );                  // call report
            plain( calling, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; done: ret

            expect_true( "one that calls on some path: rax is undefined after it", is_called( calling, k_text ) );

            const auto with_a_quiet_one{ []( const std::initializer_list< std::uint8_t > last ) {
                bytes_t code{ };

                plain( code, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
                to( code, { 0xE8 }, k_quiet );
                plain( code, last );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

                return code;
            } };

            expect_true(
                "one that calls only such as keep rax keeps it", !is_called( with_a_quiet_one( { } ), k_text ) );
            expect_true(
                "one that calls such a one, and answers", is_called( with_a_quiet_one( { 0x33, 0xC0 } ), k_text ) );

            // push rbx; lea rax, [ rbx + rcx ]; pop rbx; ret
            expect_true(
                "what is in a register it saved is no argument",
                is_called( { 0x53, 0x48, 0x8D, 0x04, 0x0B, 0x5B, 0xC3 }, k_text ) );
            // push r10; lea rax, [ r10 + rcx ]; pop rdx; ret
            expect_true(
                "in one that does not save it",
                !is_called( { 0x41, 0x52, 0x49, 0x8D, 0x04, 0x0A, 0x5A, 0xC3 }, k_text ) );
            // lea rax, [ rbx + rcx ]; ret; and with push rbx behind
            expect_true( "one that takes rbx", !is_called( { 0x48, 0x8D, 0x04, 0x0B, 0xC3 }, k_text ) );
            expect_true(
                "one that takes it and saves it later",
                !is_called( { 0x48, 0x8D, 0x04, 0x0B, 0x53, 0x5B, 0xC3 }, k_text ) );

            // mov [ rsp + 8 ], ecx; ldmxcsr [ rsp + 8 ]; ret
            expect_true(
                "one that sets how to round keeps rax",
                is_called( { 0x89, 0x4C, 0x24, 0x08, 0x0F, 0xAE, 0x54, 0x24, 0x08, 0xC3 } ) );
            // sub rsp, 8; stmxcsr [ rsp ]; mov eax, [ rsp ]; add rsp, 8; ret
            expect_true(
                "one whose unwind data has it move rsp", is_called(
                                                             { 0x48, 0x83, 0xEC, 0x08, 0x0F, 0xAE, 0x1C, 0x24, 0x8B,
                                                               0x04, 0x24, 0x48, 0x83, 0xC4, 0x08, 0xC3 } ) );
            // the same with mov [ rsp ], ecx
            expect_true(
                "another that moves it is a part", !is_called(
                                                       { 0x48, 0x83, 0xEC, 0x08, 0x89, 0x0C, 0x24, 0x90, 0x8B, 0x04,
                                                         0x24, 0x48, 0x83, 0xC4, 0x08, 0xC3 } ) );
            // test rcx, rcx; je bad; mov rax, rcx; ret; bad: ud2; and what is no part of it, push rsi; call rax
            expect_true(
                "one that may stop, before another function",
                is_called( { 0x48, 0x85, 0xC9, 0x74, 0x04, 0x48, 0x8B, 0xC1, 0xC3, 0x0F, 0x0B, 0x56, 0xFF, 0xD0 } ) );

            expect_true( "one that answers", is_called( { 0x8B, 0xC1, 0xC3 } ) );          // mov eax, ecx; ret
            expect_true( "one that reads rax first", !is_called( { 0x03, 0xC1, 0xC3 } ) ); // add eax, ecx; ret

            const bytes_t passes_on{ 0xFF, 0xE0 }; // jmp rax
            bytes_t       constant{ };
            bytes_t       variable{ };
            bytes_t       reads{ };
            bytes_t       calls{ 0x48, 0x83, 0xEC, 0x28 };                     // sub rsp, 28h
            bytes_t       sets_it{ 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0xC1 }; // and mov rax, rcx

            to( constant, { 0xFF, 0x25 }, k_constant ); // jmp [ constant ]
            to( variable, { 0xFF, 0x25 }, k_variable );
            to( reads, { 0x48, 0x39, 0x0D }, k_constant ); // cmp [ constant ], rcx
            plain( reads, { 0x8B, 0xC1, 0xC3 } );          // mov eax, ecx; ret

            for ( auto* const one : { &calls, &sets_it } ) {
                to( *one, { 0xFF, 0x15 }, k_constant );          // call [ constant ]
                plain( *one, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret
            }

            expect_true( "one that jumps to where rax says", !is_called( passes_on ) );
            expect_true( "one that gets to such code by a pointer", !is_called( constant, k_report, passes_on ) );
            expect_true( "one that gets to a function by it", is_called( constant ) );
            expect_true( "one that only reads it", is_called( reads, k_report, passes_on ) );
            expect_true( "a variable may point to any function", is_called( variable, k_report, passes_on ) );
            expect_true( "one that calls it and leaves rax to its caller", !is_called( calls, k_text, passes_on ) );
            expect_true( "one that calls it with rax set", is_called( sets_it, k_text, passes_on ) );
        }

        /// @brief whether a function whose frame is made by a call of @p helper, which the exception table does not
        ///        have, is one the VM calls
        [[nodiscard]] bool is_called_with( const bytes_t& helper ) {
            bytes_t text{ };

            plain( text, { 0xB8, 0x00, 0x20, 0x00, 0x00 } );       // mov eax, 2000h
            to( text, { 0xE8 }, k_report );                        // call helper
            plain( text, { 0x48, 0x2B, 0xE0 } );                   // sub rsp, rax
            plain( text, { 0x48, 0x81, 0xC4, 0x00, 0x20, 0, 0 } ); // add rsp, 2000h
            plain( text, { 0x33, 0xC0, 0xC3 } );                   // xor eax, eax; ret

            const auto end{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            text.resize( k_report - k_text, 0xCC );
            text.append_range( helper );

            auto file{ program( text ) };

            put( file, k_table, k_text );
            put( file, k_table + 4, end );

            const auto image{ emulation::c_program::load( file ) };

            return image
                && devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( k_function ), { image->address_of( binary::c_rva{ k_vm_code } ) } );
        }

        /// @brief what makes room on the stack is given it in rax, but the functions it does that for are as any
        void check_helpers( ) {
            // push rax; cmp rax, 1000h; pop rax; ret
            expect_true(
                "its frame made by a helper",
                is_called_with( { 0x50, 0x48, 0x3D, 0x00, 0x10, 0x00, 0x00, 0x58, 0xC3 } ) );

            // push rax; ret: goes on at what it put there
            expect_true( "by code that is no function", !is_called_with( { 0x50, 0xC3 } ) );
        }

        /// @brief a piece of the protector's where the body of a virtual function was is no function, though it looks
        ///        like one that begins with the way into the VM: the protector calls it where it is
        void check_pieces( ) {
            constexpr std::uint32_t k_call{ k_vm_code + 0x100 };
            constexpr std::uint32_t k_behind{ k_call + 5 };

            bytes_t text{ };

            to( text, { 0x0F, 0x88 }, k_vm_code ); // js vm
            plain( text, { 0xF6, 0xD8, 0xC3 } );   // neg al; ret

            auto       file{ program( text ) };
            const auto is_one{ [ & ] {
                const auto image{ emulation::c_program::load( file ) };

                return image
                    && devirt::vmprotect::c_callees{ *image }.is_called(
                        image->address_of( k_function ), { image->address_of( binary::c_rva{ k_behind } ) } );
            } };

            expect_true( "called through its address, a function", is_one( ) );

            put( file, k_call, std::uint8_t{ 0xE8 } );
            put( file, k_call + 1, k_text - k_behind );

            expect_true( "called where it is, a piece", !is_one( ) );

            put( file, k_call + 1, k_vm_code - k_behind );

            expect_true( "reached from a piece that was called, one too", !is_one( ) );

            put( file, k_call + 1, k_report - k_behind );

            expect_true( "a function, when the call goes to another one", is_one( ) );

            put( file, k_call + 1, k_text - k_behind );

            put( file, k_table, k_text );
            put( file, k_table + 4, k_text + static_cast< std::uint32_t >( text.size( ) ) );

            expect_true( "one where a listed function was, too", !is_one( ) );
        }

        /// @brief the same with the call in the body of another virtual function. VMProtect uses the room there too
        void check_piece_from_a_body( ) {
            bytes_t text{ };

            to( text, { 0x0F, 0x88 }, k_vm_code ); // js vm
            plain( text, { 0xF6, 0xD8, 0xC3 } );   // neg al; ret

            text.resize( k_quiet - k_text, 0xCC );

            to( text, { 0xE8 }, k_text );

            const auto back{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            to( text, { 0xE9 }, k_vm_code );

            const auto image{ emulation::c_program::load( program( text ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );
            expect_true(
                "called from the body of another one, a piece",
                image
                    && !devirt::vmprotect::c_callees{ *image }.is_called(
                        image->address_of( k_function ), { image->address_of( binary::c_rva{ back } ) } ) );
        }

        /// @brief a function that ends in a jump to a virtual one, in a program where that one has new code again
        void check_rebuilt( ) {
            const auto with_tail{ []( const bytes_t& tail ) {
                bytes_t text{ };

                to( text, { 0x48, 0x3B, 0x0D }, k_data ); // cmp rcx, [ cookie ]
                plain( text, { 0x75, 0x01, 0xC3 } );      // jne bad; ret
                to( text, { 0xE9 }, k_report );           // bad: jmp report

                text.resize( k_report - k_text, 0xCC );
                text.append_range( tail );

                return emulation::c_program::load( program( text ) );
            } };

            bytes_t virtual_one{ };

            to( virtual_one, { 0xB8, 0x05, 0x00, 0x00, 0x00, 0xE9 }, k_vm_code ); // mov eax, 5; jmp vm

            const auto before{ with_tail( virtual_one ) };
            const auto after{ with_tail( { 0x89, 0x0A, 0xC3 } ) }; // mov [ rdx ], ecx; ret

            expect_true( "both programs load", before && after );

            if ( !before || !after )
                return;

            const auto is_called_by{ [ & ]( devirt::vmprotect::c_callees& callees ) {
                return callees.is_called(
                    after->address_of( k_function ), { after->address_of( binary::c_rva{ k_vm_code } ) } );
            } };

            const auto at_tail{ after->address_of( binary::c_rva{ k_report } ) };

            devirt::vmprotect::c_callees old{ *before };
            devirt::vmprotect::c_callees alone{ *after };
            devirt::vmprotect::c_callees rebuilt{ *after, &*before };

            expect_true( "the VM hides that it leaves rax alone", is_called_by( old ) );
            expect_true( "the new code shows it", !is_called_by( alone ) );
            expect_true( "it is called in both programs or in none", is_called_by( rebuilt ) );

            expect_true( "the new code keeps more", alone.kept_over( at_tail ) != old.kept_over( at_tail ) );
            expect_true( "what is known of it stays", rebuilt.kept_over( at_tail ) == old.kept_over( at_tail ) );
        }

        /// @brief which registers a function reads that its caller gave it, beside its arguments
        void check_taken( ) {
            // or r10, -1 / 1; mov rax, r10; ret
            expect_true(
                "a number whatever was there", is_called( { 0x49, 0x83, 0xCA, 0xFF, 0x4C, 0x89, 0xD0, 0xC3 } ) );
            expect_true( "a bit put into it", !is_called( { 0x49, 0x83, 0xCA, 0x01, 0x4C, 0x89, 0xD0, 0xC3 } ) );
            // and r10, 0 / 1; mov rax, r10; ret
            expect_true( "nothing is left of it", is_called( { 0x49, 0x83, 0xE2, 0x00, 0x4C, 0x89, 0xD0, 0xC3 } ) );
            expect_true( "a bit is left", !is_called( { 0x49, 0x83, 0xE2, 0x01, 0x4C, 0x89, 0xD0, 0xC3 } ) );

            // mov [ rsp + 8 ], rdi / [ rdx ], rdi; lea rax, [ rdi + rcx ]; mov rdi, [ rsp + 8 ]; ret
            expect_true(
                "saved in its frame",
                is_called(
                    { 0x48, 0x89, 0x7C, 0x24, 0x08, 0x48, 0x8D, 0x04, 0x0F, 0x48, 0x8B, 0x7C, 0x24, 0x08, 0xC3 } ) );
            expect_true(
                "written elsewhere",
                !is_called( { 0x48, 0x89, 0x3A, 0x48, 0x8D, 0x04, 0x0F, 0x48, 0x8B, 0x7C, 0x24, 0x08, 0xC3 } ) );

            // mov r8, rdi; mov rdi, rcx; mov [ rdi ], rdx; mov rdi, r8; xor eax, eax; ret
            expect_true(
                "saved in a register",
                is_called(
                    { 0x49, 0x89, 0xF8, 0x48, 0x89, 0xCF, 0x48, 0x89, 0x17, 0x4C, 0x89, 0xC7, 0x31, 0xC0, 0xC3 } ) );
            // mov r8, rdi; lea rax, [ r8 + rcx ]; ret
            expect_true( "the copy is used", !is_called( { 0x49, 0x89, 0xF8, 0x49, 0x8D, 0x04, 0x08, 0xC3 } ) );
            // mov r8, rdi; mov r9, r8; lea rax, [ r9 + rcx ]; ret
            expect_true(
                "a copy of the copy is",
                !is_called( { 0x49, 0x89, 0xF8, 0x4D, 0x89, 0xC1, 0x49, 0x8D, 0x04, 0x09, 0xC3 } ) );
            // mov r8d, edi; ret; and mov rax, rdi; ret
            expect_true( "half of it is copied", !is_called( { 0x41, 0x89, 0xF8, 0xC3 } ) );
            expect_true( "it is the result", !is_called( { 0x48, 0x89, 0xF8, 0xC3 } ) );

            // sub rsp, 28h; mov r8, rdi; call [ MulDiv ]; add rsp, 28h; ret
            bytes_t passes{ 0x48, 0x83, 0xEC, 0x28, 0x49, 0x89, 0xF8 };

            to( passes, { 0xFF, 0x15 }, k_slots );
            plain( passes, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            expect_true( "the copy may be an argument", !is_called( passes ) );

            bytes_t thunk{ };

            to( thunk, { 0xFF, 0x25 }, k_slots ); // jmp [ MulDiv ]

            expect_true( "what only jumps to an imported function", is_called( thunk ) );

            bytes_t by_variable{ };

            to( by_variable, { 0xFF, 0x25 }, k_pointer ); // jmp [ pointer ]

            expect_true( "a jump through a variable of the program", is_called( by_variable ) );
        }

        /// @brief a way into the VM through a piece that lies in another function, @p into its bytes, by a call: what
        ///        follows that is no code
        [[nodiscard]] bool is_called_past_a_piece( const std::uint32_t into ) {
            bytes_t text{ };

            plain( text, { 0x41, 0x56 } );                   // push r14
            to( text, { 0xE8 }, k_report + into );           // call piece
            plain( text, { 0x48, 0x8D, 0x04, 0x3E, 0xC3 } ); // lea rax, [ rsi + rdi ]; ret

            const auto size{ static_cast< std::uint32_t >( text.size( ) ) };

            text.resize( k_report - k_text, 0xCC );

            plain( text, { 0x90, 0x90 } );
            to( text, { 0xE9 }, k_vm_code );

            auto file{ program( text ) };

            list_functions( file, { { k_text, k_text + size }, { k_report, k_report + 7 } } );

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image
                && devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( k_function ), { image->address_of( binary::c_rva{ k_vm_code } ) } );
        }

        /// @brief a place that is the end of one function for one run and the beginning of another function for a
        ///        different one
        void check_jumped_to( ) {
            bytes_t text{ 0x48, 0x8D, 0x04, 0x0B }; // lea rax, [ rbx + rcx ]

            to( text, { 0xE9 }, k_report ); // jmp report

            const auto call{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            to( text, { 0xE8 }, k_report ); // call report

            text.resize( k_report - k_text, 0xCC );
            text.append_range( bytes_t{ 0xB8, 0x05, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 5; ret

            constexpr std::uint32_t k_later{ k_report + 0x20 };

            text.resize( k_later - k_text, 0xCC );

            to( text, { 0xE9 }, k_report ); // jmp report

            using listed_t = std::vector< std::pair< std::uint32_t, std::uint32_t > >;

            const listed_t::value_type report{ k_report, k_report + 6 };
            const listed_t::value_type runs{ k_other_function, k_other_function + 6 };
            const listed_t::value_type jumps{ k_text, k_text + 6 };

            for ( const auto& listed :
                  { listed_t{ report }, listed_t{ runs }, listed_t{ jumps }, listed_t{ jumps, report } } ) {
                const auto is_listed{ std::ranges::contains( listed, report ) };
                auto       file{ program( text ) };

                list_functions( file, listed );

                const auto image{ emulation::c_program::load( file ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                if ( !image )
                    return;

                const auto at{ [ & ]( const std::uint32_t rva ) { return image->address_of( binary::c_rva{ rva } ); } };

                devirt::vmprotect::c_callees callees{ *image };

                const auto is_called{
                    [ & ]( const std::optional< binary::c_address > from, const std::uint32_t entry ) {
                        return callees.is_called(
                            at( k_report ),
                            { .m_returns_to = at( k_vm_code ), .m_from = from, .m_entry = at( entry ) } );
                    } };

                constexpr std::uint32_t k_jump{ k_text + 4 };

                expect_true( "called", is_called( std::nullopt, k_other_function ) );
                expect_true( "one that takes rbx is not", !callees.is_called( at( k_text ), { at( k_vm_code ) } ) );
                // what is in the table is a function in any case
                expect_true( "nor where that one jumps", is_called( at( k_jump ), k_other_function ) == is_listed );
                expect_true( "nor where one behind the padding does", is_called( at( k_later ), k_text ) == is_listed );
                expect_true( "behind another instruction of it", is_called( at( k_text ), k_other_function ) );
                expect_true( "called by another function", is_called( at( call ), k_other_function ) );
                expect_true( "called still", is_called( std::nullopt, k_other_function ) );
                expect_true( "the function that runs jumps there itself", is_called( at( k_jump ), k_text ) );
            }
        }

        /// @brief where a function ends that the table does not have
        void check_end_of_unlisted( ) {
            struct case_t {
                std::string   m_name{ };
                bytes_t       m_code{ };
                std::uint32_t m_size{ };
            };

            const std::array cases{
                // mov eax, ecx; ret
                case_t{ "at the padding", { 0x8B, 0xC1, 0xC3 }, 3 },
                // clc; add eax, 1; add eax, 1; add eax, 1; ret
                case_t{ "a zero of an instruction is no padding",
                        { 0xF8, 0x05, 1, 0, 0, 0, 0x05, 1, 0, 0, 0, 0x05, 1, 0, 0, 0, 0xC3 },
                        17 },
                // test ecx, ecx; je on; ret; int3; int3; on: mov eax, ecx; ret
                case_t{ "behind a branch over padding",
                        { 0x85, 0xC9, 0x74, 0x03, 0xC3, 0xCC, 0xCC, 0x8B, 0xC1, 0xC3 },
                        10 },
                // jmp on; int3; int3; on: mov eax, ecx; ret
                case_t{ "a jump over padding leaves it", { 0xEB, 0x02, 0xCC, 0xCC, 0x8B, 0xC1, 0xC3 }, 2 },
                // jmp check; nop; nop; again: dec ecx; check: test ecx, ecx; jne again; ret
                case_t{ "a loop that is aligned",
                        { 0xEB, 0x04, 0x90, 0x90, 0xFF, 0xC9, 0x85, 0xC9, 0x75, 0xFA, 0xC3 },
                        11 },
                case_t{ "where nothing is any more", { 0xC3, 0x00, 0x00, 0x00, 0x00 }, 1 },
                case_t{ "at a listed one", { 0xC3, 0x8B, 0xC1, 0xC3 }, 1 },
                case_t{ "a jump over a listed one", { 0x74, 0x01, 0xC3, 0x8B, 0xC1, 0xC3 }, 6 },
            };

            for ( const auto& [ name, code, size ] : cases ) {
                auto text{ code };

                text.resize( k_report - k_text, 0xCC );

                auto file{ program( text ) };

                list_functions( file, { { k_text + 1, k_text + 4 } } );

                const auto image{ emulation::c_program::load( file ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                if ( image )
                    expect_equal(
                        name,
                        std::format( "{}", devirt::vmprotect::end_of_unlisted( *image, k_function ) - k_function ),
                        std::format( "{}", size ) );
            }
        }

        /// @brief where a function goes on as the last thing it does, and the table does not have the place: another
        ///        function, or its own code
        void check_goes_on( ) {
            bytes_t text{ 0xC3 }; // ret

            text.resize( k_report - k_text, 0xCC );
            text.append_range( bytes_t{ 0x33, 0xC0, 0xC3 } ); // xor eax, eax; ret

            constexpr std::uint32_t k_listed{ k_report + 0x10 };
            constexpr std::uint32_t k_near{ k_report + 0x20 };
            constexpr std::uint32_t k_inside{ k_near + 2 };
            constexpr std::uint32_t k_virtual{ k_report + 0x30 };

            text.resize( k_listed - k_text, 0xCC );
            text.append_range( bytes_t{ 0xC3 } );
            text.resize( k_near - k_text, 0xCC );
            text.append_range( bytes_t{ 0xEB, 0x00, 0x33, 0xC0, 0xC3 } ); // jmp on; on: xor eax, eax; ret
            text.resize( k_virtual - k_text, 0xCC );

            to( text, { 0xE9 }, k_vm_code );
            plain( text, { 0x33, 0xC0, 0xC3 } ); // the next one, with no gap

            auto file{ program( text ) };

            list_functions( file, { { k_listed, k_listed + 1 } } );

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return;

            const auto goes_on{ [ & ]( const std::uint32_t entry, const std::uint32_t at ) {
                return devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( binary::c_rva{ at } ),
                    { .m_entry = image->address_of( binary::c_rva{ entry } ) } );
            } };

            expect_true( "from a virtual one", goes_on( k_virtual, k_report ) );
            expect_true( "from a virtual one to what is behind it", goes_on( k_virtual, k_virtual + 5 ) );
            expect_true( "from a listed one", goes_on( k_listed, k_report ) );
            expect_true( "from one that ends before", goes_on( k_text, k_report ) );
            expect_true( "to one that is before", goes_on( k_near, k_report ) );
            expect_true( "in its own code", !goes_on( k_near, k_inside ) );
            expect_true( "into the VM", !goes_on( k_listed, k_virtual ) );
        }

        /// @brief whether a function is called where the call returns into the program's own code: to @p before, and
        ///        then a jump to the VM
        [[nodiscard]] bool is_called_from_a_piece( const std::initializer_list< std::uint8_t > before ) {
            bytes_t text{ 0x8B, 0xC1, 0xC3 }; // mov eax, ecx; ret

            text.resize( k_quiet - k_text, 0xCC );

            plain( text, before );
            to( text, { 0xE9 }, k_vm_code );
            plain( text, { 0xC3 } );

            const auto image{ emulation::c_program::load( program( text ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image
                && devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( k_function ), { image->address_of( binary::c_rva{ k_quiet } ) } );
        }

        /// @brief whether a function is called where the call returns into another listed one, whose unwind data begins
        ///        with @p head
        [[nodiscard]] bool is_called_from_listed( const std::uint32_t head ) {
            constexpr std::uint32_t k_unwind{ k_table + 0x120 };

            bytes_t text{ 0x8B, 0xC1, 0xC3 }; // mov eax, ecx; ret

            text.resize( k_quiet - k_text, 0xCC );

            to( text, { 0xE8 }, k_text ); // call the first; ret

            const auto back{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            plain( text, { 0xC3 } );

            auto file{ program( text ) };

            list_functions( file, { { k_text, k_text + 3 }, { k_quiet, back + 1 } } );
            put( file, k_table + 20, k_unwind );
            put( file, k_unwind, head );

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image
                && devirt::vmprotect::c_callees{ *image }.is_called(
                    image->address_of( k_function ),
                    { .m_returns_to = image->address_of( binary::c_rva{ back } ),
                      .m_entry      = image->address_of( binary::c_rva{ k_other_function } ) } );
        }

        void check_entry( ) {
            // one step of a prologue, and where that ends
            expect_true( "a call by a piece its compiler put apart", is_called_from_listed( 0x0001'0001 ) );
            expect_true( "one by another function", !is_called_from_listed( 0x0001'0401 ) );

            expect_true( "a call into the middle of another function", is_called_past_a_piece( 2 ) );
            expect_true( "a call of that function", !is_called_past_a_piece( 0 ) );

            expect_true(
                "a call by what the protector left, which goes back to the VM", is_called_from_a_piece( { } ) );
            // jne over the jump / ret
            expect_true( "one by code that decides", !is_called_from_a_piece( { 0x75, 0x05 } ) );
            expect_true( "one by code that returns", !is_called_from_a_piece( { 0xC3 } ) );
        }

        /// @brief code that takes away, or writes over, what it is to return by
        void check_return_address( ) {
            struct case_t {
                std::string m_name{ };
                bytes_t     m_code{ };
                bool        m_loses{ };
            };

            const std::vector< case_t > cases{
                // mov [ rsp ], rax; ret
                { "written over", { 0x48, 0x89, 0x04, 0x24, 0xC3 }, true },
                // push rax; mov [ rsp + 8 ], rcx; ret
                { "written over below a push", { 0x50, 0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3 }, true },
                // lea rsp, [ rsp + 8 ]; ret
                { "taken off", { 0x48, 0x8D, 0x64, 0x24, 0x08, 0xC3 }, true },
                // pop rax; ret
                { "popped", { 0x58, 0xC3 }, true },
                // push rax; mov [ rsp ], rcx; pop rcx; ret
                { "a word of its own", { 0x50, 0x48, 0x89, 0x0C, 0x24, 0x59, 0xC3 }, false },
                // mov [ rsp + 8 ], rcx; ret
                { "the home of its argument", { 0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3 }, false },
                // mov rax, [ rsp ]; ret
                { "read", { 0x48, 0x8B, 0x04, 0x24, 0xC3 }, false },
                // sub rsp, 28h; add rsp, 28h; ret
                { "a frame", { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28, 0xC3 }, false },
                // call next; next: mov [ rsp + 8 ], rcx; ret
                { "written over after a call", { 0xE8, 0, 0, 0, 0, 0x48, 0x89, 0x4C, 0x24, 0x08, 0xC3 }, true },
                // call next; next: mov [ rsp ], rcx; ret
                { "the return address of a call", { 0xE8, 0, 0, 0, 0, 0x48, 0x89, 0x0C, 0x24, 0xC3 }, false },
                // jmp next; next: pop rax; ret
                { "popped after a jump", { 0xE9, 0, 0, 0, 0, 0x58, 0xC3 }, true },
                // test ecx, ecx; je next; next: pop rax; ret
                { "popped after a decision", { 0x85, 0xC9, 0x74, 0, 0x58, 0xC3 }, false },
                // itself: jmp itself
                { "a jump to itself", { 0xEB, 0xFE }, false },
            };

            for ( const auto& [ name, code, loses ] : cases ) {
                const auto image{ emulation::c_program::load( program( code ) ) };

                expect_true(
                    "the return address: " + name,
                    image && devirt::vmprotect::loses_return_address( *image, k_function ) == loses );
            }
        }

        /// @brief how many arguments a function takes, by what of its caller's stack it can read
        void check_arguments( ) {
            struct case_t {
                std::string                  m_name{ };
                bytes_t                      m_code{ };
                std::optional< std::size_t > m_taken{ };
            };

            bytes_t into_vm{ };
            bytes_t by_a_call{ };

            to( into_vm, { 0xE9 }, k_vm_code );
            to( by_a_call, { 0xE8 }, k_vm_code );

            by_a_call.push_back( 0xC3 );

            const std::vector< case_t > cases{
                { "none on the stack", { 0x8B, 0xC1, 0xC3 }, 4 },                        // mov eax, ecx; ret
                { "a fifth", { 0x8B, 0x44, 0x24, 0x28, 0xC3 }, 5 },                      // mov eax, [ rsp + 28h ]
                { "the home of the fourth", { 0x8B, 0x44, 0x24, 0x20, 0xC3 }, 4 },       // mov eax, [ rsp + 20h ]
                { "eight bytes across two", { 0x48, 0x8B, 0x44, 0x24, 0x2C, 0xC3 }, 6 }, // mov rax, [ rsp + 2Ch ]
                { "its address", { 0x48, 0x8D, 0x44, 0x24, 0x28, 0xC3 }, std::nullopt }, // lea rax, [ rsp + 28h ]
                { "any of them", { 0x8B, 0x44, 0xCC, 0x28, 0xC3 }, std::nullopt }, // mov eax, [ rsp + rcx * 8 + 28h ]
                { "through a pointer", { 0xFF, 0xE1 }, std::nullopt },             // jmp rcx
                { "in the VM", into_vm, std::nullopt },
                { "in the VM, which a call leads into", by_a_call, std::nullopt },
                // sub rsp, 38h; mov eax, [ rsp + 60h ]; add rsp, 38h; ret
                { "past a frame", { 0x48, 0x83, 0xEC, 0x38, 0x8B, 0x44, 0x24, 0x60, 0x48, 0x83, 0xC4, 0x38, 0xC3 }, 5 },
                // sub rsp, 38h; mov eax, [ rsp + rcx * 4 + 20h ]; add rsp, 38h; ret
                { "an array of its own",
                  { 0x48, 0x83, 0xEC, 0x38, 0x8B, 0x44, 0x8C, 0x20, 0x48, 0x83, 0xC4, 0x38, 0xC3 },
                  4 },
                // lea rax, [ rsp + 10h ]; mov [ rax ], ecx; ret
                { "a pointer to where a register argument is kept",
                  { 0x48, 0x8D, 0x44, 0x24, 0x10, 0x89, 0x08, 0xC3 },
                  4 },
                // mov [ rsp + 20h ], r9; lea rax, [ rsp + 10h ]; mov ecx, [ rax ]; ret
                { "any number of them",
                  { 0x4C, 0x89, 0x4C, 0x24, 0x20, 0x48, 0x8D, 0x44, 0x24, 0x10, 0x8B, 0x08, 0xC3 },
                  std::nullopt },
                // mov rax, rsp; push rbx; mov ecx, [ rax + 30h ]; pop rbx; ret
                { "by a copy of rsp", { 0x48, 0x8B, 0xC4, 0x53, 0x8B, 0x48, 0x30, 0x5B, 0xC3 }, 6 },
                // push rbp; mov rbp, rsp; sub rsp, rcx; mov eax, [ rbp + 38h ]; mov rsp, rbp; pop rbp; ret
                { "with room of any size",
                  { 0x55, 0x48, 0x8B, 0xEC, 0x48, 0x2B, 0xE1, 0x8B, 0x45, 0x38, 0x48, 0x8B, 0xE5, 0x5D, 0xC3 },
                  6 },
                // sub rsp, rcx; mov eax, [ rsp + 1028h ]; add rsp, rcx; ret
                { "by rsp past such room",
                  { 0x48, 0x2B, 0xE1, 0x8B, 0x84, 0x24, 0x28, 0x10, 0, 0, 0x48, 0x03, 0xE1, 0xC3 },
                  std::nullopt },
                // sub rsp, 28h; call rcx; mov eax, [ rsp + 50h ]; add rsp, 28h; ret
                { "after a call",
                  { 0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD1, 0x8B, 0x44, 0x24, 0x50, 0x48, 0x83, 0xC4, 0x28, 0xC3 },
                  5 },
                // sub rsp, 28h; jmp rax; nop; mov eax, [ rsp + 58h ]; add rsp, 28h; ret
                { "behind a jump through a table",
                  { 0x48, 0x83, 0xEC, 0x28, 0xFF, 0xE0, 0x90, 0x8B, 0x44, 0x24, 0x58, 0x48, 0x83, 0xC4, 0x28, 0xC3 },
                  6 },
                // jmp rax; mov eax, [ rsp + 28h ]; ret
                { "of the function a pointer leads to", { 0xFF, 0xE0, 0x8B, 0x44, 0x24, 0x28, 0xC3 }, std::nullopt },
                // test ecx, ecx; je there; push rax; there: mov eax, [ rsp + 28h ]; ret
                { "two depths at one place",
                  { 0x85, 0xC9, 0x74, 0x01, 0x50, 0x8B, 0x44, 0x24, 0x28, 0xC3 },
                  std::nullopt } };

            for ( const auto& [ name, code, taken ] : cases ) {
                auto file{ program( code ) };

                put( file, k_table, k_function );
                put( file, k_table + 4, k_function + static_cast< std::uint32_t >( code.size( ) ) );

                const auto image{ emulation::c_program::load( std::move( file ) ) };

                expect_true(
                    "arguments: " + name,
                    image
                        && devirt::vmprotect::c_callees{ *image }.arguments_of( image->address_of( k_function ) )
                               == taken );
            }
        }

        /// @brief a call into the middle of a listed function: compiled code has none, the way into the VM does
        void check_arguments_past_a_piece( ) {
            constexpr std::uint32_t k_middle{ k_report + 4 };

            // call middle; mov eax, [ rsp + 28h ]; ret
            bytes_t calls_middle{ };

            to( calls_middle, { 0xE8 }, k_middle );
            plain( calls_middle, { 0x8B, 0x44, 0x24, 0x28, 0xC3 } );

            // sub rsp, 28h; call function; mov eax, [ rsp + 50h ]; add rsp, 28h; ret
            bytes_t calls_begin{ 0x48, 0x83, 0xEC, 0x28 };

            to( calls_begin, { 0xE8 }, k_report );
            plain( calls_begin, { 0x8B, 0x44, 0x24, 0x50, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto taken{ []( const bytes_t& first, const std::uint32_t into_vm ) {
                // ret up to the place that goes on in the VM
                bytes_t text( into_vm - k_text, 0xC3 );

                to( text, { 0xE8 }, k_vm_code );

                const auto image{ emulation::c_program::load(
                    two_with_frames( first, { text.begin( ) + ( k_report - k_text ), text.end( ) } ) ) };

                return image ? devirt::vmprotect::c_callees{ *image }.arguments_of( image->address_of( k_function ) )
                             : std::nullopt;
            } };

            expect_true( "arguments: a piece that goes into the VM", !taken( calls_middle, k_middle ) );
            expect_true( "arguments: a piece that comes back", taken( calls_middle, k_middle + 1 ) == 5 );
            expect_true( "arguments: a virtual function is called", taken( calls_begin, k_report ) == 5 );
        }

        /// @brief one entry of the exception table
        struct entry_t {
            enum class e_kind : std::uint8_t {
                called,
                moved_out, ///< its frame is there already
                chained,   ///< a further part of the first one
            };

            std::uint32_t m_begin{ };
            std::uint32_t m_end{ };
            e_kind        m_kind{ };
        };

        /// @brief the functions that do not return in a program with the code @p text and the function table @p entries
        /// @param import the name of its second imported function
        [[nodiscard]] std::set< std::string > never_return(
            const bytes_t& text, const std::vector< entry_t >& entries, const std::string_view import = "Sleep" ) {
            constexpr std::uint32_t k_entry{ 12 };
            constexpr std::uint32_t k_unwind{ k_table + 0x100 };
            constexpr std::uint32_t k_unwind_moved{ k_table + 0x120 };
            constexpr std::uint32_t k_unwind_chained{ k_table + 0x140 };
            constexpr std::size_t   k_nt{ 0x80 };
            constexpr std::size_t k_size_of_table{ k_nt
                                                   + offsetof( binary::windows::pe_nt_headers64_t, m_optional )
                                                   + offsetof( binary::windows::pe_optional_header64_t, m_directories )
                                                   + std::to_underlying( binary::pe::e_directory::exceptions )
                                                         * sizeof( binary::windows::pe_data_directory_t )
                                                   + sizeof( std::uint32_t ) };

            auto file{ with_second_import( called( text ), import ) };

            put( file, k_size_of_table, static_cast< std::uint32_t >( entries.size( ) ) * k_entry );
            put( file, k_unwind_moved, std::uint32_t{ 0x0001'0001 } ); // one code, no prologue
            put( file, k_unwind_chained, std::uint32_t{ 0x21 } );      // UNW_FLAG_CHAININFO

            for ( std::uint32_t at{ k_table }; const auto& e : entries ) {
                put( file, at, e.m_begin );
                put( file, at + 4, e.m_end );
                put( file, at + 8,
                     std::array{ k_unwind, k_unwind_moved, k_unwind_chained }[ std::to_underlying( e.m_kind ) ] );

                if ( at == k_table ) {
                    put( file, k_unwind_chained + 4, e.m_begin );
                    put( file, k_unwind_chained + 8, e.m_end );
                    put( file, k_unwind_chained + 12, k_unwind );
                }

                at += k_entry;
            }

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image ? devirt::vmprotect::c_callees{ *image }.never_return( ) : std::set< std::string >{ };
        }

        /// @brief the functions that do not return in a program where the first function ends with a call of the
        ///        second, and the second calls Sleep, followed by @p after
        [[nodiscard]] std::set< std::string > never_return( const bytes_t& after ) {
            constexpr std::uint32_t k_sleeps{ k_text + 0x40 };

            bytes_t text{ };

            plain( text, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
            to( text, { 0xE8 }, k_sleeps );            // call sleeps

            const auto first_end{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            text.resize( k_sleeps - k_text, 0xCC );

            plain( text, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
            to( text, { 0xFF, 0x15 }, k_slots + 8 );   // call [ Sleep ]

            text.append_range( after );

            const auto second_end{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            text.resize( 0x100, 0xCC );

            return never_return( text, { { k_text, first_end }, { k_sleeps, second_end } } );
        }

        void check_no_return( ) {
            const std::set< std::string > all{ "Sleep", "sub_1000", "sub_1040" };

            expect_true( "nothing after the call: neither of them comes back", never_return( { } ) == all );
            expect_true( "nor with a trap there", never_return( { 0xCC } ) == all );

            // add rsp, 28h; ret: the caller of this one has nothing after its call, which tells of this one alone
            const std::set< std::string > of_the_call{ "sub_1000", "sub_1040" };

            expect_true(
                "what comes back to code does", never_return( { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ) == of_the_call );

            // sub rsp, 28h; call jump; jump: jmp [ Sleep ]
            constexpr std::uint32_t k_jump{ k_text + 0x40 };

            bytes_t through{ 0x48, 0x83, 0xEC, 0x28 };

            to( through, { 0xE8 }, k_jump );

            const auto end{ k_text + static_cast< std::uint32_t >( through.size( ) ) };

            through.resize( k_jump - k_text, 0xCC );

            to( through, { 0xFF, 0x25 }, k_slots + 8 );

            expect_true(
                "a jump to one that does not come back",
                never_return( through, { { k_text, end } } )
                    == std::set< std::string >{ "Sleep", "sub_1000", "sub_1040" } );

            // sub rsp, 28h; call waits; add rsp, 28h; ret; waits: jmp waits; ret
            constexpr std::uint32_t k_waits{ k_text + 0x40 };

            bytes_t loop{ 0x48, 0x83, 0xEC, 0x28 };

            to( loop, { 0xE8 }, k_waits );
            plain( loop, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto loop_end{ k_text + static_cast< std::uint32_t >( loop.size( ) ) };

            loop.resize( k_waits - k_text, 0xCC );
            loop.append_range( bytes_t{ 0xEB, 0xFE, 0xC3 } );

            expect_true(
                "one that never leaves its loop, where no call is the last thing a function does",
                never_return( loop, { { k_text, loop_end }, { k_waits, k_waits + 3 } } )
                    == std::set< std::string >{ "sub_1000", "sub_1040" } );
        }

        /// @brief RaiseException returns if a handler continues the exception. that is not allowed with
        ///        EXCEPTION_NONCONTINUABLE, the lowest bit of the second argument
        void check_no_return_of_raised( ) {
            const auto raises{ []( const bytes_t& before, const std::string_view import = "RaiseException" ) {
                bytes_t text{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

                text.append_range( before );

                to( text, { 0xFF, 0x15 }, k_slots + 8 );
                plain( text, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

                return never_return(
                    text, { { k_text, k_text + static_cast< std::uint32_t >( text.size( ) ) } }, import );
            } };

            const std::set< std::string > itself{ "sub_1000" };

            const bytes_t final{ 0xBA, 0x01, 0x00, 0x00, 0x00 }; // mov edx, 1

            const auto after_final{ [ &final ]( const std::initializer_list< std::uint8_t > more ) {
                auto out{ final };

                out.insert( out.end( ), more );

                return out;
            } };

            bytes_t after_call{ 0x48, 0x83, 0xEC, 0x28 };

            after_call.append_range( final );

            to( after_call, { 0xFF, 0x15 }, k_slots );

            after_call.erase( after_call.begin( ), after_call.begin( ) + 4 );

            expect_true( "one that must not continue", raises( final ) == itself );
            expect_true( "another function given the same", raises( final, "Sleep" ).empty( ) );
            expect_true( "with other flags", raises( { 0xBA, 0x02, 0x00, 0x00, 0x00 } ).empty( ) );
            expect_true( "with none", raises( { 0x33, 0xD2 } ).empty( ) );             // xor edx, edx
            expect_true( "with what it is given", raises( { 0x8B, 0xD1 } ).empty( ) ); // mov edx, ecx
            expect_true( "the flags were written over", raises( after_final( { 0x33, 0xD2 } ) ).empty( ) );
            expect_true( "a call may have changed them", raises( after_call ).empty( ) );
            expect_true( "through a jump", raises( after_final( { 0xEB, 0x00 } ) ) == itself );

            // test ecx, ecx; jne past: on both ways, and then with xor edx, edx on one of them
            expect_true( "on two paths", raises( after_final( { 0x85, 0xC9, 0x75, 0x01, 0x90 } ) ) == itself );
            expect_true( "on one of two", raises( after_final( { 0x85, 0xC9, 0x75, 0x02, 0x33, 0xD2 } ) ).empty( ) );
        }

        /// @brief functions in several parts, and what the protector has left of a function. a call at the end of a
        ///        part is no proof that it does not return
        void check_no_return_in_parts( ) {
            using enum entry_t::e_kind;

            constexpr std::uint32_t k_part{ k_text + 0x40 };
            const auto              padded{
                []( bytes_t& text, const std::uint32_t to_rva ) { text.resize( to_rva - k_text, 0xCC ); } };

            // jmp part; add rsp, 28h; ret; part: call [ Sleep ]; jmp back
            bytes_t moved{ 0x48, 0x83, 0xEC, 0x28 };

            to( moved, { 0xE9 }, k_part );

            const auto back{ k_text + static_cast< std::uint32_t >( moved.size( ) ) };

            plain( moved, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto moved_end{ k_text + static_cast< std::uint32_t >( moved.size( ) ) };

            padded( moved, k_part );
            to( moved, { 0xFF, 0x15 }, k_slots + 8 );
            to( moved, { 0xE9 }, back );

            const auto part_end{ k_text + static_cast< std::uint32_t >( moved.size( ) ) };

            expect_true(
                "a call in a part moved out",
                never_return( moved, { { k_text, moved_end }, { k_part, part_end, moved_out } } ).empty( ) );

            // call [ Sleep ]; the next part: add rsp, 28h; ret
            bytes_t cut{ 0x48, 0x83, 0xEC, 0x28 };

            to( cut, { 0xFF, 0x15 }, k_slots + 8 );

            const auto cut_at{ k_text + static_cast< std::uint32_t >( cut.size( ) ) };

            plain( cut, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto cut_end{ k_text + static_cast< std::uint32_t >( cut.size( ) ) };

            expect_true(
                "a call at the end of a part",
                never_return( cut, { { k_text, cut_at }, { cut_at, cut_end, chained } } ).empty( ) );

            // push rdx; call the VM, straight and through what is left of another function; behind it: call [ Sleep ]
            bytes_t left{ 0xC3 };

            padded( left, k_part );
            plain( left, { 0x52, 0x58 } ); // push rdx; pop rax

            const auto piece{ k_text + static_cast< std::uint32_t >( left.size( ) ) - 1 };

            to( left, { 0xE9 }, k_vm_code );

            for ( const auto into : { k_vm_code, piece } ) {
                auto virtual_one{ bytes_t{ 0x52 } };

                to( virtual_one, { 0xE8 }, into );
                to( virtual_one, { 0xFF, 0x15 }, k_slots + 8 );

                const auto end{ k_text + static_cast< std::uint32_t >( virtual_one.size( ) ) };

                virtual_one.append_range( left | std::views::drop( virtual_one.size( ) ) );

                expect_true(
                    std::format( "what the protector left of a function, by {:#x}", into ),
                    never_return(
                        virtual_one,
                        { { k_text, end }, { k_part, k_text + static_cast< std::uint32_t >( left.size( ) ) } } )
                        .empty( ) );
            }
        }

        /// @brief a function of the program's that calls a virtual one is still read
        void check_no_return_beside_the_vm( ) {
            constexpr std::uint32_t k_virtual{ k_text + 0x40 };

            bytes_t text{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            to( text, { 0xE8 }, k_virtual );
            to( text, { 0xFF, 0x15 }, k_slots + 8 ); // call [ Sleep ]

            const auto end{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            text.resize( k_virtual - k_text, 0xCC );

            plain( text, { 0x52 } ); // push rdx
            to( text, { 0xE8 }, k_vm_code );

            const auto virtual_end{ k_text + static_cast< std::uint32_t >( text.size( ) ) };

            expect_true(
                "one that calls a virtual function",
                never_return( text, { { k_text, end }, { k_virtual, virtual_end } } )
                    == std::set< std::string >{ "Sleep", "sub_1000" } );
        }

        /// @brief the xmm registers the function in @p file uses the whole of
        [[nodiscard]] arch::c_register_set vectors_in( const bytes_t& file ) {
            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image ? devirt::vmprotect::c_callees{ *image }.vectors_of( image->address_of( k_function ) )
                         : arch::c_register_set{ };
        }

        [[nodiscard]] arch::c_register_set vectors_of( const bytes_t& code ) {
            return vectors_in( called( code ) );
        }

        /// @brief a copy of a whole register, or an operation on all of it, uses the upper half where the result is
        void check_copied_vectors( ) {
            using arch::c_register_set;

            const auto after{ []( bytes_t code, const bytes_t& more ) {
                code.append_range( more );
                return code;
            } };

            const bytes_t copy{ 0x66, 0x0F, 0x28, 0xF0 };        // movapd xmm6, xmm0
            const bytes_t masked{ 0x66, 0x0F, 0x54, 0xC1 };      // andpd xmm0, xmm1
            const bytes_t doubled{ 0x66, 0x0F, 0x14, 0xC0 };     // unpcklpd xmm0, xmm0
            const bytes_t store_whole{ 0x0F, 0x11, 0x31, 0xC3 }; // movups [ rcx ], xmm6; ret
            const bytes_t store_half{ 0xF2, 0x0F, 0x11, 0x31, 0xC3 };
            const bytes_t whole_0{ 0x0F, 0x11, 0x01, 0xC3 }; // movups [ rcx ], xmm0; ret
            const bytes_t half_0{ 0xF2, 0x0F, 0x11, 0x01, 0xC3 };

            expect_true( "a copy whose lower half is stored", vectors_of( after( copy, store_half ) ).empty( ) );
            expect_true(
                "a copy that is stored whole", vectors_of( after( copy, store_whole ) ) == c_register_set::xmm( 0 ) );
            expect_true( "the lower half of two masked", vectors_of( after( masked, half_0 ) ).empty( ) );
            expect_true(
                "all of two masked",
                vectors_of( after( masked, whole_0 ) ) == ( c_register_set::xmm( 0 ) | c_register_set::xmm( 1 ) ) );
            expect_true( "a lower half twice", vectors_of( after( doubled, whole_0 ) ).empty( ) );

            // shufps xmm0, xmm0, by; movups [ rcx ], xmm0; ret
            const auto shuffled{
                [ & ]( const std::uint8_t by ) { return vectors_of( after( { 0x0F, 0xC6, 0xC0, by }, whole_0 ) ); } };

            expect_true( "its first number everywhere", shuffled( 0x00 ).empty( ) );
            expect_true( "its third one", shuffled( 0x02 ) == c_register_set::xmm( 0 ) );

            // movhlps xmm1, xmm0; movsd [ rcx ], xmm1; ret
            expect_true(
                "the upper half moved down",
                vectors_of( { 0x0F, 0x12, 0xC8, 0xF2, 0x0F, 0x11, 0x09, 0xC3 } ) == c_register_set::xmm( 0 ) );

            // test ecx, ecx; jne copies; stores: movups [ rcx ], xmm6; ret; copies: movapd xmm6, xmm0; jmp stores
            expect_true(
                "a copy on the path looked at last",
                vectors_of( { 0x85, 0xC9, 0x75, 0x04, 0x0F, 0x11, 0x31, 0xC3, 0x66, 0x0F, 0x28, 0xF0, 0xEB, 0xF6 } )
                    == c_register_set::xmm( 0 ) );

            // pmovmskb eax, xmm0; ret
            expect_true(
                "a number made of all of it",
                vectors_of( { 0x66, 0x0F, 0xD7, 0xC0, 0xC3 } ) == c_register_set::xmm( 0 ) );

            // sub rsp, 28h; movaps xmm1, xmm0; call second; ...; add rsp, 28h; ret
            const auto passing{ []( const bytes_t& then, const bytes_t& second ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x28, 0x0F, 0x28, 0xC8 };

                to( code, { 0xE8 }, k_report );

                code.append_range( then );
                code.append_range( bytes_t{ 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                return vectors_in( two_with_frames( code, second ) );
            } };

            const bytes_t whole_1{ 0x0F, 0x11, 0x09, 0xC3 };      // movups [ rcx ], xmm1; ret
            const bytes_t half_1{ 0xF2, 0x0F, 0x11, 0x09, 0xC3 }; // movsd [ rcx ], xmm1; ret
            const bytes_t store{ 0x0F, 0x11, 0x01 };              // movups [ rcx ], xmm0

            expect_true( "a copy passed on, used whole", passing( { }, whole_1 ) == c_register_set::xmm( 0 ) );
            expect_true( "a copy passed on, its half used", passing( { }, half_1 ).empty( ) );
            expect_true( "what is there after a call is an answer", passing( store, half_1 ).empty( ) );
        }

        /// @brief whether the caller of the function uses all of xmm0, with @p after behind the call
        /// @param second another function, at k_report
        [[nodiscard]] bool gives_vector( const bytes_t& after, const bytes_t& second = { 0xC3 } ) {
            bytes_t text{ 0xC3 };

            text.resize( k_report - k_text, 0xCC );
            text.append_range( second );

            const auto image{ emulation::c_program::load( called( text, after ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image && devirt::vmprotect::c_callees{ *image }.gives_vector( image->address_of( k_function ) );
        }

        void check_given_vectors( ) {
            // movsd [ rsp + 20h ], xmm0; ret
            expect_true( "a number is stored", !gives_vector( { 0xF2, 0x0F, 0x11, 0x44, 0x24, 0x20, 0xC3 } ) );
            // movups [ rsp + 20h ], xmm0; ret
            expect_true( "a vector is stored", gives_vector( { 0x0F, 0x11, 0x44, 0x24, 0x20, 0xC3 } ) );
            // xorps xmm0, xmm0; movups [ rsp + 20h ], xmm0; ret
            expect_true(
                "another one is stored", !gives_vector( { 0x0F, 0x57, 0xC0, 0x0F, 0x11, 0x44, 0x24, 0x20, 0xC3 } ) );
            // movaps xmm6, xmm0; mulsd xmm6, xmm6; ret
            expect_true( "a copy is multiplied", !gives_vector( { 0x0F, 0x28, 0xF0, 0xF2, 0x0F, 0x59, 0xF6, 0xC3 } ) );
            // movaps xmm6, xmm0; mulps xmm6, xmm6; ret
            expect_true( "with four numbers", gives_vector( { 0x0F, 0x28, 0xF0, 0x0F, 0x59, 0xF6, 0xC3 } ) );
            // shufps xmm0, xmm0, 0; movups [ rcx ], xmm0; ret
            expect_true(
                "a number is put everywhere", !gives_vector( { 0x0F, 0xC6, 0xC0, 0x00, 0x0F, 0x11, 0x01, 0xC3 } ) );
            // movss xmm0, xmm1; movups [ rcx ], xmm0; ret
            expect_true(
                "one element is replaced", gives_vector( { 0xF3, 0x0F, 0x10, 0xC1, 0x0F, 0x11, 0x01, 0xC3 } ) );

            // vmulsd xmm3, xmm0, xmm0; ret
            expect_true( "a number is multiplied, avx", !gives_vector( { 0xC5, 0xFB, 0x59, 0xD8, 0xC3 } ) );
            // vmulsd xmm3, xmm0, xmm0; vmovups [ rcx ], xmm3; ret
            expect_true(
                "and the rest of the product stored too",
                gives_vector( { 0xC5, 0xFB, 0x59, 0xD8, 0xC5, 0xF8, 0x11, 0x19, 0xC3 } ) );
            // vucomisd xmm0, xmm1; ret
            expect_true( "it is compared, avx", !gives_vector( { 0xC5, 0xF9, 0x2E, 0xC1, 0xC3 } ) );
            // vfmadd231sd xmm0, xmm1, xmm2; ret
            expect_true( "something is added, fma", !gives_vector( { 0xC4, 0xE2, 0xF1, 0xB9, 0xC2, 0xC3 } ) );
            // vunpckhpd xmm1, xmm0, xmm0; ret
            expect_true( "its upper half is moved down, avx", gives_vector( { 0xC5, 0xF9, 0x15, 0xC8, 0xC3 } ) );
            // vmovhlps xmm1, xmm0, xmm0; ret
            expect_true( "in the other way", gives_vector( { 0xC5, 0xF8, 0x12, 0xC8, 0xC3 } ) );

            bytes_t passes{ 0xE8, 0, 0, 0, 0, 0xC3 }; // call second; ret

            put( passes, 1, k_report - ( k_caller + 10 ) );

            // movups [ rcx ], xmm0; ret / movsd [ rcx ], xmm0; ret
            expect_true( "it is passed on and used whole", gives_vector( passes, { 0x0F, 0x11, 0x01, 0xC3 } ) );
            expect_true(
                "it is passed on and its half used", !gives_vector( passes, { 0xF2, 0x0F, 0x11, 0x01, 0xC3 } ) );
        }

        void check_vectors( ) {
            // sub rsp, 18h; the move of xmm6 to [ rsp ]; xor eax, eax; add rsp, 18h; ret
            for ( const auto& [ name, move ] : { std::pair{ "movaps", bytes_t{ 0x0F, 0x29, 0x34, 0x24 } },
                                                 std::pair{ "movapd", bytes_t{ 0x66, 0x0F, 0x29, 0x34, 0x24 } },
                                                 std::pair{ "movupd", bytes_t{ 0x66, 0x0F, 0x11, 0x34, 0x24 } } } ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x18 };

                code.append_range( move );
                code.append_range( bytes_t{ 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x18, 0xC3 } );

                expect_true(
                    std::format( "a register put aside by {} is no argument", name ), is_called( code, k_text ) );
            }

            // movups [ rcx ], xmm1; ret / movsd [ rcx ], xmm1; ret / movaps xmm1, xmm2; movups [ rcx ], xmm1; ret
            expect_true(
                "a whole register stored", vectors_of( { 0x0F, 0x11, 0x09, 0xC3 } ) == arch::c_register_set::xmm( 1 ) );
            expect_true( "the half that is an argument", vectors_of( { 0xF2, 0x0F, 0x11, 0x09, 0xC3 } ).empty( ) );

            // movq xmm0, xmm0; movups [ rcx ], xmm0; ret
            expect_true(
                "a lower half that fills the register it is in",
                vectors_of( { 0xF3, 0x0F, 0x7E, 0xC0, 0x0F, 0x11, 0x01, 0xC3 } ).empty( ) );
            expect_true(
                "one written before it is read",
                vectors_of( { 0x0F, 0x28, 0xCA, 0x0F, 0x11, 0x09, 0xC3 } ) == arch::c_register_set::xmm( 2 ) );

            // pcmpeqd xmm1, xmm1 / xmm1, xmm0; movups [ rcx ], xmm1; ret
            expect_true(
                "one compared with itself: all ones",
                vectors_of( { 0x66, 0x0F, 0x76, 0xC9, 0x0F, 0x11, 0x09, 0xC3 } ).empty( ) );
            expect_true(
                "one compared with another",
                vectors_of( { 0x66, 0x0F, 0x76, 0xC8, 0x0F, 0x11, 0x09, 0xC3 } )
                    == ( arch::c_register_set::xmm( 0 ) | arch::c_register_set::xmm( 1 ) ) );
        }

        /// @brief which registers a callee may change the function @p code, with @p helper at k_report, is known to
        ///        keep
        /// @param pointed to its address is in the program's data
        [[nodiscard]] arch::c_register_set kept(
            const bytes_t& code, const bytes_t& helper = { 0xC3 }, const bool pointed = false ) {
            auto text{ code };

            text.resize( k_report - k_text, 0xCC );
            text.append_range( helper );

            auto file{ program( text ) };

            if ( pointed )
                put( file, k_data + 0x100, k_base + k_function.value( ) );

            const auto image{ emulation::c_program::load( std::move( file ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            return image ? devirt::vmprotect::kept_by( *image, k_function ) : arch::c_register_set{ };
        }

        void check_kept( ) {
            using enum arch::e_gpr;

            const auto all{ arch::k_win64.volatiles( ) };
            const auto but{ [ all ]( const arch::e_gpr r ) { return all - arch::c_register_set::of( r ); } };

            expect_true( "mov eax, [ rcx ]; ret keeps all but rax", kept( { 0x8B, 0x01, 0xC3 } ) == but( a ) );
            // test ecx, ecx; je done; xor r8d, r8d; done: ret
            expect_true(
                "what it does on some path", kept( { 0x85, 0xC9, 0x74, 0x03, 0x45, 0x33, 0xC0, 0xC3 } ) == but( r8 ) );
            expect_true(
                "movaps xmm1, xmm0; ret", kept( { 0x0F, 0x28, 0xC8, 0xC3 } ) == all - arch::c_register_set::xmm( 1 ) );

            bytes_t calling{ };

            to( calling, { 0xE8 }, k_report ); // call helper
            plain( calling, { 0xC3 } );

            // xor r9d, r9d; ret
            expect_true( "what one it calls does", kept( calling, { 0x45, 0x33, 0xC9, 0xC3 } ) == but( r9 ) );

            bytes_t imported{ };

            to( imported, { 0xFF, 0x15 }, k_slots ); // call [ slot0 ]
            plain( imported, { 0xC3 } );

            expect_true( "one that calls an imported function", kept( imported ).empty( ) );
            expect_true( "one that jumps to a register", kept( { 0xFF, 0xE0 } ).empty( ) ); // jmp rax

            bytes_t virtual_one{ };

            to( virtual_one, { 0xE9 }, k_vm_code ); // jmp the VM

            expect_true( "a virtual one", kept( virtual_one ).empty( ) );

            const bytes_t reads{ 0x8B, 0x01, 0xC3 }; // mov eax, [ rcx ]; ret
            bytes_t       calls{ 0xE8, 0, 0, 0, 0, 0xC3 };

            put( calls, 1, k_function.value( ) - ( k_report + 5 ) );

            expect_true( "one only data leads to", kept( reads, { 0xC3 }, true ).empty( ) );
            expect_true( "one that is called too", kept( reads, calls, true ) == but( a ) );
        }

        /// @brief whether a function gives a second result to a caller that seems to read one
        void check_gives_second( ) {
            constexpr std::uint32_t k_behind{ k_caller + 5 };

            const bytes_t reads{ 0x48, 0x8B, 0xCA, 0xC3 }; // mov rcx, rdx; ret
            const auto    gives{ []( const bytes_t& file ) {
                const auto image{ emulation::c_program::load( file ) };

                return image && devirt::vmprotect::c_callees{ *image }.gives_second( image->address_of( k_function ) );
            } };

            expect_true( "a second result: mov edx, ecx", gives( called( { 0x8B, 0xD1, 0xC3 }, reads ) ) );
            expect_true( "it leaves rdx alone: mov eax, ecx", !gives( called( { 0x8B, 0xC1, 0xC3 }, reads ) ) );

            // sub rsp, 28h; call [ Sleep ]
            bytes_t sleeps{ 0x48, 0x83, 0xEC, 0x28 };

            to( sleeps, { 0xFF, 0x15 }, k_slots + 8 );

            const auto end{ k_text + static_cast< std::uint32_t >( sleeps.size( ) ) };
            auto       file{ called( sleeps, reads ) };

            expect_true( "one that calls another", gives( file ) );

            // the caller ends behind the call
            list_functions( file, { { k_text, end }, { k_caller, k_behind }, { k_behind, k_behind + 4 } } );

            expect_true( "one that does not come back: another function reads rdx", !gives( file ) );

            // it is called again behind the call, and jumps to: mov rcx, rdx; xor edx, edx; ret
            const auto called_twice{ [ & ]( bytes_t code ) {
                to( code, { 0xE9 }, k_report );

                auto twice{ two_with_frames( code, { 0x48, 0x8B, 0xCA, 0x33, 0xD2, 0xC3 } ) };

                put( twice, k_behind, std::uint8_t{ 0xE8 } );
                put( twice, k_behind + 1, k_text - ( k_behind + 5 ) );

                return twice;
            } };

            // sub rsp, 28h; add rsp, 28h
            expect_true(
                "it goes on to a function that takes rdx",
                gives( called_twice( { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x83, 0xC4, 0x28 } ) ) );
            expect_true( "it is virtual, and that is a piece of the protector", !gives( called_twice( { } ) ) );

            constexpr binary::c_address k_outside{ 0x0000'7FF1'2345'6000 };

            const auto outside{ [ & ]( const bytes_t& code, const bool wanted ) {
                const auto image{ emulation::c_program::load( code ) };

                if ( !image )
                    return false;

                devirt::vmprotect::c_callees callees{ *image };

                return callees.pointed_to_gives_second( ) == wanted
                    && callees.gives_second( k_outside ) == wanted
                    && !callees.gives_second( emulation::k_import_stubs );
            } };

            const auto plain_one{ in_protector( called( { 0xC3 } ) ) };

            expect_true(
                "one outside the image, of a compiler that gives them", outside( among_pairs( plain_one ), true ) );
            expect_true( "of one that does not", outside( plain_one, false ) );
        }

        /// @brief which registers of arguments a function reads on no way
        void check_unread( ) {
            using enum arch::e_gpr;

            const auto registers{ []( const std::initializer_list< arch::e_gpr > each ) {
                arch::c_register_set out{ };

                for ( const auto r : each )
                    out |= arch::c_register_set::of( r );

                return out;
            } };

            const auto all{ registers( { c, d, r8, r9 } ) };
            const auto none{ arch::c_register_set{ } };

            struct case_t {
                std::string          m_name{ };
                bytes_t              m_code{ };
                arch::c_register_set m_unread{ };
                bytes_t              m_helper{ 0xC3 }; ///< at k_report
            };

            // call helper, then @p behind
            const auto calling{ []( const bytes_t& behind ) {
                bytes_t out{ };

                to( out, { 0xE8 }, k_report );

                out.append_range( behind );

                return out;
            } };

            bytes_t imported{ 0x48, 0x8B, 0xD1 }; // mov rdx, rcx
            bytes_t jumps{ };
            bytes_t into_vm{ 0x45, 0x33, 0xC0 }; // xor r8d, r8d

            to( imported, { 0xFF, 0x15 }, k_slots ); // call [ slot0 ]
            plain( imported, { 0xC3 } );
            to( jumps, { 0xFF, 0x25 }, k_slots ); // jmp [ slot0 ]
            to( into_vm, { 0xE9 }, k_vm_code );

            const std::vector< case_t > cases{
                { "ret", { 0xC3 }, all },
                // test rcx, rcx; je done; mov rdx, [ rcx + 8 ]; test rdx, rdx; done: ret
                { "one written on the path that reads it, and left alone on the other",
                  { 0x48, 0x85, 0xC9, 0x74, 0x07, 0x48, 0x8B, 0x51, 0x08, 0x48, 0x85, 0xD2, 0xC3 },
                  registers( { d, r8, r9 } ) },
                // test ecx, ecx; je there; mov edx, 1; there: mov eax, edx; ret
                { "one written on some path only",
                  { 0x85, 0xC9, 0x74, 0x05, 0xBA, 1, 0, 0, 0, 0x8B, 0xC2, 0xC3 },
                  registers( { r8, r9 } ) },
                // mov dl, 1; mov eax, edx; ret
                { "one written in part", { 0xB2, 0x01, 0x8B, 0xC2, 0xC3 }, registers( { c, r8, r9 } ) },
                // movzx edx, byte ptr [ rcx ]; mov eax, edx; ret
                { "a narrow value that fills it", { 0x0F, 0xB6, 0x11, 0x8B, 0xC2, 0xC3 }, registers( { d, r8, r9 } ) },
                { "xor edx, edx; mov eax, edx; ret", { 0x33, 0xD2, 0x8B, 0xC2, 0xC3 }, all },
                { "cmove edx, ecx; mov eax, edx; ret",
                  { 0x0F, 0x44, 0xD1, 0x8B, 0xC2, 0xC3 },
                  registers( { r8, r9 } ) },
                { "mov [ rsp + 10h ], rdx; ret", { 0x48, 0x89, 0x54, 0x24, 0x10, 0xC3 }, registers( { c, r8, r9 } ) },
                { "syscall; ret", { 0x0F, 0x05, 0xC3 }, none },
                { "one that calls an imported function", imported, registers( { d } ) },
                { "one that ends in a jump to one", jumps, none },
                { "jmp rax", { 0xFF, 0xE0 }, none },
                { "a virtual one", into_vm, registers( { r8 } ) },
                { "what one it calls reads",
                  calling( { 0xC3 } ),
                  registers( { c, d, r9 } ),
                  { 0x41, 0x8B, 0xC0, 0xC3 } },
                // mov eax, r8d; ret, behind one that leaves it alone, and behind xor r8d, r8d
                { "after a call that leaves it alone", calling( { 0x41, 0x8B, 0xC0, 0xC3 } ),
                  registers( { c, d, r9 } ) },
                { "after one that does not", calling( { 0x41, 0x8B, 0xC0, 0xC3 } ), all, { 0x45, 0x33, 0xC0, 0xC3 } },
                // mov eax, edx; ret, behind xor edx, edx
                { "a second result, which may be what the function called was given",
                  calling( { 0x8B, 0xC2, 0xC3 } ),
                  registers( { c, r8, r9 } ),
                  { 0x33, 0xD2, 0xC3 } },
            };

            for ( const auto& [ name, code, unread, helper ] : cases ) {
                auto text{ code };

                text.resize( k_report - k_text, 0xCC );
                text.append_range( helper );

                const auto image{ emulation::c_program::load( program( text ) ) };

                expect_true(
                    "not read: " + name,
                    image
                        && devirt::vmprotect::c_callees{ *image }.unread_by( image->address_of( k_function ) )
                               == unread );
            }

            // test ecx, ecx; je done; xor edx, edx; done: ret, and a caller with mov rcx, rdx behind the call
            const auto gives{ emulation::c_program::load(
                called( { 0x85, 0xC9, 0x74, 0x02, 0x33, 0xD2, 0xC3 }, { 0x48, 0x8B, 0xCA, 0xC3 } ) ) };

            expect_true(
                "not read, except as a second result that some path leaves as it was given",
                gives
                    && devirt::vmprotect::c_callees{ *gives }.unread_by( gives->address_of( k_function ) )
                           == registers( { r8, r9 } ) );
        }

    } // namespace

    static int run( ) {
        check_result( );
        check_nested( );
        check_helpers( );
        check_pieces( );
        check_piece_from_a_body( );
        check_taken( );
        check_rebuilt( );
        check_entry( );
        check_jumped_to( );
        check_end_of_unlisted( );
        check_lost_code( );
        check_found_through_another( );
        check_goes_on( );
        check_return_address( );
        check_arguments( );
        check_arguments_past_a_piece( );
        check_kept( );
        check_gives_second( );
        check_unread( );
        check_no_return( );
        check_no_return_in_parts( );
        check_no_return_of_raised( );
        check_no_return_beside_the_vm( );
        check_vectors( );
        check_copied_vectors( );
        check_given_vectors( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
