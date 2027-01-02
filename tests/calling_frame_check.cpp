#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "built_function.hpp"
#include "calling_functions.hpp"
#include "check.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/judge/moved_frame.hpp"
#include "devirt/recovery/paths/read_run.hpp"
#include "devirt/replay/heads.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "recovered_code.hpp"

namespace devmp::tests {

    namespace {

        constexpr std::uint32_t k_inner{ k_text + 0x40 };
        constexpr std::size_t   k_rbp{ 5 };

        /// @brief a function that calls one inside the VM, which keeps rbx for its caller by a push and in its home,
        ///        and calls another
        [[nodiscard]] bytes_t keeps_inside( ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            to( code, { 0xE8 }, k_inner );                   // call inner
            plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

            code.resize( k_inner - k_text, 0xCC );

            plain( code, { 0x53 } );                               // inner: push rbx
            plain( code, { 0x48, 0x8B, 0x1C, 0x24 } );             // begins: mov rbx, [ rsp ]
            plain( code, { 0x48, 0x89, 0x5C, 0x24, 0x18 } );       // mov [ rsp + 18h ], rbx, in its home
            plain( code, { 0x48, 0x89, 0x5C, 0x24, 0x30 } );       // mov [ rsp + 30h ], rbx, past it
            plain( code, { 0x48, 0x89, 0x4C, 0x24, 0x10 } );       // mov [ rsp + 10h ], rcx
            plain( code, { 0x48, 0x83, 0xEC, 0x20 } );             // sub rsp, 20h
            to( code, { 0xE8 }, k_ordinary );                      // call ordinary
            plain( code, { 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3 } ); // add rsp, 20h; pop rbx; ret

            return among_virtual( code );
        }

        /// @brief a call of that function
        [[nodiscard]] devirt::recovery::scenario_t with_kept_inside(
            const emulation::c_program& image, const bool junk ) {
            constexpr std::size_t k_rbx{ 3 };

            return { .m_arguments     = { 7 },
                     .m_junk          = { .m_seed = 1, .m_inside = true, .m_saved = junk },
                     .m_inner_entries = { { .m_function = image.address_of( binary::c_rva{ k_inner } ),
                                            .m_at       = image.address_of( binary::c_rva{ k_inner + 1 } ),
                                            .m_base     = arch::k_rsp,
                                            .m_return   = k_word,
                                            .m_saved    = { { 0, k_rbx } } } } };
        }

        /// @brief the words where registers are kept while that function makes its call
        [[nodiscard]] std::vector< binary::c_address > kept_inside_at(
            const emulation::c_program& image, const bool junk ) {
            emulation::c_emulator        emulator{ image, emulation::e_call_mode::oracle };
            devirt::vmprotect::c_callees callees{ image };
            const auto                   own{ devirt::recovery::own_calls_of( callees ) };
            std::vector< std::uint8_t >  scratch{ };

            const auto  run{ devirt::recovery::run_with(
                emulator, own, k_function, with_kept_inside( image, junk ), 1000, scratch ) };
            const auto& calls{ run.m_result.m_outside };

            expect_true( "it makes one call", calls.size( ) == 1 );

            return calls.empty( ) ? std::vector< binary::c_address >{ } : calls.front( ).m_saved;
        }

        constexpr std::uint8_t  k_top{ 0x20 };     ///< the VM's words, down from a register
        constexpr std::uint32_t k_bottom{ 0x210 }; ///< and up to it from the stack pointer, the first time

        /// @brief a function that calls another one inside the VM. that one has 5 and 6 in the first and last word of
        ///        its frame, and passes on their addresses, with the address of an uninitialized word and of the home
        ///        of its argument
        /// @param aligned moves its stack pointer down by so many bytes
        [[nodiscard]] bytes_t works_inside( const std::uint8_t aligned ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            to( code, { 0xE8 }, k_inner );                   // call inner
            plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

            code.resize( k_inner - k_text, 0xCC );

            const auto depth{ static_cast< std::uint8_t >( k_bottom + aligned ) };

            plain( code, { 0x55, 0x48, 0x8B, 0xEC, 0x48, 0x81, 0xEC, depth, 0x02, 0, 0 } ); // rbp = rsp; sub rsp, depth
            plain( code, { 0x48, 0xC7, 0x45, static_cast< std::uint8_t >( -k_top ), 5, 0, 0, 0 } ); // [ rbp - 20h ] = 5
            plain( code, { 0x48, 0xC7, 0x04, 0x24, 6, 0, 0, 0 } );                                  // [ rsp ] = 6
            plain( code, { 0x90 } );                                                                // begins: nop
            plain( code, { 0x48, 0x8B, 0x4D, static_cast< std::uint8_t >( -k_top ) } ); // mov rcx, [ rbp - 20h ]
            plain( code, { 0x48, 0x8B, 0x14, 0x24 } );                                  // mov rdx, [ rsp ]
            plain( code, { 0x4C, 0x8B, 0x85, 0x00, 0xFF, 0xFF, 0xFF } );                // mov r8, [ rbp - 100h ]
            plain( code, { 0x4C, 0x8B, 0x4D, 0x10 } );                                  // mov r9, [ rbp + 10h ]
            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x48, 0x8B, 0xE5, 0x5D, 0xC3 } ); // mov rsp, rbp; pop rbp; ret

            return in_protector( called( code ) );
        }

        /// @brief where a function is entered inside the VM, all is junk but the words the VM works with, wherever the
        ///        stack pointer is this time
        void check_entered_inside( ) {
            constexpr std::uint32_t k_begins{ k_inner + 0x1B };

            for ( const auto aligned : std::to_array< std::uint8_t >( { 0, 8 } ) ) {
                const auto image{ emulation::c_program::load( works_inside( aligned ) ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                if ( !image )
                    return;

                const auto given_with{ [ & ]( const bool inside ) {
                    emulation::c_emulator        emulator{ *image, emulation::e_call_mode::oracle };
                    devirt::vmprotect::c_callees callees{ *image };
                    std::vector< std::uint8_t >  scratch{ };

                    const devirt::recovery::scenario_t given{
                        .m_arguments     = { 7 },
                        .m_junk          = { .m_seed = 1, .m_inside = inside },
                        .m_inner_entries = { { .m_function = image->address_of( binary::c_rva{ k_inner } ),
                                               .m_at       = image->address_of( binary::c_rva{ k_begins } ),
                                               .m_base     = k_rbp,
                                               .m_return   = k_word,
                                               .m_held     = { k_top, k_bottom },
                                               .m_depth    = k_bottom } } };

                    const auto  run{ devirt::recovery::run_with(
                        emulator, devirt::recovery::own_calls_of( callees ), k_function, given, 1000, scratch ) };
                    const auto& calls{ run.m_result.m_outside };

                    expect_true( "it makes one call", calls.size( ) == 1 );

                    return calls.empty( ) ? std::vector< std::uint64_t >( 4 ) : calls.front( ).m_arguments;
                } };

                const auto as_is{ given_with( false ) };
                const auto junk{ given_with( true ) };

                expect_true( "a word at the top is the VM's", as_is[ 0 ] == 5 && junk[ 0 ] == 5 );
                expect_true(
                    std::format( "one at the bottom, {} further down", aligned ), as_is[ 1 ] == 6 && junk[ 1 ] == 6 );
                expect_true( "one between holds anything", as_is[ 2 ] != junk[ 2 ] );
                expect_true( "the home of its argument does", as_is[ 3 ] != junk[ 3 ] );
            }
        }

        /// @brief what the judge sees of the function of @p image in a call with @p given
        [[nodiscard]] std::vector< devirt::judge::known_run_t > watched_run(
            const emulation::c_program& image, devirt::recovery::scenario_t given ) {
            emulation::c_emulator_pool           oracles{ image, 1, emulation::e_call_mode::oracle };
            const devirt::judge::calling_input_t input{ .m_given = std::move( given ) };

            return devirt::judge::watch_calls( image, oracles, k_function, { &input, 1 } );
        }

        /// @brief a function called inside the VM saves registers of its caller. writes of the judge must not hit them
        void check_saved_inside( ) {
            const auto image{ emulation::c_program::load( keeps_inside( ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return;

            // the word with its return address
            const auto place{ emulation::c_emulator::k_entry_rsp - 0x30U };

            expect_true(
                "by a push and in its home",
                kept_inside_at( *image, true ) == std::vector{ place - 8U, place + 0x10U } );
            expect_true( "with no junk there", kept_inside_at( *image, false ).empty( ) );

            for ( const auto over : { true, false } ) {
                auto given{ with_kept_inside( *image, true ) };

                given.m_answers.resize( 1 );
                given.m_answers.front( ).m_writes.push_back(
                    { .m_place = { over ? place - 8U : emulation::c_emulator::k_scratch },
                      .m_bytes = std::vector< std::uint8_t >( 8, 0x5A ) } );
                given.m_scratch.resize( emulation::c_emulator::k_scratch_size );

                const auto runs{ watched_run( *image, std::move( given ) ) };

                expect_true( "the judge has the run", runs.size( ) == 1 );
                expect_true(
                    over ? "a call writes over what is kept: not in the run" : "elsewhere: it does",
                    !runs.empty( ) && runs.front( ).m_input.m_given.m_answers.front( ).m_writes.empty( ) == over );
            }
        }

        constexpr std::uint8_t k_own_frame{ 0x48 };
        constexpr std::uint8_t k_own_local{ 0x20 };

        /// @brief a function in a tiny VM with rbp as the stack pointer. two words of the VM are where the function
        ///        then has its frame, and it passes the address of a local to a call
        /// @param sets the handler that sets rbp. it uses the register for something else first, and ends with a jump
        ///        through it
        [[nodiscard]] bytes_t takes_a_frame( const bool sets ) {
            bytes_t code{ 0x48, 0x8B, 0xEC }; // mov rbp, rsp

            plain( code, { 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 } );       // sub rsp, 100h
            plain( code, { 0x48, 0x83, 0xC5, 0xF0 } );                         // add rbp, -10h
            plain( code, { 0x48, 0x89, 0x4D, 0x00 } );                         // mov [ rbp ], rcx
            plain( code, { 0x4C, 0x8D, 0x5D, 0xC8 } );                         // lea r11, [ rbp - 38h ]
            plain( code, { 0x4C, 0x89, 0x5D, 0x08, 0x4C, 0x8B, 0x5D, 0x08 } ); // it goes through [ rbp + 8 ]
            plain( code, { 0x8B, 0xE9, 0x49, 0x8B, 0xEB } );                   // mov ebp, ecx; mov rbp, r11
            plain( code, { 0x48, 0x8D, 0x35, 0x02, 0x00, 0x00, 0x00 } );       // lea rsi, [ next ]

            code.append_range( sets ? bytes_t{ 0xFF, 0xE6 } : bytes_t{ 0xEB, 0x00 } ); // jmp rsi, or jmp next

            plain( code, { 0xC7, 0x45, k_own_local, 0x05, 0x00, 0x00, 0x00 } ); // mov dword [ rbp + 20h ], 5
            plain( code, { 0x48, 0x8D, 0x4D, k_own_local } );                   // lea rcx, [ rbp + 20h ]
            plain( code, { 0x48, 0x8B, 0xE5 } );                                // mov rsp, rbp
            to( code, { 0xE8 }, k_ordinary );
            plain( code, { 0x48, 0x83, 0xC4, k_own_frame, 0xC3 } ); // add rsp, 48h; ret

            return among_virtual( code );
        }

        /// @brief the words of the frame that count as written in a run of the function of @p file
        [[nodiscard]] std::set< binary::c_address > written_in_frame( const bytes_t& file ) {
            using namespace devirt::recovery;

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return { };

            emulation::c_emulator        emulator{ *image, emulation::e_call_mode::record };
            devirt::vmprotect::c_callees callees{ *image };
            symbolic::c_arena            arena{ };
            devirt::replay::c_heads      heads{ };
            std::vector< std::uint8_t >  scratch{ };
            const scenario_t             given{ .m_arguments = { 0x1234, 0, 0, 0 } };

            const auto done{ run_with( emulator, own_calls_of( callees ), k_function, given, 1000, scratch ) };
            auto       read{ c_run_reader{ arena, *image }.read( done, given, heads, { }, std::nullopt ) };

            expect_equal( "the run is read", read.m_error, "" );

            std::set< binary::c_address > out{ };

            for ( const auto& e : recorded_run( read, done, given ).m_effects )
                if ( e.m_kind == devirt::model::effect_t::e_kind::store && e.m_in_frame )
                    out.insert( e.m_at );

            return out;
        }

        /// @brief what the VM had on the stack before the function took its frame there, the function never wrote
        void check_frame_taken( ) {
            const auto end{ emulation::c_emulator::k_entry_rsp };
            const auto local{ end - k_own_frame + k_own_local };

            expect_true( "the local alone is written", written_in_frame( takes_a_frame( true ) ) == std::set{ local } );
            expect_true(
                "a pointer that is no stack pointer yet does not count",
                written_in_frame( takes_a_frame( false ) ) == std::set{ local, end - ( 2UZ * k_word ), end - k_word } );
        }

        constexpr std::uint32_t k_bytecode{ k_text + 0x200 };
        constexpr std::uint32_t k_taken{ k_text + 0x42 }; ///< the instruction behind the one that takes the frame

        /// @brief a function in a tiny VM with rbp as the stack pointer, which reads its bytecode through rsi. the VM
        ///        leaves 1234h where the function then has its frame. the function never writes that word, but passes
        ///        it on
        [[nodiscard]] bytes_t passes_what_is_left( ) {
            bytes_t code{ 0x48, 0x89, 0x6C, 0x24, 0x08 }; // mov [ rsp + 8 ], rbp

            plain( code, { 0x48, 0x89, 0x74, 0x24, 0x10 } );                   // mov [ rsp + 10h ], rsi
            plain( code, { 0x48, 0x8B, 0xEC } );                               // mov rbp, rsp
            plain( code, { 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 } );       // sub rsp, 100h
            plain( code, { 0x48, 0x83, 0xC5, 0xF0 } );                         // add rbp, -10h
            to( code, { 0x48, 0x8D, 0x35 }, k_bytecode );                      // lea rsi, [ bytecode ]
            plain( code, { 0x8B, 0x06 } );                                     // mov eax, [ rsi ]
            plain( code, { 0x48, 0xC7, 0x45, 0xF0, 0x34, 0x12, 0, 0 } );       // mov qword [ rbp - 10h ], 1234h
            plain( code, { 0x4C, 0x8D, 0x5D, 0xC8 } );                         // lea r11, [ rbp - 38h ]
            plain( code, { 0x4C, 0x89, 0x5D, 0x08, 0x4C, 0x8B, 0x5D, 0x08 } ); // it goes through [ rbp + 8 ]
            plain( code, { 0x49, 0x8B, 0xEB } );                               // mov rbp, r11
            plain( code, { 0x4C, 0x8D, 0x15, 0x03, 0x00, 0x00, 0x00 } );       // lea r10, [ next ]
            plain( code, { 0x41, 0xFF, 0xE2 } );                               // jmp r10
            plain( code, { 0x48, 0x8B, 0x55, 0x28 } );                         // mov rdx, [ rbp + 28h ]
            plain( code, { 0x48, 0x8B, 0xE5 } );                               // mov rsp, rbp
            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, k_own_frame } ); // xor eax, eax; add rsp, 48h
            plain( code, { 0x48, 0x8B, 0x6C, 0x24, 0x08 } );              // mov rbp, [ rsp + 8 ]
            plain( code, { 0x48, 0x8B, 0x74, 0x24, 0x10, 0xC3 } );        // mov rsi, [ rsp + 10h ]; ret

            return in_protector( called( code ) );
        }

        /// @brief such a word is a number that is the same in each run, but new code cannot have it
        void check_what_is_left( ) {
            expect_equal( "a word the VM left in the frame, passed on", tried_in( passes_what_is_left( ) ).m_why, "" );
        }

        /// @brief the second argument that function passes on if the first @p size bytes of its frame are junk when
        ///        register @p r is @p value. the frame is at @p base
        [[nodiscard]] std::uint64_t left_if(
            const std::uint64_t size,
            const std::size_t   r,
            const std::uint64_t value,
            const bool          inside = true,
            const std::size_t   base   = k_rbp ) {
            const auto image{ emulation::c_program::load( passes_what_is_left( ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return 0;

            emulation::c_emulator        emulator{ *image, emulation::e_call_mode::oracle };
            devirt::vmprotect::c_callees callees{ *image };

            const auto  run{ devirt::recovery::run_with(
                emulator, devirt::recovery::own_calls_of( callees ), k_function,
                { .m_junk         = { .m_seed = 1, .m_inside = inside },
                  .m_taken_frames = { { .m_at        = image->address_of( binary::c_rva{ k_taken } ),
                                        .m_registers = { { r, value } },
                                        .m_base      = base,
                                        .m_size      = size } } },
                1000 ) };
            const auto& calls{ run.m_result.m_outside };

            expect_true( "it makes one call", calls.size( ) == 1 );

            return calls.empty( ) ? 0 : calls.front( ).m_arguments[ 1 ];
        }

        /// @brief how much of the memory gets junk, and when
        void check_junk_in_frame( ) {
            constexpr std::size_t   k_rsi{ 6 };
            constexpr std::uint64_t k_left{ 0x1234 };
            constexpr std::uint64_t k_place{ 0x28 }; ///< where the word is, from the beginning of the frame

            const auto bytecode{ ( k_base + k_bytecode ).value( ) };

            expect_true( "a word in it is junk", left_if( k_place + k_word, k_rsi, bytecode ) != k_left );
            expect_true( "one past it is not", left_if( k_place, k_rsi, bytecode ) == k_left );
            expect_true(
                "elsewhere in the bytecode it is not", left_if( k_place + k_word, k_rsi, bytecode + 1 ) == k_left );
            expect_true(
                "nor in a run without junk inside", left_if( k_place + k_word, k_rsi, bytecode, false ) == k_left );
            expect_true(
                "a frame below the end of the stack is left alone",
                left_if( k_place + k_word, k_rsi, bytecode, true, arch::k_rax ) == k_left );
            expect_true( "one that goes past the return address too", left_if( 0x1000, k_rsi, bytecode ) == k_left );
        }

        /// @brief a function in a tiny VM that takes 48h bytes for its frame, or 88h if it is given 0. the handler that
        ///        uses the frame first is the same, but the VM has its own data further down then
        [[nodiscard]] bytes_t takes_one_of_two( ) {
            bytes_t code{ 0x48, 0x89, 0x6C, 0x24, 0x08 }; // mov [ rsp + 8 ], rbp

            plain( code, { 0x48, 0x89, 0x74, 0x24, 0x10 } );                   // mov [ rsp + 10h ], rsi
            plain( code, { 0x4C, 0x8B, 0xC4, 0x48, 0x8B, 0xEC } );             // mov r8, rsp; mov rbp, rsp
            plain( code, { 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 } );       // sub rsp, 100h
            plain( code, { 0x48, 0x83, 0xC5, 0xF0 } );                         // add rbp, -10h
            to( code, { 0x48, 0x8D, 0x35 }, k_bytecode );                      // lea rsi, [ bytecode ]
            plain( code, { 0x8B, 0x06 } );                                     // mov eax, [ rsi ]
            plain( code, { 0x85, 0xC9, 0x74, 0x06 } );                         // test ecx, ecx; je more
            plain( code, { 0x4C, 0x8D, 0x5D, 0xC8, 0xEB, 0x0B } );             // lea r11, [ rbp - 38h ]; jmp both
            plain( code, { 0x4C, 0x8D, 0x5D, 0x88 } );                         // more: lea r11, [ rbp - 78h ]
            plain( code, { 0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00 } );       // sub rsp, 80h
            plain( code, { 0x4C, 0x89, 0x5D, 0x08, 0x4C, 0x8B, 0x5D, 0x08 } ); // both: it goes through [ rbp + 8 ]
            plain( code, { 0x49, 0x8B, 0xEB } );                               // mov rbp, r11
            plain( code, { 0x4C, 0x8D, 0x15, 0x03, 0x00, 0x00, 0x00 } );       // lea r10, [ next ]
            plain( code, { 0x41, 0xFF, 0xE2 } );                               // jmp r10
            plain( code, { 0x48, 0x8B, 0x55, 0x28 } );                         // mov rdx, [ rbp + 28h ]
            plain( code, { 0x49, 0x8B, 0xE0 } );                               // mov rsp, r8
            plain( code, { 0x48, 0x8B, 0x6C, 0x24, 0x08 } );                   // mov rbp, [ rsp + 8 ]
            plain( code, { 0x48, 0x8B, 0x74, 0x24, 0x10 } );                   // mov rsi, [ rsp + 10h ]
            plain( code, { 0x33, 0xC0, 0xC3 } );                               // xor eax, eax; ret

            return in_protector( called( code ) );
        }

        /// @brief see lifted_function_t::m_taken_frames, of the function of @p file
        [[nodiscard]] std::vector< emulation::taken_frame_t > taken_frames_of(
            const bytes_t& file, const bool keeps_addresses = false ) {
            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return { };

            diagnostics::c_journal       log{ };
            devirt::vmprotect::c_callees callees{ *image };

            const auto lifted{ devirt::recovery::blocks::lift(
                *image, k_function, &callees, log, { .m_keeps_addresses = keeps_addresses } ) };

            expect_equal( "it is recovered", lifted ? "" : lifted.error( ).m_why, "" );

            return lifted ? ( *lifted )->m_taken_frames : std::vector< emulation::taken_frame_t >{ };
        }

        /// @brief a run shows which handler it is in, not how much it has taken. more than the least is not safe to
        ///        overwrite then
        void check_two_frames( ) {
            const auto file{ takes_one_of_two( ) };
            const auto frames{ taken_frames_of( file ) };

            expect_equal( "one place", std::to_string( frames.size( ) ), "1" );
            expect_true( "the smaller one", !frames.empty( ) && frames.front( ).m_size == k_own_frame );
            expect_true( "none if what the VM left counts", taken_frames_of( file, true ).empty( ) );
        }

        /// @brief a function in a tiny VM that takes as much memory as rcx says, and passes its address on
        [[nodiscard]] bytes_t takes_by_a_value( ) {
            constexpr std::uint32_t k_taking{ k_text + 0x400 };
            constexpr std::uint32_t k_moved{ k_vm_code - k_text }; ///< the code is written for k_text

            bytes_t code{ 0x53, 0x55, 0x56 }; // push rbx; push rbp; push rsi

            plain( code, { 0x48, 0x83, 0xEC, 0x30, 0x48, 0x8B, 0xDC } );       // sub rsp, 30h; mov rbx, rsp
            plain( code, { 0x8B, 0xC1, 0x25, 0xF0, 0x0F, 0x00, 0x00 } );       // mov eax, ecx; and eax, 0FF0h
            plain( code, { 0x48, 0x83, 0xC0, 0x10 } );                         // add rax, 10h
            to( code, { 0xE8 }, k_taking - k_moved );                          // call probe
            plain( code, { 0x48, 0x8B, 0xEC } );                               // mov rbp, rsp
            plain( code, { 0x48, 0x81, 0xEC, 0x00, 0x01, 0x00, 0x00 } );       // sub rsp, 100h
            plain( code, { 0x48, 0x83, 0xC5, 0xF0 } );                         // add rbp, -10h
            to( code, { 0x48, 0x8D, 0x35 }, k_bytecode );                      // lea rsi, [ bytecode ]
            plain( code, { 0x44, 0x8B, 0x0E } );                               // mov r9d, [ rsi ]
            plain( code, { 0x48, 0xF7, 0xD8 } );                               // neg rax
            plain( code, { 0x4C, 0x8D, 0x5C, 0x05, 0x10 } );                   // lea r11, [ rbp + rax + 10h ]
            plain( code, { 0x49, 0x8D, 0xA3, 0x00, 0xFF, 0xFF, 0xFF } );       // lea rsp, [ r11 - 100h ]
            plain( code, { 0x4C, 0x89, 0x5D, 0x08, 0x4C, 0x8B, 0x5D, 0x08 } ); // it goes through [ rbp + 8 ]
            plain( code, { 0x49, 0x8B, 0xEB } );                               // mov rbp, r11
            plain( code, { 0x4C, 0x8D, 0x15, 0x03, 0x00, 0x00, 0x00 } );       // lea r10, [ next ]
            plain( code, { 0x41, 0xFF, 0xE2 } );                               // jmp r10
            plain( code, { 0x89, 0x55, 0x20, 0x48, 0x8B, 0xE5 } );             // mov [ rbp + 20h ], edx; mov rsp, rbp
            plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x20 } );                   // lea rcx, [ rsp + 20h ]
            to( code, { 0xFF, 0x15 }, k_slots - k_moved );
            plain( code, { 0x8B, 0x44, 0x24, 0x20, 0x48, 0x8B, 0xE3 } );       // mov eax, [ rsp + 20h ]; mov rsp, rbx
            plain( code, { 0x48, 0x83, 0xC4, 0x30, 0x5E, 0x5D, 0x5B, 0xC3 } ); // add rsp, 30h; pop the three; ret

            bytes_t enters{ };

            to( enters, { 0xE9 }, k_vm_code );

            auto file{ called( enters ) };

            std::ranges::copy( code, file.begin( ) + k_vm_code );
            std::ranges::copy( k_probe, file.begin( ) + k_taking );

            return file;
        }

        /// @brief how much that is only a run knows
        void check_unknown_size( ) {
            const auto file{ takes_by_a_value( ) };

            expect_true( "a frame of an unknown size", taken_frames_of( file ).empty( ) );
            expect_equal( "and it is native", tried_in( file ).m_why, "" );
        }

        /// @brief a piece of the VM: it calls something with rsp above the place where it was entered, and then has its
        ///        stack pointer even higher. run on its own it looks like a function
        [[nodiscard]] bytes_t works_above( ) {
            bytes_t code{ 0x55 }; // push rbp

            plain( code, { 0x48, 0x83, 0xC4, 0x38 } );       // add rsp, 38h
            plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0xC0 } ); // lea rcx, [ rsp - 40h ]
            plain( code, { 0x48, 0x89, 0x54, 0x24, 0xD8 } ); // mov [ rsp - 28h ], rdx
            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xC5, 0xF8 } );       // mov rbp, rsp; add rbp, -8
            plain( code, { 0x48, 0x83, 0xEC, 0x20 } );                         // sub rsp, 20h
            plain( code, { 0x4C, 0x8D, 0x5D, 0x18 } );                         // lea r11, [ rbp + 18h ]
            plain( code, { 0x4C, 0x89, 0x5D, 0x08, 0x4C, 0x8B, 0x5D, 0x08 } ); // it goes through [ rbp + 8 ]
            plain( code, { 0x8B, 0xE9, 0x49, 0x8B, 0xEB } );                   // mov ebp, ecx; mov rbp, r11
            plain( code, { 0x4C, 0x8D, 0x15, 0x03, 0x00, 0x00, 0x00 } );       // lea r10, [ next ]
            plain( code, { 0x41, 0xFF, 0xE2 } );                               // jmp r10
            plain( code, { 0x48, 0x83, 0xEC, 0x18, 0x5D, 0xC3 } );             // sub rsp, 18h; pop rbp; ret

            return in_protector( called( code ) );
        }

        void check_above_its_stack( ) {
            const auto made{ chosen( with_file( works_above( ) ) ) };

            expect_equal( "a frame above the entry", made ? "" : made.error( ).m_why, "" );
        }

        /// @brief flags that the VM leaves in a register are no result of the function
        void check_flags_left( ) {
            // pushfq; pop rax; ret, and with no flags in it: mov eax, 246h; ret
            for ( const auto& [ code, are_flags ] :
                  { std::pair{ bytes_t{ 0x9C, 0x58, 0xC3 }, true },
                    std::pair{ bytes_t{ 0xB8, 0x46, 0x02, 0x00, 0x00, 0xC3 }, false } } ) {
                const auto image{ emulation::c_program::load( among_virtual( code ) ) };
                const auto runs{ image ? watched_run( *image, { } ) : std::vector< devirt::judge::known_run_t >{ } };

                expect_true( "the judge has the run", runs.size( ) == 1 );
                expect_true(
                    are_flags ? "flags are no value" : "a number is one",
                    !runs.empty( ) && ( runs.front( ).m_seen.m_rax.m_known == 0 ) == are_flags );
            }
        }

        /// @brief what a called function is made to write where another one, called inside the VM, keeps a register, or
        ///        by no argument of any call
        void check_writes_elsewhere( ) {
            const binary::c_address saved{ emulation::c_emulator::k_entry_rsp - 0x40U };

            // the call before the last is given the address of a variable below that word
            using frames_t = std::vector< devirt::judge::seen_run_t::call_t::frame_t >;

            const auto dropped{ [ & ](
                                    const std::uint64_t past, const std::size_t size, const std::size_t call,
                                    const std::uint64_t known = ~std::uint64_t{ }, const frames_t& frames = { },
                                    const frames_t& frames_after = { } ) {
                constexpr std::uint64_t k_was{ 0x5000 };
                constexpr std::uint64_t k_far{ 0x10 };

                devirt::judge::calling_input_t input{ };
                devirt::judge::seen_run_t      seen{ };

                constexpr std::size_t k_calls{ 3 };

                input.m_calls.resize( k_calls );

                seen.m_calls.resize( 2 );
                seen.m_calls.front( ).m_arguments = { { .m_value = ( saved - k_far ).value( ), .m_known = known } };
                seen.m_calls.front( ).m_frames    = frames;
                seen.m_calls.back( ).m_saved      = { saved };
                seen.m_calls.back( ).m_frames     = frames_after;

                input.m_given.m_answers.resize( 2 );
                input.m_given.m_answers[ call ].m_writes.push_back(
                    { .m_place = { binary::c_address{ k_was + past },
                                   { { .m_call = 0, .m_argument = 0, .m_was = k_was } } },
                      .m_bytes = std::vector< std::uint8_t >( size ) } );

                const auto is_told{ devirt::judge::drop_stray_writes( input, seen ) };

                expect_true( "it is reported", is_told == input.m_given.m_answers[ call ].m_writes.empty( ) );
                expect_true(
                    "the calls after it may be others", input.m_calls.size( ) == ( is_told ? call + 1 : k_calls ) );

                return is_told;
            } };

            expect_true( "over a register kept", dropped( 0x10, 8, 1 ) );
            expect_true( "over its last byte", dropped( 0x17, 1, 1 ) );
            expect_true( "over its first one", dropped( 0x8, 9, 1 ) );
            expect_true( "up to it", !dropped( 0x8, 8, 1 ) );
            expect_true( "past it", !dropped( 0x18, 8, 1 ) );
            expect_true( "by a call before it was kept there", !dropped( 0x10, 8, 0 ) );
            expect_true( "up to the return address", !dropped( 0x48, 8, 0 ) );
            expect_true( "over it", dropped( 0x48, 9, 0 ) );
            expect_true( "past it", dropped( 0x80, 8, 0 ) );
            expect_true( "by what a register happened to hold", dropped( 0, 8, 0, 0 ) );
            expect_true( "by what half of one did", dropped( 0, 8, 0, UINT32_MAX ) );

            // the variable is of a function called inside the VM, which returns by the word before the one kept
            const auto in_inner{ [ & ]( const std::uint64_t past, const std::size_t size ) {
                return dropped( past, size, 0, ~std::uint64_t{ }, { { .m_end = saved - k_word } } );
            } };

            expect_true( "up to the return address of that", !in_inner( 0, 8 ) );
            expect_true( "over it", in_inner( 0, 9 ) );
            expect_true( "past it", in_inner( 0x18, 8 ) );

            // the variable is of the function that runs, and when the last call is made another frame may be there
            const frames_t inner{ { .m_end = saved - k_word } };
            const auto     by_last{ [ & ]( const frames_t& then, const frames_t& now ) {
                return dropped( 0, k_word, 1, ~std::uint64_t{ }, then, now );
            } };

            expect_true( "in the frame it was given from", !by_last( { }, { } ) && !by_last( inner, inner ) );
            expect_true( "where one called later has its own", by_last( { }, inner ) );
            expect_true( "where one that came back had its own", by_last( inner, { } ) );

            // what is given is the address of an argument, 50h past the variable
            const auto from_arguments{ [ & ](
                                           const std::int64_t further, const std::size_t size,
                                           const binary::c_address home   = emulation::c_emulator::k_home,
                                           const frames_t&         frames = { } ) {
                constexpr std::uint64_t k_was{ 0x5000 };

                devirt::judge::calling_input_t input{ };
                devirt::judge::seen_run_t      seen{ };

                input.m_calls.resize( 1 );
                seen.m_calls.resize( 1 );
                seen.m_calls.front( ).m_arguments = { { .m_value = home.value( ) } };
                seen.m_calls.front( ).m_frames    = frames;

                input.m_given.m_answers.resize( 1 );
                input.m_given.m_answers.front( ).m_writes.push_back(
                    { .m_place = { binary::c_address{ k_was + static_cast< std::uint64_t >( further ) },
                                   { { .m_call = 0, .m_argument = 0, .m_was = k_was } } },
                      .m_bytes = std::vector< std::uint8_t >( size ) } );

                return devirt::judge::drop_stray_writes( input, seen );
            } };

            expect_true( "in the arguments", !from_arguments( 0x28, 8 ) );
            expect_true( "from them into the frame", from_arguments( -0x40, 8 ) );
            expect_true( "from them over the return address", from_arguments( -8, 8 ) );

            // the same where they are the arguments of a function called inside the VM
            expect_true( "in the arguments of that", !from_arguments( 0x28, k_word, saved, inner ) );
            expect_true( "from them into its frame", from_arguments( -0x40, k_word, saved, inner ) );
            expect_true( "from them over its return address", from_arguments( -8, k_word, saved, inner ) );
        }

        /// @brief memory of a variable size has a distance of its own, and only the frame that it is in has two
        void check_memory_in_frames( ) {
            using devirt::judge::c_moved_frame;

            constexpr auto k_inner_end{ emulation::c_emulator::k_entry_rsp - 0x200U };
            constexpr auto k_in_inner{ k_inner_end - 0x100U };
            constexpr auto k_in_outer{ emulation::c_emulator::k_entry_rsp - 0x100U };

            devirt::judge::seen_run_t::call_t call{ };

            call.m_frames = { { .m_end = k_inner_end } };

            const auto with_memory{ [ &call ]( const binary::c_address at ) {
                c_moved_frame out{ devirt::judge::calling_input_t::taken_t{ .m_below = at, .m_passed = 0x20 }, 0, { } };

                out.look_at( &call );

                return out;
            } };
            const auto fits{ []( c_moved_frame& in, const binary::c_address at, const std::uint64_t by ) {
                return in.fits( at.value( ), at.value( ) + by );
            } };

            for ( const auto& [ memory, other ] :
                  { std::pair{ k_in_inner, k_in_outer }, std::pair{ k_in_outer, k_in_inner } } ) {
                auto frames{ with_memory( memory ) };

                expect_true( "the memory", fits( frames, memory, 0x10 ) );
                expect_true( "the rest of that frame", fits( frames, memory + 0x80, 0x30 ) );
                expect_true( "which is as far everywhere", !fits( frames, memory + 0x90, 0x10 ) );
                expect_true( "the other frame", fits( frames, other, 0x50 ) );
                expect_true( "has no second distance", !fits( frames, other + 0x80, 0x70 ) );
                expect_true(
                    "what was called may know a word of it",
                    !frames.is_unowned( { .m_at = other + 8, .m_fixed = true } ) );
                expect_true(
                    "each is known by its place",
                    frames.distances_of( memory + 8 ) == std::vector< std::uint64_t >{ 0x10 }
                        && frames.distances_of( memory + 0x88 ) == std::vector< std::uint64_t >{ 0x30 }
                        && frames.distances_of( other + 8 ) == std::vector< std::uint64_t >{ 0x50 } );
            }
        }

        /// @brief a return address that was put on the stack in two halves is no variable that the function gives away
        void check_half_return_address( ) {
            const auto stores{ []( const std::uint8_t upper_half ) {
                // sub rsp, 48h; mov dword ptr [ rsp + 30h ], lower half; mov dword ptr [ rsp + 34h ], upper half;
                // lea rcx, [ rsp + 20h ]; call [ slot 0 ]; add rsp, 48h; ret
                bytes_t code{ 0x48, 0x83, 0xEC, 0x48,       0xC7, 0x44, 0x24, 0x30, 0,    0,    0,    0,   0xC7,
                              0x44, 0x24, 0x34, upper_half, 0,    0,    0,    0x48, 0x8D, 0x4C, 0x24, 0x20 };

                put( code, 8, static_cast< std::uint32_t >( ( k_base + k_caller + 5U ).value( ) ) );
                to( code, { 0xFF, 0x15 }, k_slots );
                plain( code, { 0x48, 0x83, 0xC4, 0x48, 0xC3 } );

                return tried( code ).m_stores;
            } };

            expect_equal( "a return address in halves", std::to_string( stores( 1 ) ), "0" );
            expect_true( "two other numbers", stores( 2 ) != 0 );
        }

        /// @brief the frame of another function on the stack is as far as it is by itself, and the home of its
        ///        arguments as far as that is: the code of the caller has it, or its own
        void check_frame_of_another( ) {
            // sub rsp, 88h; lea rcx, [ rsp + 20h ]; lea rdx, [ rsp + 60h ]; call [ slot 0 ]; add rsp, 88h; ret
            bytes_t code{ 0x48, 0x81, 0xEC, 0x88, 0, 0, 0, 0x48, 0x8D, 0x4C, 0x24, 0x20, 0x48, 0x8D, 0x54, 0x24, 0x60 };

            to( code, { 0xFF, 0x15 }, k_slots );
            plain( code, { 0x48, 0x81, 0xC4, 0x88, 0, 0, 0, 0xC3 } );

            const auto one{ with( code ) };

            if ( !one.m_image )
                return;

            emulation::c_emulator_pool     oracles{ *one.m_image, 1, emulation::e_call_mode::oracle };
            devirt::judge::calling_input_t input{ };

            input.m_given.m_answers = { { .m_rax = 1 } };

            const auto known{ devirt::judge::watch_calls( *one.m_image, oracles, k_function, std::array{ input } ) };

            expect_true( "it runs", known.size( ) == 1 );

            if ( known.empty( ) )
                return;

            const auto end{ emulation::c_emulator::k_entry_rsp - 0x200U };

            // where the protected function had the two, from the return address of the other one on
            const auto where{
                [ &one, end, was = known.front( ) ]( const std::int64_t first, const std::int64_t second ) {
                    auto  run{ was };
                    auto& call{ run.m_seen.m_calls.front( ) };

                    call.m_frames = { { .m_end = end } };

                    call.m_arguments[ 0 ].m_value = end.value( ) + static_cast< std::uint64_t >( first );
                    call.m_arguments[ 1 ].m_value = end.value( ) + static_cast< std::uint64_t >( second );

                    return different( one, { run } );
                } };

            expect_equal( "both in its frame, as far from each other", where( -0x60, -0x20 ), "" );
            expect_true( "farther", where( -0x68, -0x20 ).contains( "argument 2 is" ) );
            expect_equal( "one in the home of its arguments", where( 0x8, -0x20 ), "" );
            expect_true( "both in it, not as far from each other", where( 0x8, 0x10 ).contains( "argument 2 is" ) );
            expect_true( "one at its return address", where( 0, -0x20 ).contains( "argument 2 is" ) );
        }

        /// @brief a function that passes the address of a variable in the home of its arguments, and one in its frame.
        ///        the other words of the frame are found with the second one
        void check_home_given_away( ) {
            // sub rsp, 38h; mov [ rsp + 28h ], rcx; lea rdx, [ rsp + place ]; call [ slot 0 ]; add rsp, 38h; ret
            const auto gives{ [ & ]( const std::uint8_t place ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x38, 0x48, 0x89, 0x4C, 0x24, 0x28, 0x48, 0x8D, 0x54, 0x24, place };

                to( code, { 0xFF, 0x15 }, k_slots );
                plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } );

                return with( code );
            } };

            const auto differs{ [ & ]( const std::uint8_t place, const std::uint64_t known_bits = ~std::uint64_t{ } ) {
                const auto one{ gives( place ) };

                if ( !one.m_image )
                    return std::string{ "no image" };

                emulation::c_emulator_pool     oracles{ *one.m_image, 1, emulation::e_call_mode::oracle };
                devirt::judge::calling_input_t input{ };

                input.m_given.m_answers = { { .m_rax = 1 } };
                input.m_calls.resize( 1 );
                input.m_calls.front( ).m_written = {
                    { .m_at = emulation::c_emulator::k_entry_rsp - 0x10U, .m_size = sizeof( std::uint64_t ) } };

                auto known{ devirt::judge::watch_calls( *one.m_image, oracles, k_function, std::array{ input } ) };

                if ( known.size( ) != 1 || known.front( ).m_seen.m_calls.front( ).m_frame.size( ) != 1 )
                    return std::string{ "it does not run" };

                known.front( ).m_seen.m_calls.front( ).m_frame.front( )         = { .m_value = 0x123 };
                known.front( ).m_seen.m_calls.front( ).m_arguments[ 1 ].m_known = known_bits;

                return different( one, known );
            } };

            expect_equal( "a word of the frame, the home given away", differs( 0x48 ), "" );
            expect_true( "the same, one of the frame given away: " + differs( 0x20 ), !differs( 0x20 ).empty( ) );

            // says nothing about the frame
            expect_true( "half of one given away", differs( 0x20, 0xFFFF'FFFF ).contains( "gives no address" ) );
            expect_equal( "half of that of the home", differs( 0x48, 0xFFFF'FFFF ), "" );
        }

        /// @brief the last argument a call may have is there wherever the stack is
        void check_last_argument( ) {
            static_assert( arch::k_win64.stack_place( emulation::c_emulator::k_max_passed - 1 ) == 0x100 );

            // mov rax, [ rsp + 100h ]; ret
            const auto one{ with( { 0x48, 0x8B, 0x84, 0x24, 0x00, 0x01, 0x00, 0x00, 0xC3 } ) };

            if ( !one.m_image )
                return;

            for ( const auto mode : { emulation::e_call_mode::oracle, emulation::e_call_mode::elsewhere } ) {
                emulation::c_emulator emulator{ *one.m_image, mode };

                expect_equal( "it is read", emulator.call( k_function, { }, 1000 ).error_or( "" ), "" );
            }
        }

        /// @brief whose frame an address on the stack is in, and until when a word is there
        void check_whose_frame( ) {
            const auto inner{ emulation::c_emulator::k_entry_rsp - 0x100U };
            const auto outer{ emulation::c_emulator::k_entry_rsp - 0x80U };

            constexpr std::uint64_t k_home{ 0x20 };

            const devirt::judge::seen_run_t::call_t call{ .m_rsp    = inner - 0x40U,
                                                          .m_frames = { { .m_end = inner }, { .m_end = outer } } };

            const auto end_with{ [ & ]( const binary::c_address at ) {
                return call.frame_with( at ).transform( []( const auto& frame ) { return frame.m_end; } );
            } };

            expect_true( "a variable of the innermost one", end_with( inner - k_word ) == inner );
            expect_true( "the home of its arguments", end_with( inner + k_home ) == inner );
            expect_true( "past that", end_with( inner + k_home + k_word ) == outer );
            expect_true( "of the one that runs", !end_with( outer + k_home + k_word ) );

            expect_true( "calls leave alone what is past the home", call.frame_begin( ) == call.m_rsp + 0x28U );

            auto of_a_step{ call };

            of_a_step.m_thrown_at = outer;

            expect_true( "of the call that threw, too", of_a_step.frame_begin( ) == outer + 0x28U );

            const devirt::judge::frame_word_t kept{ };
            const devirt::judge::frame_word_t given_back{ .m_lasts_until = 2 };

            expect_true( "a word stays", kept.is_there_at( 5 ) );
            expect_true( "up to when its memory is given back", given_back.is_there_at( 1 ) );
            expect_true( "and no longer", !given_back.is_there_at( 2 ) );
        }

        /// @brief of two programs whose frames differ in a word the new one is right, unless the function called reads
        ///        it
        void check_read_or_not( ) {
            constexpr std::uint8_t k_frame{ 0x38 };
            constexpr std::uint8_t k_local{ 0x30 };

            const auto program_with{ []( const std::uint8_t local, const bool is_read ) {
                bytes_t code{ 0x48, 0x83, 0xEC, k_frame }; // sub rsp, 38h

                plain( code, { 0xC7, 0x44, 0x24, k_local, local, 0, 0, 0 } ); // mov dword [ rsp + 30h ], local
                plain( code, { 0x48, 0x8D, 0x4C, 0x24, k_local } );           // lea rcx, [ rsp + 30h ]
                to( code, { 0xE8 }, k_ordinary );
                plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, k_frame, 0xC3 } ); // xor eax, eax; add rsp, 38h; ret

                auto file{ among_virtual( code ) };

                // mov eax, [ rcx ]; ret, or mov eax, ecx; ret
                std::ranges::copy(
                    is_read ? bytes_t{ 0x8B, 0x01, 0xC3 } : bytes_t{ 0x8B, 0xC1, 0xC3 }, file.begin( ) + k_ordinary );

                return emulation::c_program::load( file );
            } };

            for ( const auto is_read : { true, false } ) {
                const auto before{ program_with( 5, is_read ) };
                const auto after{ program_with( 6, is_read ) };

                expect_true( "the programs load", before && after );

                if ( !before || !after )
                    return;

                devirt::judge::calling_input_t input{ };

                input.m_calls = {
                    { { }, { { .m_at = emulation::c_emulator::k_entry_rsp - k_frame + k_local, .m_size = 4 } } } };

                emulation::c_emulator_pool oracles{ *before, 1, emulation::e_call_mode::oracle };

                const devirt::compared_t function{
                    .m_rva  = k_function,
                    .m_runs = devirt::judge::watch_calls( *before, oracles, k_function, { &input, 1 } ) };

                expect_true( "the judge has the run", function.m_runs.size( ) == 1 );
                expect_true(
                    is_read ? "one that reads it" : "one that does not",
                    devirt::compare( *before, *after, { &function, 1 }, { }, false ).empty( ) != is_read );
            }
        }

        /// @brief a function and another one that it calls inside the VM pass a number on. if both have new code, only
        ///        the number of the first one has to be the same. the other call was compared with the second function
        void check_passed_inside( ) {
            constexpr std::uint8_t k_frame{ 0x28 };

            const auto program_with{ []( const std::uint8_t passed, const std::uint8_t passed_inside ) {
                const auto passes{ []( bytes_t& code, const std::uint8_t number ) {
                    plain( code, { 0xB9, number, 0, 0, 0 } ); // mov ecx, number
                    to( code, { 0xFF, 0x15 }, k_slots );
                    plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, k_frame, 0xC3 } ); // xor eax, eax; add rsp, 28h; ret
                } };

                bytes_t code{ 0x48, 0x83, 0xEC, k_frame }; // sub rsp, 28h

                to( code, { 0xE8 }, k_inner ); // call inner
                passes( code, passed );

                code.resize( k_inner - k_text, 0xCC );

                plain( code, { 0x48, 0x83, 0xEC, k_frame } ); // inner: sub rsp, 28h
                passes( code, passed_inside );

                return emulation::c_program::load( in_protector( called( code ) ) );
            } };

            const auto before{ program_with( 1, 2 ) };

            expect_true( "the program loads", before.has_value( ) );

            if ( !before )
                return;

            const devirt::compared_t function{
                .m_rva  = k_function,
                .m_runs = watched_run(
                    *before, { .m_arguments     = { 7 },
                               .m_inner_entries = { { .m_function = before->address_of( binary::c_rva{ k_inner } ),
                                                      .m_at       = before->address_of( binary::c_rva{ k_inner + 4 } ),
                                                      .m_base     = arch::k_rsp,
                                                      .m_return   = k_frame } } } ) };

            const devirt::judge::calling_input_t input{ };
            emulation::c_emulator_pool           oracles{ *before, 1, emulation::e_call_mode::oracle };

            const devirt::compared_t inner{
                .m_rva  = binary::c_rva{ k_inner },
                .m_runs = devirt::judge::watch_calls( *before, oracles, binary::c_rva{ k_inner }, { &input, 1 } ) };

            const auto calls_in{ []( const devirt::compared_t& f ) {
                return f.m_runs.size( ) == 1 ? f.m_runs.front( ).m_seen.m_calls.size( ) : 0;
            } };

            expect_true( "both calls are seen, and the one", calls_in( function ) == 2 && calls_in( inner ) == 1 );

            // another one that makes the same calls as the first one
            const devirt::compared_t alike{ .m_rva = binary::c_rva{ k_ordinary }, .m_runs = function.m_runs };

            using functions_t = std::vector< devirt::compared_t >;

            const auto is_same{ [ & ]( const auto& after, const functions_t& functions ) {
                return after
                    && !std::ranges::contains(
                           devirt::compare( *before, *after, functions, { }, false ), k_function,
                           &devirt::difference_t::m_rva );
            } };

            expect_true( "a number passed inside", is_same( program_with( 1, 3 ), { function, inner } ) );
            expect_true( "if that function was not replaced", !is_same( program_with( 1, 3 ), { function } ) );
            expect_true(
                "if its own runs do not show the call",
                !is_same( program_with( 1, 3 ), { function, { .m_rva = inner.m_rva } } ) );
            expect_true(
                "if a third function calls it inside the VM too",
                !is_same( program_with( 1, 3 ), { function, alike } ) );
            expect_true( "a number of its own", !is_same( program_with( 3, 2 ), { function, inner, alike } ) );
        }

        /// @brief a function that returns a bool in al, with a part of an address still above it
        void check_result_over_address( ) {
            const auto made{ with( { 0x48, 0x8B, 0xC4, 0x32, 0xC0, 0xC3 } ) }; // mov rax, rsp; xor al, al; ret

            const auto* const image{ made.m_image.get( ) };

            if ( image == nullptr )
                return;

            const auto known_with{ [ image ]( const bytes_t& one, const bytes_t& other ) {
                emulation::c_emulator      explorer{ *image };
                emulation::c_emulator_pool oracles{ *image, 2, emulation::e_call_mode::oracle };
                emulation::c_emulator_pool there{ *image, 2, emulation::e_call_mode::elsewhere };

                auto known{ devirt::judge::watch_calls(
                    *image, oracles, k_function, std::array{ devirt::judge::calling_input_t{ } } ) };

                std::ignore =
                    devirt::judge::depends_on_circumstances( *image, there, explorer, k_function, known, [ & ]( ) {
                        std::vector< emulation::c_program > shown{ };

                        shown.push_back( std::move( *with( one ).m_image ) );
                        shown.push_back( std::move( *with( other ).m_image ) );

                        return shown;
                    } );

                return known;
            } };

            const bytes_t whole{ 0x48, 0x8D, 0x44, 0x24, 0xE0, 0xC3 }; // lea rax, [ rsp - 20h ]; ret

            // xor eax, eax; ret, and or rax, -1; xor al, al; ret
            const auto right{ known_with( { 0x31, 0xC0, 0xC3 }, { 0x48, 0x83, 0xC8, 0xFF, 0x32, 0xC0, 0xC3 } ) };
            const auto wrong{ known_with( whole, whole ) };

            expect_true( "it runs", right.size( ) == 1 && wrong.size( ) == 1 );

            if ( right.empty( ) || wrong.empty( ) )
                return;

            expect_true( "the bytes above it are not compared", right.front( ).m_seen.m_rax.m_known == 0xFF );
            expect_equal( "it is false", different( with( { 0x31, 0xC0, 0xC3 } ), right ), "" );
            expect_true( "an address in its place", different( with( whole ), wrong ).contains( "it returns" ) );
        }

        /// @brief a return address that is used as a value has to be right in the new code, even if it looks like a
        ///        leftover in a register
        void check_used_return_address( ) {
            const auto of{ []( const bytes_t& first ) {
                auto code{ first };

                plain( code, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h
                to( code, { 0xE8 }, k_ordinary );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                return with_file( among_virtual( code ) );
            } };

            const auto made{ of( { 0x48, 0x8B, 0x0C, 0x24 } ) }; // mov rcx, [ rsp ]
            const auto by_runs{ chosen( made ) };

            expect_true(
                "its return address given away, by runs", !by_runs && by_runs.error( ).m_why.contains( "argument 1" ) );

            devirt::judge::calling_input_t input{ };

            input.m_calls = { { { 8, 0, 0, 0 }, { } } };

            emulation::c_emulator      explorer{ *made.m_image };
            emulation::c_emulator_pool oracles{ *made.m_image, 2, emulation::e_call_mode::oracle };
            emulation::c_emulator_pool there{ *made.m_image, 2, emulation::e_call_mode::elsewhere };

            auto known{ devirt::judge::watch_calls( *made.m_image, oracles, k_function, std::array{ input } ) };

            const auto why{
                devirt::judge::depends_on_circumstances( *made.m_image, there, explorer, k_function, known, [ & ]( ) {
                    std::vector< emulation::c_program > shown{ };

                    shown.push_back( std::move( *of( { 0x31, 0xC9, 0x90, 0x90 } ).m_image ) ); // xor ecx, ecx
                    shown.push_back( std::move( *of( { 0x83, 0xC9, 0xFF, 0x90 } ).m_image ) ); // or ecx, -1

                    return shown;
                } ) };

            expect_true( "its return address said to be left over: " + why, why.contains( "argument 1 is" ) );
        }

    } // namespace

    static int run( ) {
        check_result_over_address( );
        check_used_return_address( );
        check_writes_elsewhere( );
        check_whose_frame( );
        check_memory_in_frames( );
        check_half_return_address( );
        check_frame_of_another( );
        check_home_given_away( );
        check_last_argument( );
        check_frame_taken( );
        check_what_is_left( );
        check_junk_in_frame( );
        check_two_frames( );
        check_unknown_size( );
        check_above_its_stack( );
        check_read_or_not( );
        check_passed_inside( );
        check_saved_inside( );
        check_entered_inside( );
        check_flags_left( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
