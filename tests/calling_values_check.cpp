#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <functional>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "built_function.hpp"
#include "calling_functions.hpp"
#include "check.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/judge/moved_image.hpp"
#include "devirt/judge/results.hpp"
#include "devirt/recovery/paths/explore_calls.hpp"
#include "devirt/recovery/paths/read_run.hpp"
#include "devirt/vmprotect/discover.hpp"

namespace devmp::tests {

    namespace {

        /// @brief a second result in rdx, of the function and of a called one, found from runs
        void check_second_result( ) {
            const bytes_t reads{ 0x48, 0x8B, 0xCA, 0xC3 }; // mov rcx, rdx; ret

            // sub rsp, 28h; call pair; @p then; add rsp, 28h; ret
            const auto with_pair{ [ & ]( const std::initializer_list< std::uint8_t > then ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x28 };

                to( code, { 0xE8 }, k_pair );
                plain( code, then );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                return with_file( beside_a_pair( code, reads ) );
            } };

            const auto swapped{ chosen( with_pair( { 0x48, 0x92 } ) ) }; // xchg rax, rdx

            expect_equal(
                "both results of a call, the other way round: native", swapped ? "" : swapped.error( ).m_why, "" );

            // mov rax, rdx: the first is the same
            if ( swapped )
                expect_true(
                    "another second one is noticed", different( with_pair( { 0x48, 0x8B, 0xC2 } ), swapped->m_runs )
                                                         .contains( "as the second result" ) );

            // push rbx; push rsi; sub rsp, 28h; xor ebx, ebx; mov esi, ecx; and esi, 3; inc esi; again: mov ecx, esi;
            // call pair; add rbx, rdx; dec esi; jne again; mov rax, rbx; add rsp, 28h; pop rsi; pop rbx; ret
            bytes_t summed_up{ 0x53, 0x56, 0x48, 0x83, 0xEC, 0x28, 0x33, 0xDB, 0x8B,
                               0xF1, 0x83, 0xE6, 0x03, 0xFF, 0xC6, 0x8B, 0xCE };

            to( summed_up, { 0xE8 }, k_pair );
            plain(
                summed_up, { 0x48, 0x03, 0xDA, 0xFF, 0xCE, 0x75, 0xF2, 0x48, 0x8B, 0xC3, 0x48, 0x83, 0xC4, 0x28, 0x5E,
                             0x5B, 0xC3 } );

            const auto in_loop{ chosen( with_file( beside_a_pair( summed_up ) ) ) };

            expect_equal( "the second ones of calls in a loop: native", in_loop ? "" : in_loop.error( ).m_why, "" );

            // push rbx; sub rsp, 20h; xor ebx, ebx; again: call pair; inc ebx; test dl, dl; jne again; mov eax, ebx;
            // add rsp, 20h; pop rbx; ret
            bytes_t until_none{ 0x53, 0x48, 0x83, 0xEC, 0x20, 0x33, 0xDB };

            to( until_none, { 0xE8 }, k_pair );
            plain( until_none, { 0xFF, 0xC3, 0x84, 0xD2, 0x75, 0xF5, 0x8B, 0xC3, 0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3 } );

            const auto decided{ chosen( with_file( beside_a_pair( until_none ) ) ) };

            expect_equal( "a loop they end: native", decided ? "" : decided.error( ).m_why, "" );

            // sub rsp, 28h; call [ rcx ]; @p then; add rsp, 28h; ret
            const auto pointed_to{ [ & ]( const std::initializer_list< std::uint8_t > then ) {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x28, 0xFF, 0x11 };

                plain( code, then );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                return with_file( among_pairs( in_protector( called( code ) ) ) );
            } };

            const auto handed_on{ chosen( pointed_to( { 0x48, 0x92 } ) ) }; // xchg rax, rdx

            expect_equal(
                "both results of one it has a pointer to, the other way round: native",
                handed_on ? "" : handed_on.error( ).m_why, "" );

            // mov rax, rdx: the first is the same
            if ( handed_on )
                expect_true(
                    "another second one of such is noticed",
                    different( pointed_to( { 0x48, 0x8B, 0xC2 } ), handed_on->m_runs )
                        .contains( "as the second result" ) );
        }

        /// @brief a byte that is the same in one of many runs is so by chance
        void check_known_by_chance( ) {
            const auto made{ with( { 0x8B, 0xC1, 0xC3 } ) }; // mov eax, ecx; ret: its caller reads that
            const auto untold{ [ & ]( const std::ptrdiff_t told ) {
                std::vector< devirt::judge::known_run_t > runs( 64 );

                for ( auto& run : runs | std::views::drop( told ) )
                    run.m_seen.m_rax.m_known = 0;

                return devirt::judge::undetermined_result( *made.m_image, k_function, runs );
            } };

            expect_equal(
                "a result known in one run of 64", untold( 1 ),
                "chance decides what it returns, and a caller reads it" );
            expect_equal( "by two", untold( 2 ), "" );
        }

        /// @brief return rcx( )
        [[nodiscard]] bytes_t calls_pointer( ) {
            return { 0x48, 0x83, 0xEC, 0x28, // sub rsp, 28h
                     0xFF, 0xD1,             // call rcx
                     0x48, 0x83, 0xC4, 0x28, // add rsp, 28h
                     0xC3 };                 // ret
        }

        /// @brief what that calls when given @p pointer
        [[nodiscard]] emulation::outside_call_t called_through(
            emulation::c_emulator&                    emulator,
            const emulation::c_emulator::own_calls_t& own,
            const binary::c_address                   pointer ) {
            std::vector< std::uint8_t > scratch{ };

            const auto done{ devirt::recovery::run_with(
                emulator, own, k_function, { .m_arguments = { pointer.value( ), 0, 0, 0 } }, 1000, scratch ) };

            return done.m_result.m_outside.size( ) == 1 ? done.m_result.m_outside.front( )
                                                        : emulation::outside_call_t{ };
        }

        /// @brief the address calls of own functions end at is a number like any other: who is given it calls none
        void check_number_calls_end_at( ) {
            using namespace devirt::recovery;

            const auto image{ emulation::c_program::load( among_virtual( calls_pointer( ) ) ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return;

            emulation::c_emulator        emulator{ *image, emulation::e_call_mode::record };
            devirt::vmprotect::c_callees callees{ *image };
            const auto                   own{ own_calls_of( callees ) };

            // as the first call of all, and once one of an own function has ended there
            for ( const auto* const when : { "before", "after" } ) {
                const auto number{ called_through( emulator, own, emulation::layout::k_own_function ) };

                expect_true(
                    std::format( "the number names no function, {} one was called", when ),
                    !number.m_own && number.m_at == emulation::layout::k_own_function );
                expect_true(
                    "the address of one does",
                    called_through( emulator, own, image->address_of( binary::c_rva{ k_ordinary } ) ).m_own
                        == binary::c_rva{ k_ordinary } );
            }
        }

        /// @brief @p before, slot 0( ), @p after and a return, in a frame of 38h bytes
        [[nodiscard]] bytes_t around_call( const bytes_t& before, const bytes_t& after ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38 }; // sub rsp, 38h

            code.append_range( before );

            to( code, { 0xFF, 0x15 }, k_slots ); // call [ slot0 ]

            code.append_range( after );

            plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } ); // add rsp, 38h; ret

            return code;
        }

        /// @brief local = ecx; data10 = &local ^ 5A5A1234h; slot 0( ); return local;
        [[nodiscard]] bytes_t hides_address( ) {
            bytes_t code{ };

            plain( code, { 0x48, 0x83, 0xEC, 0x38 } );       // sub rsp, 38h
            plain( code, { 0x89, 0x4C, 0x24, 0x30 } );       // mov [ rsp + 30h ], ecx
            plain( code, { 0x48, 0x8D, 0x44, 0x24, 0x30 } ); // lea rax, [ rsp + 30h ]
            plain( code, { 0xB9, 0x34, 0x12, 0x5A, 0x5A } ); // mov ecx, 5A5A1234h
            plain( code, { 0x48, 0x33, 0xC1 } );             // xor rax, rcx
            to( code, { 0x48, 0x89, 0x05 }, k_data + 0x40 ); // mov [ data10 ], rax
            to( code, { 0xFF, 0x15 }, k_slots );             // call [ slot0 ]
            plain( code, { 0x8B, 0x44, 0x24, 0x30 } );       // mov eax, [ rsp + 30h ]
            plain( code, { 0x48, 0x83, 0xC4, 0x38 } );       // add rsp, 38h
            plain( code, { 0xC3 } );                         // ret

            return code;
        }

        /// @brief values that look like constants in a single run, or are only half known
        void check_unseen( ) {
            struct case_t {
                std::string m_name{ };
                bytes_t     m_code{ };
                std::string m_why{ }; ///< a part of the reason, empty if there is native code
            };

            const bytes_t kept{ 0x48, 0x89, 0x5C, 0x24,
                                0x28, 0x48, 0x8B, 0xD9 }; // mov [ rsp + 28h ], rbx; mov rbx, rcx
            const auto    from_kept{ []( const bytes_t& load ) {
                bytes_t out{ load };

                plain( out, { 0x48, 0x8B, 0x5C, 0x24, 0x28 } ); // mov rbx, [ rsp + 28h ]

                return out;
            } };

            const std::array cases{
                case_t{ "a scalar returned", around_call( kept, from_kept( { 0xF3, 0x0F, 0x7E, 0x03 } ) ) },
                case_t{ "a vector returned", around_call( kept, from_kept( { 0xF3, 0x0F, 0x6F, 0x03 } ) ) },
                case_t{ "a scalar passed", around_call( { 0xF3, 0x0F, 0x7E, 0x09 }, { } ) },
                case_t{ "a vector where none is passed", around_call( { 0xF3, 0x0F, 0x6F, 0x09 }, { } ) },
                case_t{ "the thread", around_call( { }, { 0x65, 0x8B, 0x04, 0x25, 0x48, 0, 0, 0 } ), "depends on" },
                case_t{ "the caller", around_call( { }, { 0x48, 0x8B, 0x44, 0x24, 0x38 } ), "depends on" },
                case_t{ "the stack's end", around_call( { }, { 0x65, 0x48, 0x8B, 0x04, 0x25, 8, 0, 0, 0 } ),
                        "depends on" },
                case_t{ "a hidden address", hides_address( ), "depends on" },
                case_t{ "a lock of its own", around_call( { }, { 0xF0, 0xFF, 0x44, 0x24, 0x30 } ) },
                case_t{ "a lock of others", around_call( { 0xF0, 0xFF, 0x01 }, { } ),
                        "orders memory" }, // lock inc [ rcx ]
            };

            for ( const auto& [ name, code, want ] : cases ) {
                const auto made{ chosen( with( code ) ) };
                const auto why{ made ? std::string{ } : made.error( ).m_why };

                expect_true(
                    std::format( "unseen: {}: {}", name, why ),
                    want.empty( ) ? made.has_value( ) : why.contains( want ) );
            }
        }

        /// @brief imported functions the new code cannot call, by their names: one that takes whole vectors, and
        ///        setjmp. linkers put a jump to such a function into the program, and calls go there
        void check_calls_refused( ) {
            constexpr std::uint32_t k_name{ k_imports + 0x222 }; ///< of the first imported function

            bytes_t through_jump{ };

            plain( through_jump, { 0x48, 0x83, 0xEC, 0x28 } );       // sub rsp, 28h
            to( through_jump, { 0xE8 }, k_ordinary );                // call jump
            plain( through_jump, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

            for ( const auto& [ name, why ] : {
                      std::pair{ std::string_view{ "MulDiv" }, "" },
                      std::pair{ std::string_view{ "Mu@@16" }, "it calls Mu@@16, which takes whole vectors" },
                      std::pair{ std::string_view{ "setjmp" }, "it calls setjmp, which comes back a second time" },
                  } )
                for ( const auto& [ how, code ] :
                      { std::pair{ "called", around_call( { }, { } ) }, std::pair{ "by a jump", through_jump } } ) {
                    auto file{ among_virtual( code ) };

                    std::ranges::copy( name, file.begin( ) + k_name );
                    std::ranges::copy( bytes_t{ 0xFF, 0x25 }, file.begin( ) + k_ordinary ); // jump: jmp [ slot0 ]
                    put( file, k_ordinary + 2, k_slots - ( k_ordinary + 6 ) );

                    const auto made{ chosen( with_file( std::move( file ) ) ) };
                    const auto got{ made ? std::string{ } : made.error( ).m_why };

                    expect_true(
                        std::format( "{} {}: \"{}\"", name, how, got ),
                        std::string_view{ why }.empty( ) ? made.has_value( ) : got.contains( why ) );
                }
        }

        /// @brief a word of the frame in which half is what was there before: it matters to the called function that
        ///        reads it
        void check_left_over( ) {
            // the upper half of an address of the frame, shifted, stays in the word whose lower half is ecx: other than
            // the half of an address itself it is not known again where the frame is elsewhere
            bytes_t code{ 0x48, 0x83, 0xEC, 0x38 }; // sub rsp, 38h

            plain( code, { 0x48, 0x8D, 0x44, 0x24, 0x30 } ); // lea rax, [ rsp + 30h ]
            plain( code, { 0x48, 0xC1, 0xE0, 0x14 } );       // shl rax, 14h
            plain( code, { 0x48, 0x89, 0x44, 0x24, 0x30 } ); // mov [ rsp + 30h ], rax
            plain( code, { 0x89, 0x4C, 0x24, 0x30 } );       // mov [ rsp + 30h ], ecx
            plain( code, { 0x48, 0x8D, 0x4C, 0x24, 0x30 } ); // lea rcx, [ rsp + 30h ]
            to( code, { 0xE8 }, k_ordinary );
            plain( code, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } );

            devirt::judge::calling_input_t input{ };

            input.m_given.m_arguments = { 3, 5, 7, 9 };
            input.m_calls             = { { { 8, 8, 8, 8 }, { { emulation::c_emulator::k_entry_rsp - 8, 8, 0 } } } };

            const auto with_callee{ [ & ]( const bytes_t& callee ) {
                auto file{ among_virtual( code ) };

                std::ranges::copy( callee, file.begin( ) + k_ordinary );

                const auto                 of{ with_file( std::move( file ) ) };
                emulation::c_emulator      explorer{ *of.m_image };
                emulation::c_emulator_pool oracles{ *of.m_image, 2, emulation::e_call_mode::oracle };
                emulation::c_emulator_pool there{ *of.m_image, 2, emulation::e_call_mode::elsewhere };

                auto known{ devirt::judge::watch_calls( *of.m_image, oracles, k_function, std::array{ input } ) };

                expect_true( "a word half left over: it runs", known.size( ) == 1 );

                return devirt::judge::depends_on_circumstances( *of.m_image, there, explorer, k_function, known, { } );
            } };

            expect_equal( "a half that is not read", with_callee( { 0x8B, 0x01, 0xC3 } ), "" ); // mov eax, [ rcx ]; ret

            const auto why{ with_callee( { 0x48, 0x8B, 0x01, 0xC3 } ) }; // mov rax, [ rcx ]; ret

            expect_true( "a half the called function reads: " + why, why.contains( "of its frame is" ) );
        }

        /// @brief code that puts @p low and what is in @p high into the two halves of a word of its argument
        [[nodiscard]] tested_t two_halves( const std::uint8_t low, const bytes_t& high ) {
            bytes_t code{ 0xC7, 0x41, 0x08, low, 0, 0, 0 }; // mov dword [ rcx + 8 ], low

            code.append_range( high );

            plain( code, { 0x31, 0xC0, 0xC3 } ); // xor eax, eax; ret

            return with( code );
        }

        /// @brief a structure copied with what is between its members: what the VM left there is the same in every run,
        ///        and the new code has something else
        void check_copied_left_over( ) {
            const auto number{ []( const std::uint8_t each ) {
                return bytes_t{ 0xC7, 0x41, 0x0C, each, each, each, each }; // mov dword [ rcx + 0Ch ], each
            } };

            const bytes_t argument{ 0x89, 0x51, 0x0C }; // mov [ rcx + 0Ch ], edx

            using makes_t = std::function< tested_t( std::uint8_t ) >;

            // the second object is so far behind the first
            std::uint64_t apart{ };

            const auto difference{
                [ & ]( const tested_t& was, const makes_t& made, const bool is_shown, const bool is_left ) {
                    std::vector< devirt::judge::calling_input_t > inputs( 2 );

                    for ( std::uint64_t n{ }; auto& input : inputs ) {
                        input.m_given.m_arguments = { emulation::c_emulator::k_scratch.value( ) + 0x400 + n * apart,
                                                      n + 3, 7, 9 };
                        input.m_given.m_scratch.resize( emulation::c_emulator::k_scratch_size + n * apart );
                        ++n;
                    }

                    const auto                 after{ made( 0 ) };
                    emulation::c_emulator      explorer{ *was.m_image };
                    emulation::c_emulator_pool oracles{ *was.m_image, 2, emulation::e_call_mode::oracle };
                    emulation::c_emulator_pool new_code{ *after.m_image, 2, emulation::e_call_mode::elsewhere };

                    auto known{ devirt::judge::watch_calls( *was.m_image, oracles, k_function, inputs ) };

                    expect_true( "copied: it runs", known.size( ) == inputs.size( ) );

                    devirt::judge::left_over_shown_t shown{ };

                    if ( is_shown )
                        shown = [ & ] {
                            std::vector< emulation::c_program > out{ };

                            for ( const auto each : { std::uint8_t{ 0x5A }, std::uint8_t{ 0xA5 } } )
                                out.push_back( std::move( *made( is_left ? each : std::uint8_t{ } ).m_image ) );

                            return out;
                        };

                    return devirt::judge::difference_in_what_is_read(
                        *was.m_image, explorer, *after.m_image, new_code, k_function, known, shown );
                } };

            const auto differs{
                [ & ]( const tested_t& was, const std::uint8_t low, const bool is_shown, const bool is_left ) {
                    return difference(
                        was, [ & ]( const std::uint8_t each ) { return two_halves( low, number( each ) ); }, is_shown,
                        is_left );
                } };

            const auto left{ two_halves( 0, number( 1 ) ) };

            expect_equal( "copied: what the VM left", differs( left, 0, true, true ), "" );
            expect_true(
                "copied: not known to be a copy", differs( left, 0, false, true ).contains( "is not changed" ) );
            expect_true( "copied: the code has a value there", !differs( left, 0, true, false ).empty( ) );
            expect_true( "copied: what is beside it is another", !differs( left, 2, true, true ).empty( ) );
            expect_true( "copied: it is of the input", !differs( two_halves( 0, argument ), 0, true, true ).empty( ) );

            // mov eax, each; ret
            const auto answers{
                [ & ]( const std::uint8_t each ) { return with( { 0xB8, each, each, each, each, 0xC3 } ); } };

            expect_true( "copied: an answer is no copy", !difference( answers( 1 ), answers, true, true ).empty( ) );

            apart = emulation::c_emulator::k_scratch_stride;

            expect_equal( "copied: into another object", differs( left, 0, true, true ), "" );
            expect_true(
                "copied: it is of the input there too", !differs( two_halves( 0, argument ), 0, true, true ).empty( ) );
        }

        /// @brief a leftover of the VM decides whether a function is called: the distance the image was moved by, which
        ///        is 0 at the usual base
        void check_path_by_left_over( ) {
            // both begin a function, and leave a number in ecx
            const auto number{ []( const std::uint8_t each ) {
                return bytes_t{ 0x48, 0x83, 0xEC, 0x28, 0xB9, each, each, each, each }; // sub rsp, 28h; mov ecx, each
            } };

            const auto distance{ [] {
                bytes_t code{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

                to( code, { 0x48, 0x8D, 0x0D }, k_data ); // lea rcx, [ data ]
                plain( code, { 0x48, 0xB8 } );            // mov rax, where the file says data is

                code.resize( code.size( ) + sizeof( std::uint64_t ) );

                put( code, code.size( ) - sizeof( std::uint64_t ), k_base.value( ) + k_data );
                plain( code, { 0x48, 0x29, 0xC1 } );       // sub rcx, rax
                plain( code, { 0x48, 0xC1, 0xE9, 0x20 } ); // shr rcx, 20h

                return code;
            } };

            // then slot1( ecx ), if that is not 0
            const auto decides{ []( bytes_t code ) {
                plain( code, { 0x85, 0xC9, 0x74, 0x06 } );                   // test ecx, ecx; jz past the call
                to( code, { 0xFF, 0x15 }, k_slots + 8 );                     // call [ slot1 ]
                plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // xor eax, eax; add rsp, 28h; ret

                return with( code );
            } };

            // what code that never calls does differently once the image is elsewhere
            const auto difference{ [ & ]( const tested_t& was, const bool is_left ) {
                std::vector< devirt::judge::calling_input_t > inputs( 2 );

                for ( std::uint64_t n{ }; auto& input : inputs )
                    input.m_given.m_arguments = { ++n, 5, 7, 9 };

                emulation::c_emulator_pool oracles{ *was.m_image, 2, emulation::e_call_mode::oracle };
                diagnostics::c_journal     log{ };

                const auto after{ decides( number( 0 ) ) };
                const auto known{ devirt::judge::watch_calls( *was.m_image, oracles, k_function, inputs ) };

                expect_true( "a path by a leftover: it runs", known.size( ) == inputs.size( ) );

                return devirt::judge::difference_in_moved_image(
                    *was.m_image, *after.m_image, k_function, known, std::array< std::size_t, 2 >{ 0, 1 },
                    [ & ] {
                        std::vector< emulation::c_program > out{ };

                        for ( const auto each : { std::uint8_t{ 0x5A }, std::uint8_t{ 0xA5 } } )
                            out.push_back(
                                std::move( *decides( number( is_left ? each : std::uint8_t{ } ) ).m_image ) );

                        return out;
                    },
                    2, log );
            } };

            const auto by_distance{ decides( distance( ) ) };

            expect_equal( "a path by a leftover", difference( by_distance, true ), "" );
            expect_true( "a path by a value of the code", !difference( by_distance, false ).empty( ) );
            expect_true( "the same path in both images", !difference( decides( number( 0x12 ) ), true ).empty( ) );
        }

        /// @brief a register made of where the frame is, and most bytes of it alike wherever that is: with what the
        ///        called function does not read they are forgotten too
        void check_alike_by_chance( ) {
            bytes_t code{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            plain( code, { 0x49, 0x89, 0xE1 } );       // mov r9, rsp
            plain( code, { 0x49, 0xC1, 0xE1, 0x30 } ); // shl r9, 30h
            to( code, { 0xE8 }, k_ordinary );
            plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto known_of{ [ & ]( const bytes_t& callee ) -> std::uint64_t {
                auto file{ among_virtual( code ) };

                std::ranges::copy( callee, file.begin( ) + k_ordinary );

                const auto                     of{ with_file( std::move( file ) ) };
                devirt::judge::calling_input_t input{ };

                input.m_given.m_arguments = { 3, 5, 7, 9 };
                input.m_calls             = { { { 8, 8, 8, 8 }, { } } };

                emulation::c_emulator      explorer{ *of.m_image };
                emulation::c_emulator_pool oracles{ *of.m_image, 2, emulation::e_call_mode::oracle };
                emulation::c_emulator_pool there{ *of.m_image, 2, emulation::e_call_mode::elsewhere };

                auto known{ devirt::judge::watch_calls( *of.m_image, oracles, k_function, std::array{ input } ) };

                expect_equal(
                    "alike by chance: nothing else differs",
                    devirt::judge::depends_on_circumstances( *of.m_image, there, explorer, k_function, known, { } ),
                    "" );

                return known.front( ).m_seen.m_calls.front( ).m_arguments[ 3 ].m_known;
            } };

            expect_true( "a register that is not read", known_of( { 0x8B, 0xC1, 0xC3 } ) == 0 ); // mov eax, ecx; ret
            // mov eax, r9d; ret
            expect_true( "one read in half", known_of( { 0x44, 0x89, 0xC8, 0xC3 } ) == 0xFFFF'FFFF );
            // movzx eax, r9b; ret
            expect_true( "its lowest byte read", known_of( { 0x41, 0x0F, 0xB6, 0xC1, 0xC3 } ) == 0xFF );
        }

        /// @brief what the protected function always has in a register over a call, and the new code has not: it is a
        ///        difference where the function called reads it
        void check_same_in_a_register( ) {
            const auto difference{ []( const bytes_t& callee ) {
                const auto made{ [ &callee ]( const std::uint8_t passed ) {
                    bytes_t code{ 0x48, 0x83,   0xEC, 0x28, 0x41,
                                  0xB9, passed, 0,    0,    0 }; // sub rsp, 28h; mov r9d, passed

                    to( code, { 0xE8 }, k_ordinary );
                    plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                    auto file{ among_virtual( code ) };

                    std::ranges::copy( callee, file.begin( ) + k_ordinary );

                    return with_file( std::move( file ) );
                } };

                const auto                     was{ made( 0 ) };
                const auto                     after{ made( 5 ) };
                devirt::judge::calling_input_t input{ };

                input.m_given.m_arguments = { 3, 5, 7, 9 };
                input.m_calls             = { { { 8, 8, 8, 8 }, { } } };

                emulation::c_emulator      explorer{ *was.m_image };
                emulation::c_emulator_pool oracles{ *was.m_image, 2, emulation::e_call_mode::oracle };
                emulation::c_emulator_pool new_code{ *after.m_image, 2, emulation::e_call_mode::elsewhere };

                auto known{ devirt::judge::watch_calls( *was.m_image, oracles, k_function, std::array{ input } ) };

                return devirt::judge::difference_in_what_is_read(
                    *was.m_image, explorer, *after.m_image, new_code, k_function, known, { } );
            } };

            expect_equal( "another one that is not read", difference( { 0x8B, 0xC1, 0xC3 } ), "" ); // mov eax, ecx; ret

            const auto why{ difference( { 0x44, 0x89, 0xC8, 0xC3 } ) }; // mov eax, r9d; ret

            expect_true( "another one that is read: " + why, why.contains( "argument 4 is 0x5, not 0x0" ) );

            // these called functions fail with the argument they get here, so running them shows nothing: mov r9, [ rcx
            // + 8 ]; mov eax, r9d; ret, and mov rax, [ rcx + 8 ]; mov eax, r9d; ret
            const auto unread{ difference( { 0x4C, 0x8B, 0x49, 0x08, 0x44, 0x89, 0xC8, 0xC3 } ) };
            const auto read{ difference( { 0x48, 0x8B, 0x41, 0x08, 0x44, 0x89, 0xC8, 0xC3 } ) };

            expect_equal( "another one written before it is read", unread, "" );
            expect_true(
                "another one that is read behind what fails: " + read, read.contains( "argument 4 is 0x5, not 0x0" ) );
        }

        /// @brief a called function whose code does not show that it has a fifth argument. the judge sees it when the
        ///        function runs. one that reads the frames of its callers has no argument there
        void check_more_taken( ) {
            bytes_t plain_code{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            plain( plain_code, { 0x89, 0x4C, 0x24, 0x20 } ); // mov [ rsp + 20h ], ecx
            to( plain_code, { 0xE8 }, k_ordinary );
            plain( plain_code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            // push rbp; mov rbp, rsp; sub rsp, 20h; ..; lea rsp, [ rbp ]; pop rbp; ret
            bytes_t framed_code{ 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20 };

            to( framed_code, { 0xE8 }, k_ordinary );
            plain( framed_code, { 0x48, 0x8D, 0x65, 0x00, 0x5D, 0xC3 } );

            const auto why{ [ & ]( const bytes_t& callee, const bytes_t& code ) {
                auto file{ among_virtual( code ) };

                std::ranges::copy( callee, file.begin( ) + k_ordinary );

                // in the table, in place of another
                put( file, k_table + 12, k_ordinary );
                put( file, k_table + 16, k_ordinary + static_cast< std::uint32_t >( callee.size( ) ) );

                const auto                     of{ with_file( std::move( file ) ) };
                devirt::judge::calling_input_t input{ };

                input.m_given.m_arguments = { 3, 5, 7, 9 };
                input.m_calls             = { { { 8, 8, 8, 8 }, { } } };

                emulation::c_emulator      explorer{ *of.m_image };
                emulation::c_emulator_pool oracles{ *of.m_image, 2, emulation::e_call_mode::oracle };
                emulation::c_emulator_pool there{ *of.m_image, 2, emulation::e_call_mode::elsewhere };

                auto known{ devirt::judge::watch_calls( *of.m_image, oracles, k_function, std::array{ input } ) };

                expect_true(
                    "how many it takes: it is called",
                    known.size( ) == 1 && known.front( ).m_seen.m_calls.size( ) == 1 );

                return devirt::judge::depends_on_circumstances( *of.m_image, there, explorer, k_function, known, { } );
            } };

            constexpr std::string_view k_more{ "takes more than 4 arguments" };

            expect_equal( "takes four", why( { 0x8B, 0xC1, 0xC3 }, plain_code ), "" ); // mov eax, ecx; ret
            // lea r10, [ rsp ]; neg r10; neg r10; mov eax, [ r10 + 28h ]; ret
            const auto hidden{
                why( { 0x4C, 0x8D, 0x14, 0x24, 0x49, 0xF7, 0xDA, 0x49, 0xF7, 0xDA, 0x41, 0x8B, 0x42, 0x28, 0xC3 },
                     plain_code ) };

            expect_true( "takes a fifth, and hides it: " + hidden, hidden.contains( k_more ) );

            // push rbp; mov rbp, rsp; sub rsp, 20h; mov rcx, rbp; call up; ..; lea rsp, [ rbp ]; pop rbp; ret up: mov
            // rax, [ rcx ]; mov rax, [ rax + 8 ]; ret: where the caller of the first one returns to
            const auto then{ []( const bytes_t& more ) {
                constexpr std::uint8_t k_end{ 6 };

                bytes_t out{ 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x89, 0xE9 };

                plain( out, { 0xE8, static_cast< std::uint8_t >( more.size( ) + k_end ), 0, 0, 0 } );

                out.append_range( more );

                plain( out, { 0x48, 0x8D, 0x65, 0x00, 0x5D, 0xC3 } );
                plain( out, { 0x48, 0x8B, 0x01, 0x48, 0x8B, 0x40, 0x08, 0xC3 } );

                return out;
            } };

            expect_equal( "reads the frame of its caller", why( then( { } ), framed_code ), "" );

            // and as before
            const auto both{
                why( then( { 0x4C, 0x8D, 0x14, 0x24, 0x49, 0xF7, 0xDA, 0x49, 0xF7, 0xDA, 0x41, 0x8B, 0x42, 0x50 } ),
                     framed_code ) };

            expect_true( "reads that, and takes a fifth: " + both, both.contains( k_more ) );
        }

        /// @brief a register with an address of the stack: what is from there on is no argument passed there
        void check_most_passed( ) {
            using emulation::c_emulator;

            const binary::c_address rsp{ c_emulator::k_entry_rsp - 0x100U };
            const auto              most{ [ & ]( const std::uint64_t place ) {
                return c_emulator::max_passed( rsp, std::array{ std::uint64_t{ 7 }, rsp.value( ) + place } );
            } };

            // past the return address and the home of four
            expect_true( "nothing said", c_emulator::max_passed( rsp, { } ) == c_emulator::k_max_passed );
            expect_true( "a local variable at once", most( 0x28 ) == 4 );
            expect_true( "behind two more", most( 0x38 ) == 6 );
            expect_true( "in the home of registers", most( 0x20 ) == c_emulator::k_max_passed );
            expect_true(
                "below the stack",
                c_emulator::max_passed( rsp, std::array{ rsp.value( ) - 8 } ) == c_emulator::k_max_passed );
        }

        /// @brief what a called function writes past the end of memory taken from the stack
        void check_past_taken( ) {
            using emulation::c_emulator;

            constexpr std::uint64_t k_passed{ 0x20 };
            constexpr std::uint64_t k_buffer{ 0x10 };

            const binary::c_address below{ c_emulator::k_entry_rsp - 0x200U };
            const auto              end{ below + k_passed };

            // the call is given a buffer that ends where the memory does
            const auto dropped{ [ & ](
                                    const std::uint64_t pointer, const std::uint64_t at, const std::size_t size,
                                    const bool taken = true ) {
                devirt::judge::calling_input_t input{ };
                devirt::judge::seen_run_t      seen{ };

                if ( taken )
                    input.m_taken = { below, k_passed };

                input.m_calls.resize( 2 );
                seen.m_calls.resize( 1 );
                seen.m_calls.front( ).m_arguments = { { .m_value = pointer } };

                // found where the argument was another
                constexpr std::uint64_t k_was{ 0x5000 };

                input.m_given.m_answers.resize( 1 );
                input.m_given.m_answers.front( ).m_writes.push_back(
                    { .m_place = { binary::c_address{ k_was + at },
                                   { { .m_call = 0, .m_argument = 0, .m_was = k_was } } },
                      .m_bytes = std::vector< std::uint8_t >( size ) } );

                const auto is_told{ devirt::judge::drop_writes_past_taken( input, seen ) };

                expect_true( "it is reported", is_told == input.m_given.m_answers.front( ).m_writes.empty( ) );
                expect_true( "the calls after it may be others", input.m_calls.size( ) == ( is_told ? 1U : 2U ) );

                return is_told;
            } };

            const auto buffer{ ( end - k_buffer ).value( ) };

            expect_true( "up to the end", !dropped( buffer, 0, k_buffer ) );
            expect_true( "past it", dropped( buffer, 0, k_buffer + 1 ) );
            expect_true( "behind it", dropped( buffer, k_buffer + 8, 8 ) );
            expect_true( "in the frame of who called", dropped( buffer, 0x240, 8 ) );
            expect_true( "of another variable", !dropped( end.value( ) + 8, 0, 8 ) );
            expect_true( "of no address in the stack", !dropped( 0x1234'5678, 0, 8 ) );
            expect_true( "where nothing was taken", !dropped( buffer, k_buffer + 8, 8, false ) );
        }

        /// @brief the inputs that the judge makes up also change memory that is only read by wide instructions. a run
        ///        does not record these values
        void check_unrecorded_values( ) {
            // vpaddd ymm0, ymm0, [ rcx ]; vpaddd ymm0, ymm0, [ variable ]; vpmovmskb eax, ymm0; vzeroupper; ret
            bytes_t code{ 0xC5, 0xFD, 0xFE, 0x01 };

            to( code, { 0xC5, 0xFD, 0xFE, 0x05 }, k_data + 0x44 );
            plain( code, { 0xC5, 0xFD, 0xD7, 0xC0, 0xC5, 0xF8, 0x77, 0xC3 } );

            const auto one{ with( code ) };

            if ( !one.m_image )
                return;

            emulation::c_emulator  explorer{ *one.m_image };
            diagnostics::c_journal log{ };

            const auto found{ devirt::recovery::sample_calls( *one.m_image, explorer, k_function, log ) };
            const auto last{ k_base + k_data + 0x44U + 0x1FU }; // the last byte of the variable

            expect_true( "there are some", !found->m_varied.empty( ) );
            expect_true( "with the variable another one", std::ranges::any_of( found->m_varied, [ & ]( const auto& g ) {
                             const auto byte{ g.m_variables.find( last ) };

                             return byte != g.m_variables.end( ) && byte->second != 0;
                         } ) );

            // of the first object, the last byte read
            expect_true(
                "with the memory another one", std::ranges::any_of( found->m_varied, [ & ]( const auto& g ) {
                    return g.m_pointers.contains( "rcx" )
                        && g.m_scratch[ g.m_pointers.at( "rcx" ) - emulation::c_emulator::k_scratch.value( ) + 0x1F ]
                               != 0;
                } ) );

            // mov rdx, [ rcx ]; vpaddd ymm0, ymm0, [ rdx ]; vpmovmskb eax, ymm0; vzeroupper; ret
            const auto by_pointer{
                with( { 0x48, 0x8B, 0x11, 0xC5, 0xFD, 0xFE, 0x02, 0xC5, 0xFD, 0xD7, 0xC0, 0xC5, 0xF8, 0x77, 0xC3 } ) };
            emulation::c_emulator there{ *by_pointer.m_image };

            const auto told{ devirt::recovery::sample_calls( *by_pointer.m_image, there, k_function, log ) };
            const auto pointers{ told->m_runs.empty( ) ? std::map< std::string, std::uint64_t >{ }
                                                       : told->m_runs.front( ).m_given.m_pointers };

            expect_true( "a pointer to a pointer", pointers.size( ) == 2 && pointers.contains( "rcx" ) );

            if ( !pointers.contains( "rcx" ) )
                return;

            const auto at{ pointers.at( "rcx" ) - emulation::c_emulator::k_scratch.value( ) };

            expect_true(
                "what is known to be one stays so", std::ranges::all_of( told->m_varied, [ & ]( const auto& g ) {
                    std::uint64_t pointer{ };

                    std::memcpy( &pointer, &g.m_scratch[ at ], sizeof( pointer ) );

                    return emulation::c_emulator::in_scratch( binary::c_address{ pointer } );
                } ) );
        }

        /// @brief an address does not give the frame away if it is never used, or if only its upper zeros are known
        void check_address_not_given( ) {
            constexpr std::uint8_t k_frame{ 0x38 };
            constexpr std::uint8_t k_local{ 0x30 };

            const auto program_with{ []( const std::uint8_t local, const bytes_t& argument ) {
                bytes_t code{ 0x48, 0x83, 0xEC, k_frame }; // sub rsp, 38h

                plain( code, { 0xC7, 0x44, 0x24, k_local, local, 0, 0, 0 } ); // mov dword [ rsp + 30h ], local

                code.append_range( argument );

                plain( code, { 0x48, 0x89, 0x44, 0x24, 0x20 } ); // mov [ rsp + 20h ], rax
                to( code, { 0xE8 }, k_ordinary );
                plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, k_frame, 0xC3 } ); // xor eax, eax; add rsp, 38h; ret

                auto file{ among_virtual( code ) };

                // mov eax, [ rsp + 28h ]; xor eax, eax; ret
                std::ranges::copy( bytes_t{ 0x8B, 0x44, 0x24, 0x28, 0x33, 0xC0, 0xC3 }, file.begin( ) + k_ordinary );

                return with_file( file );
            } };

            // lea rax, [ rsp + 30h ], and xor eax, eax; nop; nop; nop
            const auto before{ program_with( 5, { 0x48, 0x8D, 0x44, 0x24, k_local } ) };
            const auto after{ program_with( 6, { 0x33, 0xC0, 0x90, 0x90, 0x90 } ) };

            expect_true( "the programs load", before.m_image && after.m_image );

            if ( !before.m_image || !after.m_image )
                return;

            devirt::judge::calling_input_t input{ };

            input.m_calls = { { { 0, 0, 0, 0, k_word },
                                { { .m_at = emulation::c_emulator::k_entry_rsp - k_frame + k_local, .m_size = 4 } } } };

            emulation::c_emulator_pool oracles{ *before.m_image, 1, emulation::e_call_mode::oracle };

            devirt::compared_t function{
                .m_rva  = k_function,
                .m_runs = devirt::judge::watch_calls( *before.m_image, oracles, k_function, { &input, 1 } ) };

            expect_true( "the judge has the run", function.m_runs.size( ) == 1 );

            if ( function.m_runs.empty( ) )
                return;

            auto  runs{ function.m_runs };
            auto& known{ runs.front( ).m_seen.m_calls.front( ).m_arguments[ 4 ].m_known };

            expect_true(
                "one the function called makes nothing of",
                devirt::compare( *before.m_image, *after.m_image, { &function, 1 }, { }, false ).empty( ) );
            expect_true( "one that may be used", different( after, runs ).contains( "argument 5 is" ) );

            known = std::uint64_t{ UINT16_MAX } << 48U;

            expect_equal( "zeros above one", different( after, runs ), "" );
        }

        /// @brief what of its caller's a function may not leave changed, and what a called function changes of it
        void check_callers_registers( ) {
            const auto keeps{ chosen( with( { 0x8B, 0xC1, 0xC3 } ) ) }; // mov eax, ecx; ret

            // what is the caller's, before mov eax, ecx; ret
            const auto disturbed{ [ & ]( const bytes_t& before ) {
                auto code{ before };

                plain( code, { 0x8B, 0xC1, 0xC3 } );

                return keeps ? different( with( code ), keeps->m_runs ) : keeps.error( ).m_why;
            } };

            for ( const auto& [ what, before, why ] : disturbing( ) ) {
                const auto difference{ disturbed( before ) };

                expect_true(
                    std::format( "{}: \"{}\"", what, difference ),
                    why.empty( ) ? difference.empty( ) : difference.contains( why ) );
            }

            // push rbx; sub rsp, frame; xor ebx, ebx; lea rcx, [ rsp + 28h ]; call [ slot 0 ]; xor eax, eax; add rsp,
            // frame; pop rbx, or rcx; ret
            const auto saver{ [ & ]( const std::uint8_t frame, const bool restores ) {
                bytes_t code{ 0x53, 0x48, 0x83, 0xEC, frame };

                plain( code, { 0x33, 0xDB, 0x48, 0x8D, 0x4C, 0x24, 0x28 } );
                to( code, { 0xFF, 0x15 }, k_slots );
                plain( code, { 0x33, 0xC0, 0x48, 0x83, 0xC4, frame } );

                code.push_back( restores ? 0x5B : 0x59 );
                code.push_back( 0xC3 );

                return with( code );
            } };

            // the first with a frame of 30h; what it calls may write over the word 8 past its argument: the saved rbx
            const auto        saved{ [ & ]( const bool restores, const bool is_written, const tested_t& other ) {
                const auto                     at{ emulation::c_emulator::k_entry_rsp - 8 };
                devirt::judge::calling_input_t input{ };

                input.m_given.m_arguments = { 1, 2, 3, 4 };
                input.m_given.m_answers   = { { .m_rax = 1 } };
                input.m_calls             = { { { 8 }, { } } };

                if ( is_written )
                    input.m_given.m_answers[ 0 ].m_writes = { { { at, { { 0, 0, at.value( ) - 8 } } }, { 7 } } };

                const auto                 one{ saver( 0x30, restores ) };
                emulation::c_emulator_pool oracles{ *one.m_image, 1, emulation::e_call_mode::oracle };
                const auto                 known{
                    devirt::judge::watch_calls( *one.m_image, oracles, k_function, std::array{ input } ) };

                expect_true(
                    "a saved register: changed where it is not put back, or written over",
                    known.size( ) == 1
                        && known[ 0 ].m_seen.m_disturbed.m_registers.has_gpr( 3 ) == ( is_written || !restores ) );

                return different( other, known );
            } };
            const std::string changed_why{ "of its caller changed, the protected one" };

            expect_equal( "a register put back", saved( true, false, saver( 0x40, true ) ), "" );
            expect_equal(
                "a register written over only in the other frame", saved( true, true, saver( 0x40, true ) ), "" );
            expect_true(
                "a register not put back", saved( true, false, saver( 0x40, false ) ).contains( changed_why ) );
            expect_true(
                "a register put back that the protected one changes",
                saved( false, false, saver( 0x40, true ) ).contains( changed_why ) );
        }

    } // namespace

    static int run( ) {
        check_second_result( );
        check_known_by_chance( );
        check_number_calls_end_at( );
        check_unseen( );
        check_calls_refused( );
        check_left_over( );
        check_copied_left_over( );
        check_path_by_left_over( );
        check_alike_by_chance( );
        check_same_in_a_register( );
        check_more_taken( );
        check_most_passed( );
        check_past_taken( );
        check_unrecorded_values( );
        check_address_not_given( );
        check_callers_registers( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
