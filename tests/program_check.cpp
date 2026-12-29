#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <ranges>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "binary/windows/pe.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "devirt/code_search.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/program.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    namespace {

        constexpr std::uint32_t k_second{ k_text + 0x100 };

        const bytes_t k_one_more{ 0x8D, 0x41, 0x01, 0x90, 0x90, 0xC3 }; ///< return ecx + 1
        const bytes_t k_two_more{ 0x8D, 0x41, 0x02, 0x90, 0x90, 0xC3 }; ///< return ecx + 2

        [[nodiscard]] devirt::replacement_t code_for( const std::uint32_t rva, const bytes_t& code ) {
            devirt::replacement_t out{ .m_rva = binary::c_rva{ rva } };

            out.m_code.m_bytes     = code;
            out.m_code.m_code_size = code.size( );

            return out;
        }

        /// @brief what the function at @p rva does on a few calls
        [[nodiscard]] devirt::compared_t answers_at( const emulation::c_program& image, const std::uint32_t rva ) {
            emulation::c_emulator emulator{ image, emulation::e_call_mode::oracle };
            devirt::compared_t    out{ .m_rva = binary::c_rva{ rva } };

            for ( std::uint64_t i{ }; i < 4; ++i ) {
                devirt::judge::known_call_t call{ .m_arguments = { 10 * i, 0, 0, 0 } };

                call.m_page.resize( emulation::c_emulator::k_scratch_size );
                call.m_after = call.m_page;

                const auto run{ emulator.call_partial( out.m_rva, call.m_arguments, 100, call.m_after ) };

                expect_true( "the protected function answers", run.m_error.empty( ) );

                call.m_rax = run.m_result.m_rax;

                out.m_calls.push_back( std::move( call ) );
            }

            return out;
        }

        /// @brief of two functions one is wrong in the file: it stays as it was, and the other is replaced
        void check_one_wrong( ) {
            auto bytes{ program( k_one_more ) };

            std::ranges::copy( k_one_more, bytes.begin( ) + k_second );

            const auto file{ *binary::pe::c_file::parse( bytes ) };
            const auto image{ *emulation::c_program::load( file ) };
            const auto kept{ [ & ]( std::vector< devirt::replacement_t > functions, std::string& told ) {
                std::vector< devirt::compared_t > compared{ answers_at( image, k_text ),
                                                            answers_at( image, k_second ) };
                devirt::result_t                  out{ };

                const auto done{ devirt::keep_right(
                    file, image, functions, compared, { }, out,
                    [ & ]( const devirt::difference_t& d ) { told += std::format( "{:#x} ", d.m_rva ); } ) };

                expect_true( "the lists stay alike", functions.size( ) == compared.size( ) );

                return done ? std::pair{ std::move( out ), std::string{ } }
                            : std::pair{ devirt::result_t{ }, done.error( ) };
            } };

            // what the file has there, and whether that is a jump to other code
            const auto replaced{ [ & ]( const devirt::result_t& result, const std::uint32_t rva ) {
                const auto after{ emulation::c_program::load( result.m_file ) };
                return after && !std::ranges::equal( after->mapped( ).subspan( rva, k_one_more.size( ) ), k_one_more );
            } };

            std::string told{ };

            const auto [ both, no_error ]{
                kept( { code_for( k_text, k_one_more ), code_for( k_second, k_one_more ) }, told ) };

            expect_equal( "both right", no_error + told, "" );
            expect_true( "both right: replaced", replaced( both, k_text ) && replaced( both, k_second ) );
            expect_true( "both right: every call is counted", both.m_compared == 8 );

            for ( const auto& [ wrong, right ] : { std::pair{ k_text, k_second }, std::pair{ k_second, k_text } } ) {
                told.clear( );

                const auto [ one, error ]{ kept(
                    { code_for( k_text, wrong == k_text ? k_two_more : k_one_more ),
                      code_for( k_second, wrong == k_second ? k_two_more : k_one_more ) },
                    told ) };

                expect_equal( "one wrong: no error", error, "" );
                expect_equal( "one wrong: which", told, std::format( "{:#x} ", wrong ) );
                expect_true( "one wrong: the other is replaced", replaced( one, right ) );
                expect_true( "one wrong: it is as it was", !one.m_file.empty( ) && !replaced( one, wrong ) );
                expect_true( "one wrong: the calls of the other are counted", one.m_compared == 4 );
            }

            told.clear( );

            expect_equal(
                "both wrong", kept( { code_for( k_text, k_two_more ), code_for( k_second, k_two_more ) }, told ).second,
                "no function could be made native" );
        }

        /// @brief why there is no code for the function @p bytes, empty if there is
        /// @param log gets the ways that were tried
        [[nodiscard]] std::string why_none( const bytes_t& bytes, diagnostics::c_journal& log ) {
            const auto file{ *binary::pe::c_file::parse( bytes ) };
            const auto image{ *emulation::c_program::load( file ) };

            emulation::c_emulator            explorer{ image };
            emulation::c_emulator_pool       oracles{ image, 2, emulation::e_call_mode::oracle };
            devirt::vmprotect::vm_function_t function{ };

            function.m_head_rva = k_function;
            function.m_args     = { 0x105, 0x307, 0x509, 0x70B };

            const auto code{ devirt::code_of( file, image, explorer, oracles, { }, function, log ) };

            return code ? "" : code.error( ).m_why;
        }

        /// @brief the code of the blocks is judged on the headers the program has, alone and with a call before it
        void check_headers_by_blocks( ) {
            bytes_t counting{ };

            to( counting, { 0x4C, 0x8D, 0x05 }, 0 );                // lea r8, [ the image ]
            plain( counting, { 0x49, 0x63, 0x40, 0x3C } );          // movsxd rax, dword [ r8 + 3Ch ]
            plain( counting, { 0x41, 0x0F, 0xB7, 0x44, 0, 0x06 } ); // movzx eax, word [ r8 + rax + 6 ]
            plain( counting, { 0xC3 } );

            bytes_t after_a_call{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

            to( after_a_call, { 0xFF, 0x15 }, k_slots + 8 );   // call [ Sleep ]
            plain( after_a_call, { 0x48, 0x83, 0xC4, 0x28 } ); // add rsp, 28h
            to( after_a_call, { 0x4C, 0x8D, 0x05 }, 0 );       // the same from here on

            after_a_call.append_range( counting | std::views::drop( 7 ) );

            for ( const auto& [ name, code ] :
                  { std::pair{ "the headers", counting }, std::pair{ "the headers after a call", after_a_call } } ) {
                diagnostics::c_journal log{ };

                expect_equal( name, why_none( called( code ), log ), "" );
                expect_true(
                    std::format( "{}: by the blocks", name ),
                    std::ranges::none_of( log.lines( ), []( const auto& line ) {
                        return line.m_text.contains( "is not taken" ) || line.m_text.contains( "not recovered" );
                    } ) );
            }

            // as code that makes no calls is judged: beside the memory of the program, not in it
            const auto             made{ make( "the headers by themselves", counting ) };
            diagnostics::c_journal log{ };
            const auto             lifted{ devirt::recovery::blocks::lift( *made.m_image, k_function, nullptr, log ) };

            expect_equal( "the headers by themselves: lifted", lifted ? "" : lifted.error( ).m_why, "" );

            if ( !lifted || !made.m_analysis )
                return;

            emulation::c_emulator_pool oracles{ *made.m_image, 2, emulation::e_call_mode::oracle };

            const auto code{ devirt::judge::choose_code(
                *made.m_image, oracles, k_function, *made.m_analysis, lifted->get( ), log ) };

            expect_equal( "the headers by themselves", code ? "" : code.error( ), "" );
        }

        /// @brief a function that reads the number of sections from the headers. devmp adds a section, and the function
        ///        has to see that
        void check_headers( ) {
            constexpr std::uint32_t k_nt{ 0x80 };
            constexpr std::uint32_t k_count{ k_nt
                                             + offsetof( binary::windows::pe_nt_headers64_t, m_file.m_section_count ) };

            bytes_t code{ };

            to( code, { 0x0F, 0xB7, 0x05 }, k_count ); // movzx eax, word [ count ]
            plain( code, { 0xC3 } );

            const auto made{ make( "the headers", code ) };

            expect_equal( "the headers: native", made.m_native ? "" : made.m_native.error( ), "" );

            if ( !made.m_native )
                return;

            const auto file{ *binary::pe::c_file::parse( made.m_file ) };

            std::vector< devirt::replacement_t > functions{ made.m_native->m_replacement };
            std::vector< devirt::compared_t >    compared{ answers_at( *made.m_image, k_text ) };
            devirt::result_t                     out{ };

            const auto kept{ devirt::keep_right(
                file, *made.m_image, functions, compared, { }, out, []( const devirt::difference_t& ) {} ) };

            expect_equal( "the headers: right in the file", kept ? "" : kept.error( ), "" );

            const auto after{ emulation::c_program::load( out.m_file ) };

            if ( !kept || !after )
                return;

            emulation::c_emulator       emulator{ *after, emulation::e_call_mode::oracle };
            std::vector< std::uint8_t > page( emulation::c_emulator::k_scratch_size );

            const auto run{
                emulator.call_partial( k_function, std::vector< std::uint64_t >{ 1, 2, 3, 4 }, 1000, page ) };

            expect_true( "the headers: one section more", after->sections( ).size( ) == file.sections( ).size( ) + 1 );
            expect_true( "the headers: as they are now", run.m_result.m_rax == after->sections( ).size( ) );
        }

        /// @brief the check of a stack cookie: it calls what does it, and never handles the exception
        [[nodiscard]] bytes_t checking( ) {
            return { 0x48, 0x83, 0xEC, 0x28,       // sub rsp, 28h
                     0xE8, 0x0B, 0x00, 0x00, 0x00, // call the ret below
                     0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
                     0x48, 0x83, 0xC4, 0x28,       // add rsp, 28h
                     0xC3, 0xCC, 0xC3 };           // ret
        }

        /// @brief why a function with a frame of @p frame bytes and this unwind data stays virtual, empty if it does
        ///        not
        [[nodiscard]] std::string left_alone(
            const std::uint32_t                   frame,
            const std::uint8_t                    flags,
            const std::array< std::uint32_t, 2 >& data,
            const bytes_t&                        handler = checking( ) ) {
            constexpr std::uint32_t k_unwind{ k_table + 0x100 };

            bytes_t code{ 0x48, 0x81, 0xEC, 0, 0, 0, 0, // sub rsp, frame
                          0x8D, 0x41, 0x01,             // lea eax, [ rcx + 1 ]
                          0x48, 0x81, 0xC4, 0, 0, 0, 0, // add rsp, frame
                          0xC3 };                       // ret

            put( code, 3, frame );
            put( code, 13, frame );

            auto file{ called( code ) };

            put( file, k_table, k_text );
            put( file, k_table + 4, k_text + static_cast< std::uint32_t >( code.size( ) ) );
            put( file, k_table + 8, k_unwind );

            put( file, k_unwind, static_cast< std::uint8_t >( 1U | flags << 3U ) );
            put( file, k_unwind + 1, std::uint8_t{ 7 } );
            put( file, k_unwind + 2, std::uint8_t{ 2 } );
            put( file, k_unwind + 3, std::uint8_t{ } );
            put( file, k_unwind + 4, std::uint16_t{ 0x0107 } ); // UWOP_ALLOC_LARGE, in words
            put( file, k_unwind + 6, static_cast< std::uint16_t >( frame / 8 ) );
            put( file, k_unwind + 8, k_other_function );
            put( file, k_unwind + 12, data );

            std::ranges::copy( handler, file.begin( ) + k_other_function );

            diagnostics::c_journal log{ };

            return why_none( file, log );
        }

        void check_handlers( ) {
            constexpr std::uint8_t  k_except{ 1 };
            constexpr std::uint8_t  k_finally{ 2 };
            constexpr std::uint32_t k_cookie{ 0x30 };
            constexpr std::uint32_t k_frame{ 0x40 };
            const std::string       why{ "it handles exceptions itself" };

            expect_equal( "no handler", left_alone( k_frame, 0, { 1, k_text } ), "" );
            expect_equal( "the check of a cookie", left_alone( k_frame, k_except, { k_cookie, 0 } ), "" );
            expect_equal( "with its flags", left_alone( k_frame, k_except | k_finally, { k_cookie | 3, 0 } ), "" );
            expect_equal( "a cookie in a large frame", left_alone( 0x4000, k_except, { k_text + 0x400, 0 } ), "" );

            expect_equal( "a cookie with nothing below it", left_alone( k_frame, k_except, { 0x18, 0 } ), "" );
            expect_equal( "past the frame", left_alone( k_frame, k_except, { k_frame, 0 } ), why );
            expect_equal( "where a description is", left_alone( 0x4000, k_except, { k_imports + 0x4000, 0 } ), why );

            // jmp to it, as where MSVC links for changes to come, and one that goes nowhere
            bytes_t behind_a_jump{ 0xEB, 0x02, 0xCC, 0xCC };

            behind_a_jump.append_range( checking( ) );

            expect_equal( "come to by a jump", left_alone( k_frame, k_except, { k_cookie, 0 }, behind_a_jump ), "" );
            expect_equal(
                "that goes to itself", left_alone( k_frame, k_except, { k_cookie, 0 }, { 0xEB, 0xFE } ), why );

            auto returns{ checking( ) };
            auto computes{ checking( ) };
            auto branches{ checking( ) };

            put( returns, 10, std::uint8_t{ } );
            put( computes, 9, std::array< std::uint8_t, 5 >{ 0x48, 0x8B, 0x01, 0x90, 0x90 } ); // mov rax, [ rcx ]
            put( branches, 4, std::array< std::uint8_t, 5 >{ 0x75, 0x03, 0x90, 0x90, 0x90 } ); // jne past the nops

            expect_equal( "it goes on in the program", left_alone( k_frame, k_except, { k_cookie, 0 }, returns ), why );
            expect_equal( "it returns what it read", left_alone( k_frame, k_except, { k_cookie, 0 }, computes ), why );
            expect_equal( "it decides", left_alone( k_frame, k_except, { k_cookie, 0 }, branches ), why );
            expect_equal( "called while it is left", left_alone( k_frame, k_finally, { 1, k_text }, returns ), why );
        }

        /// @brief a function that enters the VM only after some instructions and is never called. it is found through a
        ///        pointer to it
        void check_discovery( ) {
            constexpr std::uint32_t k_hidden{ k_text + 0x200 };

            bytes_t hidden{ 0x33, 0xC0, 0xE9, 0, 0, 0, 0 }; // xor eax, eax; jmp the VM

            put( hidden, 3, k_vm_code - ( k_hidden + 7 ) );

            const auto with_hidden{ [ & ]( const bytes_t& text ) {
                auto out{ program( text ) };

                std::ranges::copy( hidden, out.begin( ) + k_hidden );
                put( out, k_vm_code, std::uint8_t{ 0xC3 } );

                return out;
            } };
            const auto is_found{ []( const bytes_t& file ) {
                const auto image{ emulation::c_program::load( file ) };

                return image
                    && std::ranges::contains(
                           devirt::vmprotect::discover_vm_functions(
                               *image, std::vector< std::uint64_t >{ 1, 2, 3, 4 }, 1000, 1 ),
                           binary::c_rva{ k_hidden }, &devirt::vmprotect::vm_function_t::m_head_rva );
            } };

            const auto unnamed{ with_hidden( { 0xC3 } ) };

            expect_true( "one that nothing names", !is_found( unnamed ) );

            auto held{ unnamed };

            put( held, k_data + 0x80, k_base + k_hidden );

            expect_true( "one a variable holds the address of", is_found( held ) );

            bytes_t taking{ };

            to( taking, { 0x48, 0x8D, 0x05 }, k_hidden ); // lea rax, [ hidden ]
            plain( taking, { 0xC3 } );

            expect_true( "one whose address code takes", is_found( with_hidden( taking ) ) );

            // by another function the table lists: it calls that one, or the protector has left a piece of its own
            // there
            const auto entered_by{ [ & ]( const bytes_t& there ) {
                auto out{ held };

                put( out, k_table, k_other_function );
                put( out, k_table + 4, k_other_function + 0x20 );
                put( out, k_table + 8, k_table + 0x100 );
                put( out, k_table + 0x100, std::uint32_t{ 1 } );

                bytes_t calling{ 0xE8, 0, 0, 0, 0, 0xC3 };

                put( calling, 1, k_other_function - ( k_hidden + 5 ) );

                auto code{ there };

                code.append_range( bytes_t{ 0xE9, 0, 0, 0, 0 } );

                put( code, code.size( ) - 4,
                     static_cast< std::uint32_t >( k_vm_code - ( k_other_function + code.size( ) ) ) );

                std::ranges::copy( calling, out.begin( ) + k_hidden );
                std::ranges::copy( code, out.begin( ) + k_other_function );

                return out;
            } };

            expect_true( "one that calls another", !is_found( entered_by( { 0x33, 0xC0 } ) ) );
            expect_true( "one whose entry is where another was", is_found( entered_by( { 0x58 } ) ) ); // pop rax

            // exported by number, without a name
            constexpr std::uint32_t k_exports{ k_imports + 0x400 };
            constexpr std::size_t   k_directories{
                0x80 + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories ) };

            auto                                   exported{ unnamed };
            binary::windows::pe_export_directory_t exports{ };

            exports.m_function_count = 1;
            exports.m_functions      = k_exports + 0x40;

            put( exported, k_directories, k_exports );
            put( exported, k_directories + 4, std::uint32_t{ sizeof( exports ) } );
            put( exported, k_exports, exports );
            put( exported, k_exports + 0x40, k_hidden );

            expect_true( "one that is exported", is_found( exported ) );
        }

        /// @brief whose the sections with names of their own are: data before the protector's first one is the
        ///        program's, what is behind it the protector's
        void check_sections( ) {
            auto       bytes{ program( { 0xC3 } ) };
            const auto image{ emulation::c_program::load( bytes ) };
            const auto held{ []( const emulation::c_program& in, const std::uint32_t rva ) {
                const auto* const s{ in.section_at( binary::c_rva{ rva } ) };
                return s != nullptr && devirt::vmprotect::holds_variables( in, *s );
            } };

            expect_true( "variables: .data", held( *image, k_data ) );
            expect_true( "variables: not constants", !held( *image, k_imports ) );
            expect_true( "variables: not code", !held( *image, k_vm_code ) );
            expect_true( "variables: not the protector's data", !held( *image, k_vm ) );

            // .data by another name, and the protector's by a usual one
            const auto renamed{ [ & ]( const std::size_t section, const std::string_view name ) {
                constexpr std::size_t k_first{ 0x80 + sizeof( binary::windows::pe_nt_headers64_t ) };
                std::array< char, 8 > text{ };

                std::ranges::copy( name, text.begin( ) );
                put( bytes, k_first + section * sizeof( binary::windows::pe_section_header_t ), text );
            } };

            renamed( 1, "shared" );
            renamed( 5, ".data" );

            const auto other{ emulation::c_program::load( bytes ) };

            expect_true( "variables: in a section of any name", held( *other, k_data ) );
            expect_true( "variables: a usual name is one behind the protector's too", held( *other, k_vm ) );
        }

        void check_chosen( ) {
            const auto left{ []( const std::vector< binary::c_rva >& only, const std::vector< binary::c_rva >& skip ) {
                std::vector< devirt::vmprotect::vm_function_t > found( 3 );

                for ( std::uint32_t i{ }; i < found.size( ); ++i )
                    found[ i ].m_head_rva = binary::c_rva{ 0x1000 + ( i * 0x10 ) };

                std::string out{ };

                for ( const auto& f : devirt::chosen( found, { .m_only = only, .m_skip = skip } ) )
                    out += std::format( "{:x} ", f.m_head_rva );

                return out;
            } };

            const binary::c_rva first{ 0x1000 };
            const binary::c_rva second{ 0x1010 };

            expect_equal( "all of them", left( { }, { } ), "1000 1010 1020 " );
            expect_equal( "all but one", left( { }, { second } ), "1000 1020 " );
            expect_equal( "only one", left( { second }, { } ), "1010 " );
            expect_equal( "two, one of them skipped", left( { first, second }, { second } ), "1000 " );
        }

    } // namespace

    static int run( ) {
        check_sections( );
        check_one_wrong( );
        check_headers( );
        check_headers_by_blocks( );
        check_handlers( );
        check_discovery( );
        check_chosen( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
