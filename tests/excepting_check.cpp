#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/scope_table.hpp"
#include "binary/unwinding.hpp"
#include "binary/windows/pe.hpp"
#include "built_function.hpp"
#include "built_image.hpp"
#include "check.hpp"
#include "devirt/code_search.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/program.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    namespace {

        using binary::c_rva;

        constexpr std::uint32_t k_filter{ k_text + 0x200 };
        constexpr std::uint32_t k_other_filter{ k_text + 0x240 };
        constexpr std::uint32_t k_vm_filter{ k_vm_code + 0x200 };
        constexpr std::uint32_t k_always{ 1 }; ///< in place of a filter

        constexpr std::uint32_t k_handler_data{ k_table + 0x300 };
        constexpr std::uint32_t k_vm_handler_data{ k_table + 0x380 };

        constexpr std::uint64_t k_access_violation{ 0xC000'0005 };
        constexpr std::uint64_t k_division_by_0{ 0xC000'0094 };

        /// a __try block, from the start of the code: its first byte, the one behind it, its filter, where it goes on.
        /// 0 for that: a __finally in place of the filter
        using scope_t = std::array< std::uint32_t, 4 >;

        /// @brief a function's code, which begins by taking @c m_stack bytes in its first @c m_prologue ones
        struct code_t {
            bytes_t                m_bytes{ };
            std::uint8_t           m_prologue{ };
            std::uint8_t           m_stack{ };
            std::vector< scope_t > m_scopes{ };
        };

        // rax = [ [ rcx ] ] == an access violation
        const bytes_t k_takes_accesses{ 0x48, 0x8B, 0x01, 0x81, 0x38, 0x05, 0x00, 0x00,
                                        0xC0, 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 };

        constexpr std::size_t k_exception_directory{
            0x80
            + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories )
            + ( 3 * sizeof( std::uint64_t ) ) };

        /// @brief a program whose function jumps to @p code in the protector's section, @p filter at each place there
        ///        is one. windows' handler for C is behind a jump, as linkers have it
        [[nodiscard]] bytes_t excepting( const code_t& code, const bytes_t& filter = k_takes_accesses ) {
            constexpr std::uint32_t k_head{ 0x20 };
            constexpr std::uint32_t k_handler_slot{ k_slots + 16 };

            bytes_t text{ };

            to( text, { 0xE9 }, k_vm_code );

            text.resize( k_head, 0xCC );

            auto file{ called( text ) };

            std::ranges::copy( std::string_view{ "__C_specific_handler" }, file.begin( ) + k_imports + 0x262 );
            put( file, k_other_function, std::uint16_t{ 0x25FF } );
            put( file, k_other_function + 2, k_handler_slot - ( k_other_function + 6 ) );

            for ( const auto at : { k_filter, k_other_filter, k_vm_filter } )
                std::ranges::copy( filter, file.begin( ) + at );

            std::ranges::copy( code.m_bytes, file.begin( ) + k_vm_code );

            const auto listed{ [ &file ]( const std::uint32_t index, const std::array< std::uint32_t, 3 >& entry ) {
                put( file, k_table + ( index * sizeof( entry ) ), entry );
            } };

            listed( 0, { k_text, k_text + k_head, k_handler_data } );
            listed( 1, { k_other_function, k_other_function + 6, k_table + 0x100 } );
            listed(
                2, { k_vm_code, k_vm_code + static_cast< std::uint32_t >( code.m_bytes.size( ) ), k_vm_handler_data } );

            put( file, k_exception_directory + 4, std::uint32_t{ 36 } );

            const auto told{
                [ & ]( std::uint32_t at, const std::uint32_t begin, const std::vector< scope_t >& scopes ) {
                    constexpr std::uint8_t k_with_handler{ 0x19 };
                    constexpr std::uint8_t k_takes{ 2 }; ///< stack, in words less one

                    const auto words{ static_cast< std::uint8_t >( ( code.m_stack / 8U ) - 1U ) };

                    std::ranges::copy(
                        std::array< std::uint8_t, 8 >{ k_with_handler, code.m_prologue, 1, 0, code.m_prologue,
                                                       static_cast< std::uint8_t >( words << 4U | k_takes ), 0, 0 },
                        file.begin( ) + at );
                    put( file, at + 8, k_other_function );
                    put( file, at + 12, static_cast< std::uint32_t >( scopes.size( ) ) );

                    at += 16;

                    for ( const auto& [ first, last, by, goes_on ] : scopes ) {
                        put( file, at, scope_t{ begin + first, begin + last, by, goes_on != 0 ? begin + goes_on : 0 } );

                        at += sizeof( scope_t );
                    }
                } };

            told( k_handler_data, k_text, { { 0, 5, k_filter, 0x10 } } );
            told( k_vm_handler_data, k_vm_code, code.m_scopes );

            return file;
        }

        /// @brief what is done after the code of an exception is seen: mov [ image + k_data ], eax; mov eax, @p answer;
        ///        add rsp, 28h; ret
        void put_handler( bytes_t& code, const std::uint8_t answer ) {
            constexpr std::uint32_t k_store{ 6 };

            const auto next{ k_vm_code + static_cast< std::uint32_t >( code.size( ) ) + k_store };

            plain( code, { 0x89, 0x05, 0, 0, 0, 0 } );
            put( code, code.size( ) - 4, k_data - next );
            plain( code, { 0xB8, answer, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );
        }

        constexpr std::uint8_t k_first{ 9 }; ///< what the inner handler answers
        constexpr std::uint8_t k_last{ 11 }; ///< and the outer one

        /// @brief sub rsp, 28h; @p tried; add rsp, 28h; ret; and a handler for each of @p filters, the inner first
        [[nodiscard]] code_t trying( const bytes_t& tried, const std::vector< std::uint32_t >& filters ) {
            code_t out{ .m_bytes = { 0x48, 0x83, 0xEC, 0x28 }, .m_prologue = 4, .m_stack = 0x28 };

            out.m_bytes.append_range( tried );

            const auto end{ static_cast< std::uint32_t >( out.m_bytes.size( ) ) };

            plain( out.m_bytes, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            for ( auto answer{ k_first }; const auto by : filters ) {
                out.m_scopes.push_back( { 4, end, by, static_cast< std::uint32_t >( out.m_bytes.size( ) ) } );

                put_handler( out.m_bytes, std::exchange( answer, k_last ) );
            }

            return out;
        }

        const bytes_t k_reads{ 0x8B, 0x01 };                           // mov eax, [ rcx ]
        const bytes_t k_divides{ 0x89, 0xC8, 0x99, 0x41, 0xF7, 0xF8 }; // mov eax, ecx; cdq; idiv r8d
        const bytes_t k_reads_twice{ 0x8B, 0x01, 0x03, 0x02,
                                     0x41, 0x89, 0x00 }; // eax = [ rcx ] + [ rdx ]; [ r8 ] = eax
        const bytes_t k_keeps{ 0x89, 0x54, 0x24, 0x20 }; // mov [ rsp + 20h ], edx

        constexpr auto k_page{ emulation::c_emulator::k_scratch };

        [[nodiscard]] devirt::judge::calling_input_t with_pointers( ) {
            devirt::judge::calling_input_t out{ };

            out.m_given.m_arguments = { k_page.value( ), ( k_page + 0x10 ).value( ), ( k_page + 0x20 ).value( ), 0 };
            out.m_given.m_scratch.resize( emulation::c_emulator::k_scratch_size, 1 );

            return out;
        }

        /// @brief how a run of the function ends, and what the program has at k_data then
        struct seen_t {
            arch::e_trap  m_trap{ };
            std::uint64_t m_rax{ };
            std::uint32_t m_data{ };

            [[nodiscard]] bool operator==( const seen_t& ) const = default;
        };

        constexpr std::uint32_t k_untouched{ 1 }; ///< what the program begins with there

        /// @param with_filters they are run, and not answered for as what the function calls
        [[nodiscard]] seen_t run(
            const emulation::c_program&           image,
            const devirt::judge::calling_input_t& input,
            const bool                            with_filters = false ) {
            devirt::vmprotect::c_callees callees{ image };
            emulation::c_emulator        emulator{ image, emulation::e_call_mode::record_elsewhere };
            std::vector< std::uint8_t >  scratch{ };

            auto given{ input.m_given };

            given.m_follows_faults = true;

            auto own{ devirt::recovery::own_calls_of( callees ) };

            if ( with_filters )
                own.m_is = []( const auto, const auto& ) { return false; };

            const auto done{ devirt::recovery::run_with( emulator, own, k_function, given, 1'000'000, scratch ) };

            return { done.m_fault.m_trap, done.m_result.m_rax,
                     static_cast< std::uint32_t >(
                         emulator.read( image.address_of( c_rva{ k_data } ), 4 ).value_or( 0 ) ) };
        }

        [[nodiscard]] devirt::judge::calling_input_t failing_at( const binary::c_address at, const std::size_t by ) {
            auto out{ with_pointers( ) };

            out.m_given.m_fails = { .m_address = at, .m_handler = by };

            return out;
        }

        /// @brief the same where the read of [ @p at ] fails and handler @p by catches that
        [[nodiscard]] seen_t run_failing(
            const emulation::c_program& image, const binary::c_address at, const std::size_t by = 0 ) {
            return run( image, failing_at( at, by ) );
        }

        /// @brief the function of a program made native, and the program with it in place
        struct native_t {
            std::string                           m_why{ }; ///< empty: native
            std::optional< emulation::c_program > m_image{ };
            std::optional< emulation::c_program > m_after{ };
            devirt::rebuilt_t                     m_rebuilt{ };

            /// the first handler of the function, for the first instruction in a __try block
            std::optional< binary::catch_t > m_catch{ };
        };

        [[nodiscard]] native_t made_native( const bytes_t& bytes ) {
            const auto file{ *binary::pe::c_file::parse( bytes ) };
            native_t   out{ .m_image = *emulation::c_program::load( file ) };

            emulation::c_emulator            explorer{ *out.m_image };
            emulation::c_emulator_pool       oracles{ *out.m_image, 2, emulation::e_call_mode::oracle };
            devirt::vmprotect::vm_function_t function{ };
            diagnostics::c_journal           log{ };

            function.m_head_rva = k_function;
            function.m_args     = { 0x105, 0x307, 0x509, 0x70B };

            const auto code{ devirt::code_of( file, *out.m_image, explorer, oracles, { }, function, log ) };

            if ( !code ) {
                out.m_why = code.error( ).m_why;
                return out;
            }

            auto rebuilt{ devirt::rebuild( file, *out.m_image, std::array{ code->m_replacement }, nullptr ) };

            if ( !rebuilt ) {
                out.m_why = rebuilt.error( );
                return out;
            }

            out.m_rebuilt = *std::move( rebuilt );
            out.m_after   = *emulation::c_program::load( out.m_rebuilt.m_file );

            // the new code is behind all there was
            using binary::pe::c_scope_table;
            using binary::pe::e_scopes;

            for ( const auto& f : out.m_after->functions( ) ) {
                const auto handler{ f.m_begin.value( ) >= k_vm + k_section_size ? out.m_after->handler_of( f )
                                                                                : std::nullopt };
                const auto told{ handler ? c_scope_table::read( out.m_after->pe( ), *handler, e_scopes::c )
                                         : std::nullopt };

                for ( auto at{ f.m_begin }; told && !out.m_catch && at < f.m_end; at += 1U )
                    if ( const auto steps{ told->steps_after( at ) };
                         steps && !steps->empty( ) && !steps->front( ).m_catches.empty( ) )
                        out.m_catch = steps->front( ).m_catches.front( );
            }

            return out;
        }

        /// @brief the protected function goes on in its handler, and with what
        void check_as_it_is( ) {
            const auto one{ emulation::c_program::load( excepting( trying( k_reads, { k_filter } ) ) ) };
            const auto two{ emulation::c_program::load( excepting( trying( k_reads, { k_filter, k_always } ) ) ) };

            expect_true( "both load", one && two );

            if ( !one || !two )
                return;

            const seen_t inner{ arch::e_trap::none, k_first, k_access_violation };
            const seen_t outer{ arch::e_trap::none, k_last, k_access_violation };

            expect_true( "nothing fails", run( *one, with_pointers( ) ).m_data == k_untouched );
            expect_true( "it is caught", run_failing( *one, k_page ) == inner );
            expect_true( "its filter does not take it", run_failing( *one, k_page, 1 ).m_trap == arch::e_trap::read );
            expect_true( "the inner one catches it", run_failing( *two, k_page ) == inner );
            expect_true( "the outer one does", run_failing( *two, k_page, 1 ) == outer );
            expect_true( "there is none behind it", run_failing( *two, k_page, 5 ) == outer );
        }

        void check_native( ) {
            const auto made{ made_native( excepting( trying( k_reads_twice, { k_filter, k_always } ) ) ) };

            expect_equal( "two handlers: native", made.m_why, "" );

            for ( const auto& [ name, at ] :
                  { std::pair{ "the first read", k_page }, std::pair{ "the second", k_page + 0x10 } } )
                for ( const std::size_t by : { 0, 1 } )
                    expect_true(
                        std::format( "{} fails, handler {}", name, by ),
                        made.m_after
                            && run_failing( *made.m_after, at, by )
                                   == seen_t{ arch::e_trap::none, by == 0 ? k_first : k_last, k_access_violation } );

            expect_true( "a filter of the program stays", made.m_catch && made.m_catch->m_filter == c_rva{ k_filter } );

            // by 0: ecx / r8d
            const auto divided{ made_native( excepting( trying( k_divides, { k_always } ) ) ) };

            devirt::judge::calling_input_t by_nothing{ };

            by_nothing.m_given.m_arguments = { 5, 0, 0, 0 };

            expect_equal( "a division: native", divided.m_why, "" );
            expect_true(
                "a division by 0",
                divided.m_after
                    && run( *divided.m_after, by_nothing ) == seen_t{ arch::e_trap::none, k_first, k_division_by_0 } );
            expect_true( "it has no filter", divided.m_catch && divided.m_catch->takes_all( ) );
        }

        /// @brief one access fails by itself. behind its handler another one is made to fail, and is caught by the
        ///        outer handler. that must not change what is known about the first
        void check_two_failing( ) {
            constexpr std::uint8_t  k_caught{ 7 };
            constexpr std::uint64_t k_nowhere{ 8 };

            // sub rsp, 28h; mov [ rsp + 20h ], rdx; mov eax, [ rcx ]; jmp past
            code_t code{ .m_bytes    = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0x54, 0x24, 0x20, 0x8B, 0x01, 0xEB, 0x0A },
                         .m_prologue = 4,
                         .m_stack    = 0x28 };

            const auto here{ [ &code ] { return static_cast< std::uint32_t >( code.m_bytes.size( ) ); } };

            constexpr std::uint32_t k_reads_first{ 9 };
            const auto              handler{ here( ) };

            // the handler of that: mov dword ptr [ image + k_data ], 7; past: mov rax, [ rsp + 20h ]
            plain( code.m_bytes, { 0xC7, 0x05, 0, 0, 0, 0, k_caught, 0, 0, 0 } );
            put( code.m_bytes, handler + 2, k_data - ( k_vm_code + here( ) ) );
            plain( code.m_bytes, { 0x48, 0x8B, 0x44, 0x24, 0x20 } );

            const auto reads_last{ here( ) };

            // mov eax, [ rax ]; add rsp, 28h; ret
            plain( code.m_bytes, { 0x8B, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            code.m_scopes = { { k_reads_first, k_reads_first + 2, k_filter, handler },
                              { reads_last, reads_last + 2, k_filter, here( ) },
                              { k_reads_first, reads_last + 2, k_always, here( ) + 10 } };

            // mov eax, answer; add rsp, 28h; ret
            for ( const auto answer : { k_first, k_last } )
                plain( code.m_bytes, { 0xB8, answer, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            const auto made{ made_native( excepting( code ) ) };

            expect_equal( "two accesses that fail: native", made.m_why, "" );

            for ( const auto& [ name, image ] :
                  { std::pair{ "protected", &made.m_image }, std::pair{ "new", &made.m_after } } )
                for ( const auto& [ by, answer ] : { std::pair{ 0UZ, k_first }, std::pair{ 1UZ, k_last } } ) {
                    auto input{ failing_at( k_page + 0x10, by ) };

                    input.m_given.m_arguments.front( ) = k_nowhere;

                    if ( auto& fails{ input.m_given.m_fails } )
                        fails->m_calls = 1; // of the filter asked before

                    expect_true(
                        std::format( "two accesses that fail: {}, handler {}", name, by ),
                        *image && run( **image, input ) == seen_t{ arch::e_trap::none, answer, k_caught } );
                }
        }

        /// @brief a filter of the program that is given the frame: it finds there what the function has put
        void check_frame_filters( ) {
            bytes_t tried{ k_keeps };

            tried.append_range( k_reads );

            // mov eax, [ rdx + at ]; mov [ image + k_data ], eax; ret
            const auto telling{ []( const std::uint32_t filter, const std::uint32_t at ) {
                bytes_t out{ 0x8B, 0x82, 0, 0, 0, 0 };

                put( out, 2, at );
                to( out, { 0x89, 0x05 }, k_data - ( filter - k_text ) );
                plain( out, { 0xC3 } );

                return out;
            } };

            const auto found_by{ [ & ]( const emulation::c_program& image ) {
                // the handler that is not there leaves what the filter wrote
                return run( image, failing_at( k_page, 1 ), true ).m_data;
            } };

            const auto given{ static_cast< std::uint32_t >( with_pointers( ).m_given.m_arguments[ 1 ] ) };
            const auto made{ made_native( excepting( trying( tried, { k_filter } ), telling( k_filter, 0x20 ) ) ) };

            expect_equal( "a filter that looks at the frame: native", made.m_why, "" );

            if ( made.m_after && made.m_catch ) {
                expect_true( "the protected function's finds it", found_by( *made.m_image ) == given );
                expect_true( "it does in the new code", found_by( *made.m_after ) == given );
                expect_true( "it is asked through another", made.m_catch->m_filter != c_rva{ k_filter } );
                expect_true(
                    "which only hands over",
                    devirt::vmprotect::filter_behind( *made.m_after, made.m_catch->m_filter ) == c_rva{ k_filter } );
            }

            const auto of_vm{
                made_native( excepting( trying( tried, { k_vm_filter } ), telling( k_vm_filter, 0x20 ) ) ) };

            expect_equal( "a virtual one: native", of_vm.m_why, "" );
            expect_true( "it finds it too", of_vm.m_after && found_by( *of_vm.m_after ) == given );
            expect_true(
                "and has new code",
                of_vm.m_after
                    && of_vm.m_catch
                    && devirt::vmprotect::filter_behind( *of_vm.m_after, of_vm.m_catch->m_filter ).value( )
                           >= k_vm + k_section_size );

            expect_true(
                "a filter that looks past the frame",
                made_native( excepting( trying( tried, { k_filter } ), telling( k_filter, 0x400 ) ) )
                    .m_why.contains( "looks past the frame" ) );

            // mov eax, [ rdx + rdx ]; ret
            expect_true(
                "a filter that computes with its address",
                made_native( excepting( trying( tried, { k_filter } ), { 0x8B, 0x04, 0x12, 0xC3 } ) )
                    .m_why.contains( "looks past the frame" ) );
        }

        /// @brief what a filter changes in the frame the handler reads there
        void check_changed_by_filter( ) {
            constexpr std::uint8_t k_changed{ 0x77 };

            // sub rsp, 28h; mov [ rsp + 20h ], edx; mov eax, [ rcx ]; add rsp, 28h; ret
            code_t code{ .m_bytes = { 0x48, 0x83, 0xEC, 0x28 }, .m_prologue = 4, .m_stack = 0x28 };

            code.m_bytes.append_range( k_keeps );
            code.m_bytes.append_range( k_reads );

            plain( code.m_bytes, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            code.m_scopes = { { 8, 10, k_filter, static_cast< std::uint32_t >( code.m_bytes.size( ) ) } };

            // the handler: mov eax, [ rsp + 20h ]; add rsp, 28h; ret
            plain( code.m_bytes, { 0x8B, 0x44, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            // mov dword ptr [ rdx + 20h ], 77h; mov eax, 1; ret
            const auto made{
                made_native( excepting( code, { 0xC7, 0x42, 0x20, k_changed, 0, 0, 0, 0xB8, 0x01, 0, 0, 0, 0xC3 } ) ) };

            expect_equal( "a filter that changes the frame: native", made.m_why, "" );
            expect_true(
                "the protected function's handler finds that",
                run( *made.m_image, failing_at( k_page, 0 ), true ).m_rax == k_changed );
            expect_true(
                "so does that of the new code",
                made.m_after && run( *made.m_after, failing_at( k_page, 0 ), true ).m_rax == k_changed );
        }

        /// @brief two __try blocks with one __finally, or one __except, that exceptions come to in different ways
        void check_shared_handlers( ) {
            constexpr std::uint32_t k_finally{ k_filter };
            constexpr std::uint32_t k_around{ k_other_filter };
            constexpr std::uint8_t  k_further{ 6 }; ///< the second way into the __finally, from the first one
            constexpr std::uint8_t  k_added{ 5 };

            // sub rsp, 28h; mov [ rsp + 20h ], edx
            code_t code{ .m_bytes = { 0x48, 0x83, 0xEC, 0x28 }, .m_prologue = 4, .m_stack = 0x28 };

            code.m_bytes.append_range( k_keeps );

            // mov qword ptr [ rsp + 18h ], 0; mov eax, [ rcx ]
            plain( code.m_bytes, { 0x48, 0xC7, 0x44, 0x24, 0x18, 0, 0, 0, 0 } );

            const auto first{ static_cast< std::uint32_t >( code.m_bytes.size( ) ) };

            code.m_bytes.append_range( k_reads );

            const auto behind_first{ static_cast< std::uint32_t >( code.m_bytes.size( ) ) };

            // mov qword ptr [ rsp + 18h ], 6; add eax, [ r8 ]
            plain( code.m_bytes, { 0x48, 0xC7, 0x44, 0x24, 0x18, k_further, 0, 0, 0 } );

            const auto last{ static_cast< std::uint32_t >( code.m_bytes.size( ) ) };

            plain( code.m_bytes, { 0x41, 0x03, 0x00 } );

            const auto end{ static_cast< std::uint32_t >( code.m_bytes.size( ) ) };

            plain( code.m_bytes, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            // the handler: mov eax, [ rsp + 20h ]; add rsp, 28h; ret
            const auto handler{ static_cast< std::uint32_t >( code.m_bytes.size( ) ) };

            plain( code.m_bytes, { 0x8B, 0x44, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            // each __finally: mov eax, [ rdx + 18h ]; lea r9, [ rip + 6 ]; add r9, rax; jmp r9; add dword ptr [ rdx +
            // 20h ], 5; jmp $ + 2; add dword ptr [ rdx + 20h ], 5; ret
            const bytes_t adds{ 0x8B, 0x42, 0x18, 0x4C, 0x8D, 0x0D, 6,    0,    0,    0,    0x49, 0x01, 0xC1, 0x41,
                                0xFF, 0xE1, 0x83, 0x42, 0x20, 0x05, 0xEB, 0x00, 0x83, 0x42, 0x20, 0x05, 0xC3 };

            const auto check{ [ & ](
                                  const std::string_view what, const std::vector< scope_t >& scopes,
                                  const std::uint32_t added_first, const std::uint32_t added_last ) {
                code.m_scopes = scopes;

                const auto made{ made_native( excepting( code, adds ) ) };
                const auto given{ static_cast< std::uint32_t >( with_pointers( ).m_given.m_arguments[ 1 ] ) };

                expect_equal( std::format( "{}: native", what ), made.m_why, "" );

                for ( const auto& [ at, answer ] : { std::pair{ k_page, given + ( k_added * added_first ) },
                                                     std::pair{ k_page + 0x20, given + ( k_added * added_last ) } } )
                    for ( const auto* const image : { &made.m_image, &made.m_after } )
                        expect_true(
                            std::format( "{}: {} of {}", what, image == &made.m_image ? "protected" : "new", answer ),
                            *image && run( **image, failing_at( at, 0 ), true ).m_rax == answer );
            } };

            check(
                "one __finally",
                { { first, behind_first, k_finally, 0 },
                  { last, end, k_finally, 0 },
                  { first, end, k_always, handler } },
                2, 1 );
            check(
                "one __finally, once in another",
                { { first, behind_first, k_finally, 0 },
                  { first, behind_first, k_around, 0 },
                  { last, end, k_finally, 0 },
                  { first, end, k_always, handler } },
                4, 1 );
            check(
                "one __except", { { first, behind_first, k_always, handler }, { last, end, k_always, handler } }, 0,
                0 );
        }

        /// @brief the filter behind code that only computes in registers
        void check_filter_behind( ) {
            const auto behind{ []( const std::initializer_list< std::uint8_t > first ) {
                bytes_t code{ };

                plain( code, first );
                to( code, { 0xE9 }, k_other_filter );

                const auto image{ emulation::c_program::load( called( code ) ) };

                return image ? devirt::vmprotect::filter_behind( *image, c_rva{ k_text } ) : c_rva{ };
            } };

            // lea rdx, [ rdx + 8 ]; mov eax, [ rcx ]
            expect_true( "behind a sum", behind( { 0x48, 0x8D, 0x52, 0x08 } ) == c_rva{ k_other_filter } );
            expect_true( "not behind a read", behind( { 0x8B, 0x01 } ) == c_rva{ k_text } );
        }

        /// @brief code of the protector that reads a value from one of two paths. it only turns out that this cannot
        ///        fail if the paths are looked at one by one
        void check_paths_in_the_vm( ) {
            constexpr std::uint32_t k_rest{ k_vm_code + 0x300 };
            constexpr std::uint32_t k_rest_handler_data{ k_table + 0x400 };
            constexpr std::uint32_t k_rest_handler{ k_vm_code + 0x3F0 };

            // sub rsp, 28h; mov eax, [ rcx ]; add rsp, 28h; jmp rest; and the handler
            code_t code{ .m_bytes = { 0x48, 0x83, 0xEC, 0x28 }, .m_prologue = 4, .m_stack = 0x28 };

            code.m_bytes.append_range( k_reads );

            plain( code.m_bytes, { 0x48, 0x83, 0xC4, 0x28 } );
            to( code.m_bytes, { 0xE9 }, k_rest - ( k_vm_code - k_text ) );

            code.m_scopes = { { 4, 6, k_always, static_cast< std::uint32_t >( code.m_bytes.size( ) ) } };

            put_handler( code.m_bytes, k_first );

            // lea r8, [ one ]; test edx, edx; je on; lea r8, [ two ]; on: jmp next; next: add eax, [ r8 ]; ret
            bytes_t rest{ };

            to( rest, { 0x4C, 0x8D, 0x05 }, k_filter - ( k_rest - k_text ) );
            plain( rest, { 0x85, 0xD2, 0x74, 0x07 } );
            to( rest, { 0x4C, 0x8D, 0x05 }, k_other_filter - ( k_rest - k_text ) );
            plain( rest, { 0xEB, 0x00, 0x41, 0x03, 0x00, 0xC3 } );

            auto file{ excepting( code ) };

            std::ranges::copy( rest, file.begin( ) + k_rest );
            put( file, k_rest_handler, std::uint8_t{ 0xC3 } );
            put( file, k_table + 36,
                 std::array{ k_rest, k_rest + static_cast< std::uint32_t >( rest.size( ) ), k_rest_handler_data } );
            put( file, k_rest_handler_data, std::uint32_t{ 0x09 } );
            put( file, k_rest_handler_data + 4, k_rest_handler );
            put( file, k_exception_directory + 4, std::uint32_t{ 48 } );

            const auto made{ made_native( file ) };

            expect_equal( "two paths in the VM: native", made.m_why, "" );
        }

        /// @brief the runs of the protected function of @p image where its read fails, with either answer of its filter
        [[nodiscard]] std::vector< devirt::judge::known_run_t > known_runs( const emulation::c_program& image ) {
            const std::array inputs{ failing_at( k_page, 0 ), failing_at( k_page, 1 ) };

            emulation::c_emulator_pool old_code{ image, 1, emulation::e_call_mode::record };

            return devirt::judge::watch_calls( image, old_code, k_function, inputs );
        }

        /// @brief how the function in @p other differs from the @p known runs of the one in @p image
        [[nodiscard]] std::string difference(
            const emulation::c_program&                      image,
            const emulation::c_program&                      other,
            const std::vector< devirt::judge::known_run_t >& known ) {
            emulation::c_emulator_pool new_code{ other, 1, emulation::e_call_mode::record_elsewhere };

            return devirt::judge::difference_in_calls( image, other, new_code, k_function, known );
        }

        void check_filters( ) {
            const auto image_of{ []( const std::uint32_t filter ) {
                return emulation::c_program::load( excepting( trying( k_reads, { filter } ) ) );
            } };

            const auto differs{ [ & ]( const std::uint32_t filter ) -> std::string {
                const auto one{ image_of( k_filter ) };
                const auto other{ image_of( filter ) };

                if ( !one || !other )
                    return "no program";

                const auto known{ known_runs( *one ) };

                return known.size( ) == 2 ? difference( *one, *other, known ) : "no runs";
            } };

            // the last on the same emulator, and nothing fails
            if ( const auto one{ image_of( k_filter ) } ) {
                const std::array inputs{ failing_at( k_page, 0 ), with_pointers( ) };

                emulation::c_emulator_pool old_code{ *one, 1, emulation::e_call_mode::record };

                const auto runs{ devirt::judge::watch_calls( *one, old_code, k_function, inputs ) };

                expect_true(
                    "no filter runs where nothing fails",
                    runs.size( ) == 2
                        && runs.front( ).m_seen.m_asked == std::vector{ c_rva{ k_filter } }
                        && runs.back( ).m_seen.m_asked.empty( ) );
            }

            if ( const auto two{
                     emulation::c_program::load( excepting( trying( k_reads, { k_filter, k_other_filter } ) ) ) } ) {
                const auto runs{ known_runs( *two ) };

                expect_true(
                    "the outer one is asked where the inner one does not catch",
                    runs.size( ) == 2
                        && runs.front( ).m_seen.m_asked == std::vector{ c_rva{ k_filter } }
                        && runs.back( ).m_seen.m_asked == std::vector{ c_rva{ k_filter }, c_rva{ k_other_filter } } );
            }

            expect_equal( "the same filter", differs( k_filter ), "" );
            expect_true( "another", differs( k_other_filter ).contains( "it asks others" ) );
            expect_true( "none", differs( k_always ).contains( "it asks others" ) );

            // one of the protector's has new code too
            const auto made{ made_native( excepting( trying( k_reads, { k_vm_filter } ) ) ) };

            expect_equal( "a virtual filter: native", made.m_why, "" );

            if ( !made.m_after || !made.m_catch )
                return;

            expect_true( "it is beside the new code", made.m_catch->m_filter.value( ) >= k_vm + k_section_size );
            expect_true(
                "with its address", made.m_rebuilt.m_filters
                                        == decltype( made.m_rebuilt.m_filters ){
                                            { { k_function, c_rva{ k_vm_filter } }, made.m_catch->m_filter } } );

            const std::array compared{
                devirt::compared_t{ .m_rva = k_function, .m_failing = known_runs( *made.m_image ) } };

            const auto left{ [ & ]( const decltype( made.m_rebuilt.m_filters )& filters ) {
                return devirt::compare( *made.m_image, *made.m_after, compared, filters, false );
            } };

            expect_true( "the file is right", left( made.m_rebuilt.m_filters ).empty( ) );
            expect_true( "a filter that is not in the list", !left( { } ).empty( ) );
        }

        /// @brief tables of scopes name what exceptions run, in the VM too
        void check_named( ) {
            auto code{ trying( k_reads, { k_vm_filter } ) };

            const auto goes_on{ code.m_scopes.front( ).back( ) };

            code.m_scopes.push_back( { 4, 6, k_other_filter, 0 } ); // a __finally

            const auto image{ *emulation::c_program::load( excepting( code ) ) };

            const auto* const listed{ image.pe( ).function_at( c_rva{ k_vm_code } ) };

            const auto named{ devirt::vmprotect::named_by_tables_of( image, *listed ) };

            for ( const auto at : { k_vm_filter, k_other_filter, k_vm_code + goes_on } )
                expect_true( std::format( "{:x} is named", at ), std::ranges::contains( named, c_rva{ at } ) );
        }

        /// @brief the second read of a number fails. for code that reads it only once this run says nothing
        void check_read_once( ) {
            const auto image_of{
                []( const code_t& code ) { return *emulation::c_program::load( excepting( code ) ); } };

            auto twice{ k_reads };
            auto input{ with_pointers( ) };

            twice.append_range( k_reads );
            input.m_given.m_fails = { .m_address = k_page, .m_same = 1 };

            const auto                 image{ image_of( trying( twice, { k_always } ) ) };
            emulation::c_emulator_pool old_code{ image, 1, emulation::e_call_mode::record };
            const auto known{ devirt::judge::watch_calls( image, old_code, k_function, { &input, 1 } ) };

            const auto once{ image_of( trying( k_reads, { k_always } ) ) };
            const auto by_filter{ image_of( trying( twice, { k_filter } ) ) };
            auto       first_only{ trying( twice, { k_always } ) };

            first_only.m_scopes.front( )[ 1 ] = 6; // the second read is there

            expect_true( "the second read fails", known.size( ) == 1 && known.front( ).m_seen.m_handled );
            expect_equal( "read once", difference( image, once, known ), "" );
            expect_equal( "read twice", difference( image, image, known ), "" );
            expect_true( "with another handler", !difference( image, by_filter, known ).empty( ) );
            expect_true( "with one for the first read", !difference( image, image_of( first_only ), known ).empty( ) );
        }

        /// @brief a loop with a __try round each of its reads: what lives through it is not in registers an exception
        ///        changes, nor below the stack
        void check_loop( ) {
            // int sum{ }, failed{ }; for ( int i{ }; i < edx; ++i ) __try { sum += *rcx[ i ]; } __except( 1 ) {
            // ++failed; } return sum * 100 + failed;
            const code_t loop{ .m_bytes    = { 0x89, 0x54, 0x24, 0x10, 0x48, 0x89, 0x4C, 0x24, 0x08, 0x48, 0x83, 0xEC,
                                               0x18, 0x4C, 0x8B, 0xD9, 0x45, 0x33, 0xC9, 0x44, 0x89, 0x4C, 0x24, 0x30,
                                               0x45, 0x33, 0xD2, 0x44, 0x89, 0x14, 0x24, 0x45, 0x33, 0xC0, 0x44, 0x89,
                                               0x44, 0x24, 0x38, 0x44, 0x3B, 0xC2, 0x7D, 0x34, 0x49, 0x63, 0xC0, 0x49,
                                               0x8B, 0x0C, 0xC3, 0x44, 0x03, 0x11, 0x44, 0x89, 0x14, 0x24, 0xEB, 0x1F,
                                               0x44, 0x8B, 0x4C, 0x24, 0x30, 0x41, 0xFF, 0xC1, 0x44, 0x89, 0x4C, 0x24,
                                               0x30, 0x8B, 0x54, 0x24, 0x28, 0x4C, 0x8B, 0x5C, 0x24, 0x20, 0x44, 0x8B,
                                               0x14, 0x24, 0x44, 0x8B, 0x44, 0x24, 0x38, 0x41, 0xFF, 0xC0, 0xEB, 0xC2,
                                               0x41, 0x6B, 0xC2, 0x64, 0x41, 0x03, 0xC1, 0x48, 0x83, 0xC4, 0x18, 0xC3 },
                               .m_prologue = 0x0D,
                               .m_stack    = 0x18,
                               .m_scopes   = { { 0x2C, 0x3C, k_always, 0x3C } } };

            const auto made{ made_native( excepting( loop ) ) };

            expect_equal( "a loop: native", made.m_why, "" );

            constexpr std::uint32_t k_numbers{ 3 };

            const auto number_at{ []( const std::uint32_t k ) { return k_page + 0x100U + std::uint64_t{ k } * 0x10; } };

            auto input{ with_pointers( ) };

            input.m_given.m_arguments = { k_page.value( ), k_numbers, 0, 0 };

            for ( std::uint32_t k{ }; k < k_numbers; ++k ) {
                put( input.m_given.m_scratch, k * sizeof( std::uint64_t ), number_at( k ).value( ) );
                put( input.m_given.m_scratch, number_at( k ) - k_page, k + 1 );
            }

            for ( std::uint32_t k{ }; made.m_after && k < k_numbers; ++k ) {
                input.m_given.m_fails = { .m_address = number_at( k ) };

                expect_true(
                    std::format( "number {} is not there", k ),
                    static_cast< std::uint32_t >( run( *made.m_after, input ).m_rax ) == ( 6 - ( k + 1 ) ) * 100 + 1 );
            }

            input.m_given.m_fails.reset( );

            expect_true( "all are", made.m_after && run( *made.m_after, input ).m_rax == 600 );
        }

    } // namespace

    static int run( ) {
        check_as_it_is( );
        check_native( );
        check_two_failing( );
        check_frame_filters( );
        check_changed_by_filter( );
        check_shared_handlers( );
        check_filter_behind( );
        check_paths_in_the_vm( );
        check_filters( );
        check_named( );
        check_read_once( );
        check_loop( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
