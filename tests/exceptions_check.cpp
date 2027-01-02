#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/x64/decoder.hpp"
#include "binary/pe/call_sites.hpp"
#include "binary/pe/cxx_function.hpp"
#include "binary/pe/frame.hpp"
#include "binary/windows/pe.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "cxx_tables.hpp"
#include "devirt/code_search.hpp"
#include "devirt/judge/failing.hpp"
#include "devirt/judge/throws.hpp"
#include "devirt/program.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    namespace {

        using binary::pe::c_call_sites;
        using binary::pe::e_passing;

        constexpr std::uint32_t k_size{ 0x100 }; ///< of the function a table is of

        void check_tables( ) {
            const auto read{ []( const bytes_t& table ) { return c_call_sites::read( table, k_size ); } };
            const auto is_sound{ []( const std::optional< c_call_sites >& sites, const bool wanted ) {
                return sites && sites->is_sound( ) == wanted;
            } };

            // the calls of [ 10h, 15h ) and [ 90h, 0A0h ), the second with a landing place
            const bytes_t in_bits{ 0xFF, 0xFF, 0x01, 0x0A, 0x10, 0x05, 0, 0, 0x90, 0x01, 0x10, 0xC0, 0x01, 0 };

            bytes_t in_words{ 0xFF, 0xFF, 0x03, 0x1A };

            for ( const auto& [ begin, size, landing ] :
                  { std::array{ 0x10U, 0x05U, 0U }, std::array{ 0x90U, 0x10U, 0xC0U } } ) {
                for ( const auto number : { begin, size, landing } ) {
                    in_words.resize( in_words.size( ) + 4 );

                    put( in_words, in_words.size( ) - 4, number );
                }

                in_words.push_back( 0 );
            }

            for ( const auto& [ name, table ] :
                  { std::pair{ "in bits", in_bits }, std::pair{ "in words", in_words } } ) {
                const auto sites{ read( table ) };

                expect_true( std::format( "{}: read", name ), sites && sites->is_sound( ) );

                if ( !sites )
                    continue;

                // a call is before what it returns to
                for ( const auto& [ distance, want ] :
                      { std::pair{ 0x10U, e_passing::ends }, std::pair{ 0x11U, e_passing::passes },
                        std::pair{ 0x15U, e_passing::passes }, std::pair{ 0x16U, e_passing::ends },
                        std::pair{ 0x90U, e_passing::ends }, std::pair{ 0xA0U, e_passing::lands },
                        std::pair{ 0xA1U, e_passing::ends } } )
                    expect_true( std::format( "{}: {:#x}", name, distance ), sites->after( distance ) == want );
            }

            // with a table of types behind
            auto typed{ in_bits };

            typed[ 1 ] = 0x9B;

            typed.insert( typed.begin( ) + 2, 0x20 );

            expect_true( "with types", is_sound( read( typed ), true ) );

            const auto none{ read( { 0xFF, 0xFF, 0x01, 0x00 } ) };

            expect_true( "no calls", none && none->is_sound( ) && none->after( 0x10 ) == e_passing::ends );

            const std::vector< std::pair< std::string, bytes_t > > unsound{
                { "a call past the end", { 0xFF, 0xFF, 0x01, 0x05, 0xF0, 0x01, 0x11, 0, 0 } },
                { "a landing past the end", { 0xFF, 0xFF, 0x01, 0x05, 0x10, 0x05, 0x80, 0x02, 0 } },
                { "out of order", { 0xFF, 0xFF, 0x01, 0x08, 0x20, 0x05, 0, 0, 0x10, 0x05, 0, 0 } },
                { "cut off", { 0xFF, 0xFF, 0x01, 0x08, 0x10, 0x05, 0, 0 } },
                { "of no whole calls", { 0xFF, 0xFF, 0x01, 0x06, 0x10, 0x05, 0, 0, 0x20, 0x05, 0, 0 } },
            };

            for ( const auto& [ name, table ] : unsound )
                expect_true( name, is_sound( read( table ), false ) );

            const std::vector< std::pair< std::string, bytes_t > > others{
                { "landings counted from elsewhere", { 0x00, 0xFF, 0x01, 0x00 } },
                { "numbers of another kind", { 0xFF, 0xFF, 0x02, 0x00 } },
                { "nothing", { } },
            };

            for ( const auto& [ name, table ] : others )
                expect_true( name, !read( table ) );
        }

        constexpr std::uint32_t k_unwind{ k_table + 0x120 };
        constexpr std::uint32_t k_vm_unwind{ k_table + 0x140 };
        constexpr std::uint32_t k_vm_size{ 0x20 };

        /// the entry of the exception table in the headers
        constexpr std::size_t k_exception_directory{
            0x80
            + offsetof( binary::windows::pe_nt_headers64_t, m_optional.m_directories )
            + ( 3 * sizeof( std::uint64_t ) ) };

        /// where the call in the protector's code returns to, from the start of that
        constexpr std::uint32_t k_after_call{ 10 };

        /// @brief a function that jumps into the section of the protector and calls MulDiv there. both are in the
        ///        exception table, the function with a table of its calls
        /// @param table that of the code in the other section. without one it has no handler
        [[nodiscard]] bytes_t throwing( const bytes_t& table ) {
            bytes_t text{ };

            to( text, { 0xE9 }, k_vm_code );

            text.resize( 0x20, 0xCC );

            auto file{ called( text ) };

            // sub rsp, 28h; call [ MulDiv ]; add rsp, 28h; ret
            bytes_t code{ 0x48, 0x83, 0xEC, 0x28, 0xFF, 0x15, 0, 0, 0, 0, 0x48, 0x83, 0xC4, 0x28, 0xC3 };

            put( code, 6, k_slots - ( k_vm_code + k_after_call ) );

            std::ranges::copy( code, file.begin( ) + k_vm_code );

            const auto listed{ [ &file ](
                                   const std::uint32_t index, const std::uint32_t begin, const std::uint32_t size,
                                   const std::uint32_t unwind ) {
                put( file, k_table + ( 12 * index ), begin );
                put( file, k_table + ( 12 * index ) + 4, begin + size );
                put( file, k_table + ( 12 * index ) + 8, unwind );
            } };

            listed( 0, k_text, 0x20, k_unwind );
            listed( 1, k_other_function, 1, k_table + 0x100 );
            listed( 2, k_vm_code, k_vm_size, k_vm_unwind );
            put( file, k_exception_directory + 4, std::uint32_t{ 36 } );

            const auto handled{ [ &file ]( const std::uint32_t at, const bytes_t& by ) {
                // sub rsp, 28h in the first four bytes
                const bytes_t head{ static_cast< std::uint8_t >( by.empty( ) ? 0x01 : 0x19 ), 4, 1, 0, 4, 0x42, 0, 0 };

                std::ranges::copy( head, file.begin( ) + at );

                if ( by.empty( ) )
                    return;

                put( file, at + 8, k_other_function );
                std::ranges::copy( by, file.begin( ) + at + 12 );
            } };

            handled( k_unwind, { 0xFF, 0xFF, 0x01, 0x04, 0x00, 0x05, 0x10, 0x00 } );
            handled( k_vm_unwind, table );

            return file;
        }

        struct outcome_t {
            std::string                            m_why{ };     ///< empty: native
            std::optional< binary::pe::handler_t > m_handler{ }; ///< of the new code
            std::optional< emulation::c_program >  m_after{ };
            devirt::judge::reach_t                 m_reach{ };
        };

        [[nodiscard]] outcome_t made_native( const bytes_t& bytes ) {
            const auto file{ *binary::pe::c_file::parse( bytes ) };
            made_t     made{ .m_file = bytes, .m_image = *emulation::c_program::load( file ) };

            emulation::c_emulator            explorer{ *made.m_image };
            emulation::c_emulator_pool       oracles{ *made.m_image, 2, emulation::e_call_mode::oracle };
            devirt::vmprotect::vm_function_t function{ };
            diagnostics::c_journal           log{ };

            function.m_head_rva = k_function;
            function.m_args     = { 0x105, 0x307, 0x509, 0x70B };

            const auto code{ devirt::code_of( file, *made.m_image, explorer, oracles, { }, function, log ) };

            if ( !code )
                return { .m_why = code.error( ).m_why };

            outcome_t out{ .m_after = rebuilt( made, code->m_replacement ), .m_reach = code->m_reach };

            // the entries of the new code are the last, the first of them its own
            if ( const auto own{ code->m_replacement.m_code.m_unwind.size( ) }; out.m_after && own != 0 ) {
                const auto functions{ out.m_after->functions( ) };

                out.m_handler = out.m_after->handler_of( functions[ functions.size( ) - own ].m_begin );
            }

            return out;
        }

        /// @brief a landing place is for what the language throws: the handler that goes by calls lets others pass
        void check_passing_places( ) {
            using binary::e_exception;

            const auto at{ [ & ]( const std::uint8_t lands, const e_exception what ) {
                const auto image{
                    emulation::c_program::load( throwing( { 0xFF, 0xFF, 0x01, 0x04, 0x04, 0x06, lands, 0 } ) ) };

                return image ? devirt::vmprotect::passage_at(
                                   *image, image->address_of( binary::c_rva{ k_vm_code + k_after_call } ), what )
                             : std::nullopt;
            } };

            expect_true( "it passes a call", at( 0, e_exception::thrown ) == binary::passage_t{ } );
            expect_true( "it lands", !at( 0x10, e_exception::thrown ) );
            expect_true( "one of an instruction does not", at( 0x10, e_exception::raised ) == binary::passage_t{ } );
        }

        /// @brief why a function stays virtual of which nobody can tell where an exception goes
        constexpr auto k_goes_anywhere{
            "it handles exceptions itself, and by its blocks: what it does with an exception is not known" };

        void check_passing( ) {
            // what the protector writes: the first bytes of a table, and then its code
            const auto broken{
                made_native( throwing( { 0xFF, 0xFF, 0x01, 0x34, 0x9D, 0x48, 0x8D, 0x64, 0x24, 0x28 } ) ) };

            expect_equal( "a table that leads nowhere: native", broken.m_why, "" );
            expect_true( "an exception finds a handler", broken.m_handler.has_value( ) );

            if ( broken.m_handler && broken.m_after ) {
                expect_true(
                    "the one the function has", broken.m_handler->m_code == binary::c_rva{ k_other_function } );
                expect_true(
                    "for which no call is described",
                    std::ranges::equal(
                        broken.m_after->mapped( ).subspan(
                            broken.m_handler->m_data.value( ), binary::pe::k_no_call_sites.size( ) ),
                        binary::pe::k_no_call_sites ) );
            }

            // what comes next may read as a call that passes it on
            const auto alike{
                made_native( throwing( { 0xFF, 0xFF, 0x01, 0x34, 0x04, 0x06, 0, 0, 0xFF, 0x7F, 0, 0 } ) ) };

            expect_equal( "a table that begins well: native", alike.m_why, "" );
            expect_true( "an exception finds a handler there too", alike.m_handler.has_value( ) );

            // of a function with types to catch the four bytes end before that
            const auto cut{ made_native( throwing( { 0xFF, 0x9B, 0xAC, 0x02, 0xE8, 0x21, 0x45, 0 } ) ) };

            expect_equal( "a table cut short: native", cut.m_why, "" );
            expect_true( "an exception finds a handler there as well", cut.m_handler.has_value( ) );

            for ( const auto& [ name, table ] : { std::pair{ "no handler there", bytes_t{ } },
                                                  std::pair{ "a call nothing is done after",
                                                             bytes_t{ 0xFF, 0xFF, 0x01, 0x04, 0x04, 0x06, 0, 0 } } } ) {
                const auto passed{ made_native( throwing( table ) ) };

                expect_equal( std::format( "{}: native", name ), passed.m_why, "" );
                expect_true( std::format( "{}: an exception passes", name ), !passed.m_handler );
            }

            for ( const auto& [ name, table ] :
                  { std::pair{ "a landing place", bytes_t{ 0xFF, 0xFF, 0x01, 0x04, 0x04, 0x06, 0x10, 0 } },
                    std::pair{ "a table with types of another kind", bytes_t{ 0xFF, 0x00, 0x02, 0xE8 } },
                    std::pair{ "a table of another kind", bytes_t{ 0x00, 0xFF, 0x01, 0x00 } } } )
                expect_equal( name, made_native( throwing( table ) ).m_why, k_goes_anywhere );
        }

        /// @brief calls that are not alike, or that nothing is listed of
        void check_calls( ) {
            const auto image{ emulation::c_program::load( throwing( { 0xFF, 0xFF, 0x01, 0x04, 0x04, 0x06, 0, 0 } ) ) };

            if ( !image )
                return;

            const auto after{ [ & ]( const std::vector< std::uint32_t >& places ) {
                return devirt::vmprotect::after_calls(
                    *image, places | std::views::transform( [ & ]( const std::uint32_t at ) {
                                return image->address_of( binary::c_rva{ at } );
                            } ) | std::ranges::to< std::set >( ) );
            } };

            expect_true( "no calls", after( { } ) == e_passing::passes );
            expect_true( "one the table has", after( { k_vm_code + k_after_call } ) == e_passing::passes );
            expect_true( "one it has not", after( { k_vm_code + k_after_call + 1 } ) == e_passing::ends );
            expect_true( "both", !after( { k_vm_code + k_after_call, k_vm_code + k_after_call + 1 } ) );
            expect_true( "one in no function", !after( { k_vm_code + 0x100 } ) );
        }

        /// @brief why the function of @p file is not recovered from its blocks, empty if it is
        /// @param by_callees called functions are known as such, and are not a part of it
        [[nodiscard]] std::string not_lifted( const bytes_t& file, const bool by_callees = true ) {
            const auto             image{ emulation::c_program::load( file ) };
            diagnostics::c_journal log{ };

            if ( !image )
                return image.error( );

            devirt::vmprotect::c_callees callees{ *image };

            const auto lifted{
                devirt::recovery::blocks::lift( *image, k_function, by_callees ? &callees : nullptr, log ) };

            return lifted ? std::string{ } : lifted.error( ).m_why;
        }

        constexpr std::uint32_t k_part{ k_text + 0x200 };
        constexpr std::uint32_t k_neighbour{ k_text + 0x100 };

        /// @brief a function run through as a part of the one that calls it: its handler would be lost. where the
        ///        protector took the code of the caller away both are pieces of its own
        void check_parts( ) {
            const auto why{ []( const bytes_t& table, const bool is_lost = false ) {
                constexpr std::uint32_t k_own_unwind{ k_table + 0x700 };

                bytes_t code( is_lost ? 1 : 0, 0x90 );

                plain( code, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h

                to( code, { 0xE8 }, k_part );
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

                auto file{ throwing( table ) };

                std::ranges::copy( code, file.begin( ) + k_text );
                std::ranges::copy( bytes_t{ 0x8D, 0x41, 0x01, 0xC3 }, file.begin( ) + k_part ); // return ecx + 1

                // it is listed in place of the protector's code
                put( file, k_table + 24, k_part );
                put( file, k_table + 28, k_part + 4 );

                // the caller, with that prologue and no handler
                put( file, k_table + 8, k_own_unwind );
                std::ranges::copy( bytes_t{ 0x01, 0x04, 0x01, 0x00, 0x04, 0x42 }, file.begin( ) + k_own_unwind );

                return not_lifted( file, false );
            } };

            expect_equal( "a part without a handler", why( { } ), "" );
            expect_true( "a part with one", why( { 0xFF, 0xFF, 0x01, 0x00 } ).contains( "handles exceptions" ) );
            expect_equal( "both are pieces of the VM's", why( { 0xFF, 0xFF, 0x01, 0x00 }, true ), "" );
        }

        constexpr std::uint32_t k_handler_data{ k_table + 0x300 }; ///< the tables of the function
        constexpr std::uint32_t k_vm_handler_data{ k_table + 0x400 };
        constexpr std::uint32_t k_flags{ 36 };      ///< in the table of the third version
        constexpr std::uint32_t k_of_a_throw{ 1 };  ///< destructors are run for no other exception
        constexpr std::uint32_t k_nothing_out{ 4 }; ///< noexcept
        constexpr std::uint32_t k_noexcept{ k_of_a_throw | k_nothing_out };

        /// @brief a function with a call in the protector's code, and @p destructor for an exception that comes out of
        ///        it. both are listed with MSVC's handler, by its fourth version or the third
        [[nodiscard]] bytes_t destroying( const bytes_t& destructor, const bool by_fourth = false ) {
            const auto rva{ []( const std::uint32_t at ) {
                bytes_t out( sizeof( at ) );

                put( out, 0, at );

                return out;
            } };

            auto file{ throwing( rva( k_vm_handler_data ) ) };

            std::ranges::copy( rva( k_handler_data ), file.begin( ) + k_unwind + 12 );
            std::ranges::copy( destructor, file.begin( ) + k_part );

            for ( const auto& [ at, begin, call ] : { std::array{ k_handler_data, k_text, 5U },
                                                      std::array{ k_vm_handler_data, k_vm_code, k_after_call } } ) {
                if ( !by_fourth ) {
                    put_tables(
                        file, at,
                        { .m_states = { { k_no_state, k_part } },
                          .m_places = { { begin, k_no_state },
                                        { begin + call, 0 },
                                        { begin + call + 1, k_no_state } } } );

                    continue;
                }

                // one state: before it there is none, given the frame; and where it is
                bytes_t states{ 0x02, 0x0E };

                states.append_range( rva( k_part ) );

                put( file, at, std::uint8_t{ 0x28 } );
                put( file, at + 1, at + 0x20 );
                put( file, at + 5, at + 0x40 );
                std::ranges::copy( states, file.begin( ) + at + 0x20 );
                std::ranges::copy(
                    bytes_t{ 0x06, 0, 0, static_cast< std::uint8_t >( call << 1U ), 0x02, 0x02, 0 },
                    file.begin( ) + at + 0x40 );
            }

            return file;
        }

        /// @brief what the calls of the function at @p begin of @p image return to
        [[nodiscard]] std::vector< binary::c_rva > calls_in(
            const emulation::c_program& image, const binary::c_rva begin ) {
            std::vector< binary::c_rva > out{ };

            for ( const auto& f : image.functions( ) )
                for ( auto at{ f.m_begin }; f.m_begin == begin && at < f.m_end; ) {
                    const auto i{ arch::x64::decode( image.mapped( ).subspan( at.value( ) ) ) };

                    if ( !i )
                        break;

                    at += i->m_length;

                    if ( i->m_flow == arch::x64::e_control_flow::call )
                        out.push_back( at );
                }

            return out;
        }

        /// @brief whether one of the first instructions at @p code of @p image names @p what by its distance
        [[nodiscard]] bool refers_to(
            const emulation::c_program& image, const binary::c_rva code, const binary::c_rva what ) {
            constexpr std::uint32_t k_looked_at{ 0x40 };

            return std::ranges::any_of( std::views::iota( 0U, k_looked_at ), [ & ]( const std::uint32_t k ) {
                const auto field{ code + k };
                const auto distance{ image.read< std::uint32_t >( field ) };

                return distance && field + 4U + *distance == what;
            } );
        }

        /// @brief whether the function at @p begin of @p image aligns its stack to more than it is given
        [[nodiscard]] bool aligns_its_stack( const emulation::c_program& image, const binary::c_rva begin ) {
            constexpr std::size_t k_looked_at{ 16 };

            auto at{ begin };

            for ( std::size_t n{ }; n < k_looked_at; ++n ) {
                const auto i{ arch::x64::decode( image.mapped( ).subspan( at.value( ) ) ) };

                if ( !i || i->m_flow != arch::x64::e_control_flow::none )
                    return false;

                if ( i->m_mnemonic == arch::x64::e_mnemonic::bit_and && i->m_writes.m_registers.has_gpr( arch::k_rsp ) )
                    return true;

                at += i->m_length;
            }

            return false;
        }

        // lea rcx, [ rdx + 20h ]; ret
        const bytes_t k_of_a_local{ 0x48, 0x8D, 0x4A, 0x20, 0xC3 };

        constexpr std::uint8_t k_mov{ 0x89 };
        constexpr std::uint8_t k_add{ 0x01 };

        /// @brief @p code of a destructor that uses a register: @p how [ image + k_data ] with the operand @p modrm;
        ///        ret
        [[nodiscard]] bytes_t shown( bytes_t code, const std::uint8_t modrm, const std::uint8_t how = k_mov ) {
            code.append_range( bytes_t{ 0x48, how, modrm, 0, 0, 0, 0 } );

            put( code, code.size( ) - 4, k_data - ( k_part + static_cast< std::uint32_t >( code.size( ) ) ) );

            code.push_back( 0xC3 );

            return code;
        }

        constexpr std::uint8_t k_rax_there{ 0x05 };
        constexpr std::uint8_t k_rcx_there{ 0x0D };

        /// @brief lea rcx, [ rdx + 20h ]; mov [ image + k_data ], rcx; ret
        [[nodiscard]] bytes_t destructor_that_writes( ) {
            return shown( { 0x48, 0x8D, 0x4A, 0x20 }, k_rcx_there );
        }

        /// @brief @p file, whose function first writes six bytes of its return address again, as they are
        [[nodiscard]] bytes_t with_return_written( bytes_t file ) {
            // mov rax, [ rsp - 2 ]; mov [ rsp - 2 ], rax
            bytes_t code{ 0x48, 0x8B, 0x44, 0x24, 0xFE, 0x48, 0x89, 0x44, 0x24, 0xFE };

            to( code, { 0xE9 }, k_vm_code );
            std::ranges::copy( code, file.begin( ) + k_text );

            return file;
        }

        /// @brief a function that reads memory in the VM, behind its call. for an exception there the VM keeps @p place
        /// @param neighbour the code of another function, at k_neighbour
        [[nodiscard]] bytes_t reading_at( const std::uint32_t place, const bytes_t& neighbour ) {
            constexpr std::uint32_t k_machine{ k_vm_code + 0x100 };
            constexpr std::uint32_t k_of_machine{ k_vm_code + 0x180 }; ///< the protector's handler
            constexpr std::uint32_t k_machine_unwind{ k_table + 0x160 };
            constexpr std::uint32_t k_no_unwind{ k_table + 0x100 };

            auto file{ destroying( destructor_that_writes( ) ) };

            // also for an exception that an instruction raises
            for ( const auto tables : { k_handler_data, k_vm_handler_data } )
                put( file, tables + k_flags, std::uint32_t{ } );

            bytes_t on( k_after_call, 0 );

            to( on, { 0xE9 }, k_machine - ( k_vm_code - k_text ) );
            std::ranges::copy(
                on | std::views::drop( k_after_call ), file.begin( ) + k_vm_code + std::ptrdiff_t{ k_after_call } );

            bytes_t    machine{ };
            const auto names{
                [ &machine ]( const std::initializer_list< std::uint8_t > instruction, const std::uint32_t rva ) {
                    machine.append_range( instruction );
                    machine.append_range( bytes_t( 4 ) );

                    put( machine, machine.size( ) - 4,
                         rva - ( k_machine + static_cast< std::uint32_t >( machine.size( ) ) ) );
                } };

            plain( machine, { 0x48, 0x83, 0xEC, 0x40 } );                                     // sub rsp, 40h
            names( { 0x48, 0x8D, 0x05 }, place );                                             // lea rax, [ place ]
            plain( machine, { 0x48, 0x89, 0x44, 0x24, 0x10, 0x48, 0x8D, 0x44, 0x24, 0x40 } ); // mov [ rsp + 10h ], rax;
                                                                                              // lea rax, [ rsp + 40h ]
            plain( machine, { 0x48, 0x89, 0x44, 0x24, 0x18 } );                               // mov [ rsp + 18h ], rax
            names( { 0x48, 0x8B, 0x05 }, k_pointer );                                         // mov rax, [ pointer ]
            plain( machine, { 0x8B, 0x00, 0x48, 0x83, 0xC4, 0x68, 0xC3 } ); // mov eax, [ rax ]; add rsp, 68h; ret

            std::ranges::copy( machine, file.begin( ) + k_machine );
            std::ranges::copy( neighbour, file.begin( ) + k_neighbour );

            // mov rax, [ rdx + 10h ]; mov rcx, [ rdx + 18h ]; mov [ rcx - 8 ], rax; mov eax, 1; ret
            std::ranges::copy(
                bytes_t{ 0x48, 0x8B, 0x42, 0x10, 0x48, 0x8B, 0x4A, 0x18, 0x48, 0x89, 0x41, 0xF8, 0xB8, 0x01, 0x00, 0x00,
                         0x00, 0xC3 },
                file.begin( ) + k_of_machine );

            // that frame, and the handler
            std::ranges::copy( bytes_t{ 0x09, 4, 1, 0, 4, 0x72, 0, 0 }, file.begin( ) + k_machine_unwind );
            put( file, k_machine_unwind + 8, k_of_machine );

            for ( auto        at{ k_table };
                  const auto& entry : { std::array{ k_text, k_text + 0x20, k_unwind },
                                        std::array{ k_neighbour, k_neighbour + 5, k_no_unwind },
                                        std::array{ k_other_function, k_other_function + 1, k_no_unwind },
                                        std::array{ k_vm_code, k_vm_code + k_vm_size, k_vm_unwind },
                                        std::array{ k_machine, k_machine + 0x40, k_machine_unwind } } ) {
                put( file, at, entry );

                at += sizeof( entry );
            }

            put( file, k_exception_directory + 4, std::uint32_t{ 60 } );

            return file;
        }

        /// @brief behind a call the VM says that it is in another function. if that one is virtual too, the call does
        ///        not return
        void check_in_another( ) {
            bytes_t virtual_one{ };

            to( virtual_one, { 0xE9 }, k_vm_code - ( k_neighbour - k_text ) );

            const bytes_t returns{ 0xC3 };

            expect_equal( "in its own code", not_lifted( reading_at( k_text + 5, returns ) ), "" );
            expect_equal( "in that of a virtual one", not_lifted( reading_at( k_neighbour + 3, virtual_one ) ), "" );
            expect_true(
                "in that of one that is not",
                not_lifted( reading_at( k_neighbour + 3, returns ) ).contains( "it is not known where it is" ) );
        }

        /// @brief the new code does what the destructor does, for an exception out of the same call
        void check_destroying( ) {
            expect_equal(
                "a return address written in pieces: native",
                made_native( with_return_written( destroying( destructor_that_writes( ) ) ) ).m_why, "" );

            for ( const auto by_fourth : { false, true } ) {
                const auto* const name{ by_fourth ? "fourth" : "third" };

                const auto made{ made_native( destroying( destructor_that_writes( ), by_fourth ) ) };

                expect_equal( std::format( "{}: native", name ), made.m_why, "" );
                expect_true( std::format( "{}: with a handler", name ), made.m_handler.has_value( ) );

                if ( !made.m_handler || !made.m_after )
                    continue;

                expect_true(
                    std::format( "{}: the program's", name ),
                    made.m_handler->m_code == binary::c_rva{ k_other_function } );
                expect_true(
                    std::format( "{}: its frame is found again after an exception", name ),
                    !aligns_its_stack( *made.m_after, made.m_handler->m_function.m_begin ) );

                const auto cxx{ binary::pe::c_cxx_function::read( made.m_after->pe( ), *made.m_handler ) };

                expect_true(
                    std::format( "{}: described in its version", name ),
                    cxx && ( cxx->version( ) == binary::pe::c_cxx_function::e_version::fourth ) == by_fourth );

                if ( !cxx )
                    continue;

                std::size_t destroyed{ };

                for ( const auto& call : calls_in( *made.m_after, made.m_handler->m_function.m_begin ) )
                    for ( const auto& [ destructor, block, catches, depth ] : cxx->steps_after( call ) ) {
                        ++destroyed;

                        expect_true(
                            std::format( "{}: which does what the destructor does", name ),
                            refers_to( *made.m_after, destructor.m_code, binary::c_rva{ k_data } )
                                && !refers_to( *made.m_after, destructor.m_code, binary::c_rva{ k_part } ) );
                    }

                expect_true( std::format( "{}: one is run", name ), destroyed == 1 );
            }
        }

        /// @brief a function of the program that an exception runs is a call of it, which can be followed to its end
        void check_followed( ) {
            constexpr std::size_t k_table_of_states{ 0x20 };

            auto file{ destroying( { 0x8B, 0x01, 0xC3 }, true ) }; // mov eax, [ rcx ]; ret

            // the state destroys what is 20h bytes up in the frame, by that function itself
            for ( const auto at : { k_handler_data, k_vm_handler_data } ) {
                put( file, at + k_table_of_states + 1, std::uint8_t{ 0x0A } );
                put( file, at + k_table_of_states + 6, std::uint8_t{ 0x40 } );
            }

            const auto image{ emulation::c_program::load( file ) };

            expect_equal( "the program loads", image ? "" : image.error( ), "" );

            if ( !image )
                return;

            emulation::c_emulator              emulator{ *image, emulation::e_call_mode::record };
            devirt::vmprotect::c_callees       callees{ *image };
            const auto                         own{ devirt::recovery::own_calls_of( callees ) };
            std::vector< std::uint8_t >        scratch{ };
            const devirt::recovery::scenario_t given{ .m_throws = emulation::throw_t{ } };

            const auto whole{ devirt::recovery::run_with( emulator, own, k_function, given, 1000, scratch ) };

            expect_true( "the call that throws, and the destructor", whole.m_result.m_outside.size( ) == 2 );
            expect_true( "then the exception leaves", whole.m_fault.m_trap == arch::e_trap::thrown );

            emulator.follow_own_call( 1 );

            const auto  one{ devirt::recovery::run_with( emulator, own, k_function, given, 1000, scratch ) };
            const auto& steps{ one.m_result.m_steps };

            expect_true( "followed: it comes back", one.m_fault.m_trap == arch::e_trap::cut );

            std::optional< binary::c_rva > last{ };

            for ( std::size_t n{ }; n < steps.size( ); ++n )
                if ( const auto at{ image->rva_of( steps.address( n ) ) } )
                    last = at;

            expect_true( "its ret is the last thing the program does", last == binary::c_rva{ k_part + 2 } );
        }

        struct thrown_t {
            emulation::c_emulator::partial_t m_run{ };
            binary::c_address                m_written{ }; ///< by the last destructor: what it was given

            /// of each call: where the functions it was made in go on
            std::vector< std::vector< emulation::c_emulator::caller_t > > m_callers{ };
        };

        /// @brief the function of @p file run with an exception out of its call, whose first word is @p word and that
        ///        the handler with number @p handler catches. call @p no_return, counted from 1, never comes back
        [[nodiscard]] thrown_t thrown_in(
            const emulation::c_program& image,
            const std::uint32_t         word,
            const std::size_t           handler,
            const std::size_t           no_return = 0,
            const std::uint64_t         fifth     = 0 ) {
            emulation::c_emulator        emulator{ image, emulation::e_call_mode::oracle };
            devirt::vmprotect::c_callees callees{ image };
            devirt::recovery::scenario_t given{ .m_arguments = { 3, 7, 0, 0, fifth },
                                                .m_throws    = { { 0, handler, 0 } } };
            bytes_t                      scratch{ };
            thrown_t                     out{ };

            given.m_no_return.m_call = no_return;
            given.m_scratch.resize( emulation::c_emulator::k_scratch_size );
            given.m_throws->m_object = emulation::c_emulator::k_scratch.value( );

            put( given.m_scratch, 0, word );

            emulator.set_watch(
                [ & ]( const emulation::outside_call_t& ) { out.m_callers.push_back( emulator.callers( ) ); } );

            out.m_run = devirt::recovery::run_with(
                emulator, devirt::recovery::own_calls_of( callees ), k_function, given, 1'000'000, scratch );

            out.m_written = binary::c_address{
                emulator.read( image.address_of( binary::c_rva{ k_data } ), 8 ).value_or( 0 ) };

            return out;
        }

        constexpr std::uint32_t k_destroys{ k_text + 0x240 }; ///< a function of the program: mov eax, [ rcx ]; ret

        /// @brief a function that has @p local on its stack and @p passed below, where a function it calls has the home
        ///        of an argument, when an exception comes out of its call. that runs @p destructor
        [[nodiscard]] bytes_t leaving(
            const bytes_t& destructor, const std::uint32_t local, const std::uint32_t passed ) {
            auto file{ destroying( destructor ) };

            // mov dword [ rsp - 8 ], local; mov dword [ rsp - 28h ], passed; jmp to the protector's code
            bytes_t text{ 0xC7, 0x44, 0x24, 0xF8, 0, 0, 0, 0, 0xC7, 0x44, 0x24, 0xD8, 0, 0, 0, 0 };

            put( text, 4, local );
            put( text, 12, passed );
            to( text, { 0xE9 }, k_vm_code );

            std::ranges::copy( text, file.begin( ) + k_text );
            std::ranges::copy( bytes_t{ 0x8B, 0x01, 0xC3 }, file.begin( ) + k_destroys );
            std::ranges::fill_n(
                file.begin( ) + k_part + static_cast< std::ptrdiff_t >( destructor.size( ) ), 0x10, 0xCC );

            return file;
        }

        /// @brief lea rcx, [ rdx + 20h ], and on to that function: by a jump, or by a call with a frame of its own
        [[nodiscard]] bytes_t goes_on_to_another( const bool by_call ) {
            bytes_t code{ };

            if ( by_call )
                plain( code, { 0x48, 0x83, 0xEC, 0x28 } ); // sub rsp, 28h

            plain( code, { 0x48, 0x8D, 0x4A, 0x20 } );

            const auto next{ k_part + static_cast< std::uint32_t >( code.size( ) ) + 5U };

            code.push_back( by_call ? 0xE8 : 0xE9 );
            code.resize( code.size( ) + 4 );

            put( code, code.size( ) - 4, k_destroys - next );

            if ( by_call )
                plain( code, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

            return code;
        }

        /// @brief a destructor with ways of its own, by what the function has on its stack, is so in the new code too
        void check_paths_of_steps( ) {
            struct case_t {
                std::string   m_name{ };
                bytes_t       m_code{ };
                std::uint32_t m_local{ };
                std::uint64_t m_added{ }; ///< to what is in memory, once the exception has left
            };

            // test byte [ rdx + 20h ], 1; je + 0Ah; mov eax, [ rdx + 20h ], added
            const auto on_one_path{
                shown( { 0xF6, 0x42, 0x20, 0x01, 0x74, 0x0A, 0x8B, 0x42, 0x20 }, k_rax_there, k_add ) };

            // mov eax, [ rdx + 20h ]; again: add [ image + k_data ], rax; sub eax, 1; jne again; ret
            bytes_t round{ 0x8B, 0x42, 0x20, 0x48, k_add, k_rax_there, 0, 0, 0, 0, 0x83, 0xE8, 0x01, 0x75, 0xF4, 0xC3 };

            put( round, 6, k_data - ( k_part + 10 ) );

            for ( const auto& [ name, code, local, added ] : std::vector< case_t >{
                      { "a flag that is set", on_one_path, 5, 5 },
                      { "one that is not", on_one_path, 4, 0 },
                      { "one time round", round, 1, 1 },
                      { "five times", round, 5, 15 },
                  } ) {
                const auto file{ leaving( code, local, 0 ) };
                const auto made{ made_native( file ) };
                const auto before{ emulation::c_program::load( file ) };

                expect_equal( name, made.m_why, "" );

                if ( !before || !made.m_after )
                    continue;

                const auto was{ before->read< std::uint64_t >( binary::c_rva{ k_data } ).value_or( 0 ) };

                for ( const auto& [ when, image ] :
                      { std::pair{ "before", &*before }, std::pair{ "after", &*made.m_after } } )
                    expect_equal(
                        std::format( "{}, {}", name, when ),
                        std::to_string( thrown_in( *image, 0, 0 ).m_written.value( ) - was ), std::to_string( added ) );
            }
        }

        /// @brief destructors run one after another: what one leaves in the frame the next finds there
        void check_steps_in_order( ) {
            constexpr std::uint32_t k_second{ k_part + 0x20 };

            // inc dword [ rdx + 20h ]; ret
            auto file{ leaving( { 0xFF, 0x42, 0x20, 0xC3 }, 5, 0 ) };

            // mov eax, [ rdx + 20h ]; mov [ image + k_data ], rax; ret
            bytes_t shows{ 0x8B, 0x42, 0x20, 0x48, 0x89, k_rax_there, 0, 0, 0, 0, 0xC3 };

            put( shows, 6, k_data - ( k_second + 10 ) );
            std::ranges::copy( shows, file.begin( ) + k_second );

            for ( const auto& [ at, begin, call ] : { std::array{ k_handler_data, k_text, 5U },
                                                      std::array{ k_vm_handler_data, k_vm_code, k_after_call } } )
                put_tables(
                    file, at,
                    { .m_states = { { k_no_state, k_second }, { 0, k_part } },
                      .m_places = { { begin, k_no_state }, { begin + call, 1 }, { begin + call + 1, k_no_state } } } );

            const auto made{ made_native( file ) };
            const auto before{ emulation::c_program::load( file ) };

            expect_equal( "two destructors", made.m_why, "" );

            if ( !before || !made.m_after )
                return;

            for ( const auto* const image : { &*before, &*made.m_after } )
                expect_equal(
                    "the second finds what the first left",
                    std::to_string( thrown_in( *image, 0, 0 ).m_written.value( ) ), "6" );
        }

        /// @brief what an exception runs is a part of the function: what that calls is a call like its others
        void check_called_by_steps( ) {
            using emulation::c_emulator;

            for ( const auto by_call : { false, true } ) {
                const auto* const name{ by_call ? "a call" : "a jump" };

                const auto image{ emulation::c_program::load( leaving( goes_on_to_another( by_call ), 5, 6 ) ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                if ( !image )
                    return;

                const auto                   thrown{ thrown_in( *image, 0, 0 ) };
                const auto&                  calls{ thrown.m_run.m_result.m_outside };
                devirt::vmprotect::c_callees callees{ *image };

                expect_true(
                    std::format( "{} of a destructor: a call", name ),
                    calls.size( ) == 2 && calls.back( ).m_own == binary::c_rva{ k_destroys } );

                if ( calls.size( ) != 2 )
                    continue;

                const auto frame{ c_emulator::k_entry_rsp - 0x28U };

                expect_true(
                    std::format( "{}: given what the frame has", name ),
                    calls.back( ).m_arguments.front( ) == ( frame + 0x20U ).value( ) );
                expect_true(
                    std::format( "{}: the frame is as the first left it", name ),
                    calls.back( ).m_thrown_at == calls.front( ).m_rsp && !calls.front( ).m_thrown_at );
                expect_true(
                    std::format( "{}: an exception of its own comes to where that call is", name ),
                    thrown.m_callers.size( ) == 2
                        && !thrown.m_callers.front( ).empty( )
                        && std::ranges::equal(
                            thrown.m_callers.front( ), thrown.m_callers.back( ), { },
                            &emulation::c_emulator::caller_t::m_place, &emulation::c_emulator::caller_t::m_place ) );

                const auto called_from{ [ & ]( const std::uint32_t from ) {
                    return callees.is_called(
                        image->address_of( binary::c_rva{ k_destroys } ),
                        { .m_returns_to = by_call
                                            ? std::optional{ image->address_of( binary::c_rva{ k_part + 13 } ) }
                                            : std::optional{ image->address_of( binary::c_rva{ k_vm_code + 10 } ) },
                          .m_from       = image->address_of( binary::c_rva{ from } ),
                          .m_entry      = image->address_of( k_function ) } );
                } };

                expect_true( std::format( "{}: it is called", name ), called_from( k_part + ( by_call ? 8U : 4U ) ) );
            }

            const auto image{ emulation::c_program::load( leaving( goes_on_to_another( false ), 5, 6 ) ) };

            if ( !image )
                return;

            using devirt::vmprotect::is_run_by_exceptions;

            expect_true( "its first instruction", is_run_by_exceptions( *image, binary::c_rva{ k_part } ) );
            expect_true( "its last one", is_run_by_exceptions( *image, binary::c_rva{ k_part + 4 } ) );
            expect_true( "behind the padding", !is_run_by_exceptions( *image, binary::c_rva{ k_part + 0x10 } ) );
            expect_true( "before it", !is_run_by_exceptions( *image, binary::c_rva{ k_part - 1 } ) );
            expect_true( "what it calls", !is_run_by_exceptions( *image, binary::c_rva{ k_destroys } ) );

            // the rebuilt program has no table with the destructors any more
            auto wiped{ leaving( goes_on_to_another( false ), 5, 6 ) };

            for ( const auto table : { k_handler_data, k_vm_handler_data } )
                std::ranges::fill_n( wiped.begin( ) + table, 0x40, std::uint8_t{ } );

            const auto after{ emulation::c_program::load( wiped ) };
            const auto is_called{ [ & ]( const emulation::c_program* const before ) {
                return devirt::vmprotect::c_callees{ *after, before }.is_called(
                    after->address_of( binary::c_rva{ k_destroys } ),
                    { .m_returns_to = after->address_of( binary::c_rva{ k_vm_code + 10 } ),
                      .m_from       = after->address_of( binary::c_rva{ k_part + 4 } ),
                      .m_entry      = after->address_of( k_function ) } );
            } };

            expect_true( "the program loads", after.has_value( ) );
            expect_true( "nothing shows what runs it", after && !is_called( nullptr ) );
            expect_true( "the program before showed it", after && is_called( &*image ) );
        }

        /// @brief the words of the frame are compared at what an exception runs too, but for the home of what the call
        ///        it came out of was given, which was the called function's
        void check_frame_of_steps( ) {
            using emulation::c_emulator;

            const auto image_of{ []( const std::uint32_t local, const std::uint32_t passed ) {
                return emulation::c_program::load( leaving( goes_on_to_another( false ), local, passed ) );
            } };

            const auto frame{ c_emulator::k_entry_rsp - 0x28U };
            const auto protected_one{ image_of( 5, 6 ) };

            if ( !protected_one )
                return;

            devirt::judge::calling_input_t input{ };

            input.m_calls = {
                { { 4, 4, 4, 0 }, { { .m_at = frame + 0x20U, .m_size = 4 }, { .m_at = frame, .m_size = 4 } } } };
            input.m_given.m_throws = emulation::throw_t{ };

            const auto differs{
                [ & ](
                    const devirt::judge::calling_input_t& on, const std::uint32_t local, const std::uint32_t passed ) {
                    emulation::c_emulator_pool old_code{ *protected_one, 1, emulation::e_call_mode::oracle };
                    const auto known{ devirt::judge::watch_calls( *protected_one, old_code, k_function, { &on, 1 } ) };
                    const auto other{ image_of( local, passed ) };

                    expect_true( "the judge has the run", known.size( ) == 1 && other );

                    if ( known.empty( ) || !other )
                        return std::string{ };

                    emulation::c_emulator_pool new_code{ *other, 1, emulation::e_call_mode::oracle };

                    return devirt::judge::difference_in_calls( *protected_one, *other, new_code, k_function, known );
                } };

            expect_equal( "the same", differs( input, 5, 6 ), "" );
            expect_true( "a local is another", differs( input, 7, 6 ).contains( "of its frame is 0x7, not 0x5" ) );
            expect_equal( "what is in the home of an argument is another", differs( input, 5, 8 ), "" );

            // without a call, or with fewer than there were
            input.m_calls.clear( );

            expect_equal( "words that are not reported", differs( input, 7, 6 ), "" );
        }

        /// @brief the destructor is also called for a bad access, if the function wants that
        void check_any_exception( ) {
            auto file{ destroying( destructor_that_writes( ) ) };

            put( file, k_handler_data + k_flags, std::uint32_t{ } );
            put( file, k_vm_handler_data + k_flags, std::uint32_t{ } );

            const auto made{ made_native( file ) };

            expect_equal( "for any exception: native", made.m_why, "" );

            const auto cxx{ made.m_handler && made.m_after
                                ? binary::pe::c_cxx_function::read( made.m_after->pe( ), *made.m_handler )
                                : std::nullopt };

            expect_true( "for any there too", cxx && cxx->is_asynchronous( ) );
        }

        constexpr std::uint32_t k_guarded{ 4 }; ///< where the instructions begin that its table is of

        /// @brief a function that runs @p code in the protector's section, its stack taken around that, and [ image +
        ///        k_data ] = @p shows where an instruction among the first @p guarded bytes of that fails
        [[nodiscard]] bytes_t failing( const bytes_t& code, const std::uint8_t shows, const std::uint32_t guarded ) {
            // mov ecx, shows
            auto file{ destroying( shown( { 0xB9, shows, 0, 0, 0 }, k_rcx_there ) ) };

            for ( const auto& [ at, begin, from ] : { std::array{ k_handler_data, k_text, 0U },
                                                      std::array{ k_vm_handler_data, k_vm_code, k_guarded } } ) {
                put_tables(
                    file, at,
                    { .m_states = { { k_no_state, k_part } },
                      .m_places = { { begin, k_no_state },
                                    { begin + from, 0 },
                                    { begin + from + guarded, k_no_state } } } );
                put( file, at + k_flags, std::uint32_t{ } );
            }

            bytes_t whole{ 0x48, 0x83, 0xEC, 0x28 };

            whole.append_range( code );
            whole.append_range( bytes_t{ 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            std::ranges::copy( whole, file.begin( ) + k_vm_code );

            return file;
        }

        // mov eax, [ rcx ]; mov [ rdx + 8 ], eax; movups xmm0, [ r8 ]
        const bytes_t           k_accesses{ 0x8B, 0x01, 0x89, 0x42, 0x08, 0x41, 0x0F, 0x10, 0x00 };
        constexpr std::uint32_t k_accesses_size{ 9 };

        constexpr auto k_first_page{ emulation::c_emulator::k_scratch };

        [[nodiscard]] devirt::judge::calling_input_t with_pointers( ) {
            devirt::judge::calling_input_t out{ };

            out.m_given.m_arguments = { k_first_page.value( ), k_first_page.value( ), ( k_first_page + 0x20 ).value( ),
                                        0 };
            out.m_given.m_scratch.resize( emulation::c_emulator::k_scratch_size, 1 );

            return out;
        }

        /// @brief what the function of @p file does where @p fails is, and what it has at k_data then
        [[nodiscard]] std::pair< arch::e_trap, std::uint64_t > run_failing(
            const emulation::c_program& image, const devirt::judge::calling_input_t& input ) {
            devirt::vmprotect::c_callees callees{ image };
            emulation::c_emulator        emulator{ image, emulation::e_call_mode::record_elsewhere };
            std::vector< std::uint8_t >  scratch{ };

            auto given{ input.m_given };

            given.m_follows_faults = true;

            const auto run{ devirt::recovery::run_with(
                emulator, devirt::recovery::own_calls_of( callees ), k_function, given, 1'000'000, scratch ) };

            return { run.m_fault.m_trap,
                     emulator.read( image.address_of( binary::c_rva{ k_data } ), 8 ).value_or( 0 ) };
        }

        /// @brief the function of @p code as it is, all of which a table is of
        [[nodiscard]] std::pair< arch::e_trap, std::uint64_t > run_as_it_is( const bytes_t& code ) {
            const auto image{
                emulation::c_program::load( failing( code, 7, static_cast< std::uint32_t >( code.size( ) ) ) ) };

            return image ? run_failing( *image, with_pointers( ) ) : std::pair{ arch::e_trap::none, UINT64_MAX };
        }

        void check_failing_as_it_is( ) {
            const auto [ divides, shown ]{ run_as_it_is( { 0x31, 0xC9, 0xF7, 0xF1 } ) }; // xor ecx, ecx; div ecx
            const auto [ ends, left ]{ run_as_it_is( { 0xCD, 0x29, 0x90 } ) };           // int 29h; nop

            expect_true( "a division by 0 runs a destructor", divides == arch::e_trap::divide && shown == 7 );
            expect_true( "what ends the program runs none", ends == arch::e_trap::fail_fast && left != 7 );
        }

        /// @brief an instruction that fails among those a table is of runs its destructor, and no other does
        void check_failing_native( ) {
            const auto made{ made_native( failing( k_accesses, 7, k_accesses_size ) ) };

            expect_equal( "accesses that may fail: native", made.m_why, "" );

            for ( const auto& [ name, calls, at, writes, trap ] :
                  { std::tuple{ "a read", 0UZ, k_first_page, false, arch::e_trap::read },
                    std::tuple{ "a write", 0UZ, k_first_page + 8, true, arch::e_trap::write },
                    std::tuple{ "a wide read", 0UZ, k_first_page + 0x20, false, arch::e_trap::read } } ) {
                auto input{ with_pointers( ) };

                input.m_given.m_fails = { .m_calls = calls, .m_address = at, .m_write = writes };

                expect_true(
                    std::format( "{} fails", name ),
                    made.m_after && run_failing( *made.m_after, input ) == std::pair{ trap, std::uint64_t{ 7 } } );
            }

            // the same code, its table of the read alone
            const auto guarded{ made_native( failing( k_accesses, 7, 2 ) ) };

            auto past{ with_pointers( ) };

            past.m_given.m_fails = { .m_address = k_first_page + 8, .m_write = true };

            expect_equal( "one access that may fail: native", guarded.m_why, "" );
            expect_true(
                "another fails",
                guarded.m_after
                    && run_failing( *guarded.m_after, past )
                           == std::pair{ arch::e_trap::write, guarded.m_after->pe( )
                                                                  .read< std::uint64_t >( binary::c_rva{ k_data } )
                                                                  .value_or( 0 ) } );

            // what fails in a function it calls may leave any other register wrong
            expect_true(
                "its frames are found by rsp",
                made.m_after && std::ranges::none_of( made.m_after->functions( ), [ & ]( const auto& f ) {
                    const auto frame{ binary::pe::frame_t::read( made.m_after->pe( ), f.m_begin ) };

                    return frame && frame->m_base;
                } ) );

            // mov eax, ecx; cdq; idiv r8d
            const auto divided{ made_native( failing( { 0x89, 0xC8, 0x99, 0x41, 0xF7, 0xF8 }, 9, 6 ) ) };

            expect_equal( "a division: native", divided.m_why, "" );

            devirt::judge::calling_input_t by_nothing{ };

            by_nothing.m_given.m_arguments = { 5, 0, 0, 0 };

            expect_true(
                "a division by 0", divided.m_after
                                       && run_failing( *divided.m_after, by_nothing )
                                              == std::pair{ arch::e_trap::divide, std::uint64_t{ 9 } } );
        }

        /// @brief a pointer that is to the function's own stack every other time round, else what it is given: there it
        ///        may fail
        void check_failing_or_own( ) {
            for ( const auto& [ name, access, writes, trap ] :
                  { std::tuple{ "a read", bytes_t{ 0x44, 0x8B, 0x08 }, false, arch::e_trap::read }, // mov r9d, [ rax ]
                    std::tuple{ "a write", bytes_t{ 0x44, 0x89, 0x00 }, true,
                                arch::e_trap::write } } ) { // [ rax ], r8d
                // mov dword [ rsp + 20h ], 5; lea rax, [ rsp + 20h ]; again: the access; mov rax, rcx; test dl, 1; je
                // on; lea rax, [ rsp + 20h ]; on: dec dl; jne again
                bytes_t code{ 0xC7, 0x44, 0x24, 0x20, 5, 0, 0, 0, 0x48, 0x8D, 0x44, 0x24, 0x20 };

                code.append_range( access );
                code.append_range(
                    bytes_t{ 0x48, 0x8B, 0xC1, 0xF6, 0xC2, 0x01, 0x74, 0x05, 0x48, 0x8D, 0x44, 0x24, 0x20, 0xFE, 0xCA,
                             0x75, 0xEC } );

                const auto made{ made_native( failing( code, 7, static_cast< std::uint32_t >( code.size( ) ) ) ) };
                auto       input{ with_pointers( ) };

                input.m_given.m_fails = { .m_address = k_first_page, .m_write = writes };

                expect_equal( std::format( "{} of its stack or another place: native", name ), made.m_why, "" );
                expect_true(
                    std::format( "{} of either fails", name ),
                    made.m_after && run_failing( *made.m_after, input ) == std::pair{ trap, std::uint64_t{ 7 } } );
            }
        }

        /// @brief two programs are compared where an access of both fails
        void check_failing_compared( ) {
            const auto differs{ []( const std::uint32_t guarded, const std::uint8_t shows, const std::uint32_t also,
                                    const emulation::outside_access_t& fails ) -> std::string {
                const auto protected_one{ emulation::c_program::load( failing( k_accesses, 7, guarded ) ) };
                const auto other{ emulation::c_program::load( failing( k_accesses, shows, also ) ) };

                if ( !protected_one || !other )
                    return "no program";

                auto input{ with_pointers( ) };

                input.m_given.m_fails = fails;

                emulation::c_emulator_pool old_code{ *protected_one, 1, emulation::e_call_mode::record };
                emulation::c_emulator_pool new_code{ *other, 1, emulation::e_call_mode::record_elsewhere };

                const auto known{ devirt::judge::watch_calls( *protected_one, old_code, k_function, { &input, 1 } ) };

                if ( known.size( ) != 1 )
                    return "no run";

                return devirt::judge::difference_in_calls( *protected_one, *other, new_code, k_function, known );
            } };

            const emulation::outside_access_t read{ .m_address = k_first_page };
            const emulation::outside_access_t write{ .m_address = k_first_page + 8, .m_write = true };

            expect_equal( "the same is done", differs( k_accesses_size, 7, k_accesses_size, read ), "" );
            expect_true(
                "another thing is", differs( k_accesses_size, 8, k_accesses_size, read ).contains( "is 0x8" ) );
            expect_true( "nothing is, for the second", !differs( k_accesses_size, 7, 2, write ).empty( ) );

            // neither has made a call, and each reads there once
            for ( const auto& [ name, other ] :
                  { std::pair{ "after a call", emulation::outside_access_t{ .m_calls = 1, .m_address = k_first_page } },
                    std::pair{ "a second time", emulation::outside_access_t{ .m_address = k_first_page, .m_same = 1 } },
                    std::pair{ "a write there",
                               emulation::outside_access_t{ .m_address = k_first_page, .m_write = true } } } )
                expect_equal( name, differs( k_accesses_size, 8, k_accesses_size, other ), "" );

            expect_true(
                "something is where the protected one does nothing",
                differs( 2, 7, k_accesses_size, write ).contains( "it runs something" ) );
        }

        void check_failing_chosen( ) {
            const auto image{ emulation::c_program::load( failing( k_accesses, 7, k_accesses_size ) ) };

            if ( !image )
                return;

            emulation::c_emulator_pool                      pool{ *image, 1, emulation::e_call_mode::record_elsewhere };
            const std::vector< devirt::judge::known_run_t > runs( 3, { .m_input = with_pointers( ) } );

            const auto chosen{ devirt::judge::accesses_to_fail( *image, pool, k_function, runs ) };

            // the stack is not among them, a wide access is one, and the third run adds nothing
            expect_true( "three accesses in two runs", chosen.size( ) == 6 );
            expect_true(
                "the first run's first",
                !chosen.empty( )
                    && chosen.front( ).m_run == 0
                    && chosen.front( ).m_access == emulation::outside_access_t{ .m_address = k_first_page } );
            // the second half of a wide read, and that word: movups xmm0, [ r8 ]; mov eax, [ r8 + 8 ]
            const auto halves{
                emulation::c_program::load( failing( { 0x41, 0x0F, 0x10, 0x00, 0x41, 0x8B, 0x40, 0x08 }, 7, 8 ) ) };

            if ( halves ) {
                emulation::c_emulator_pool there{ *halves, 1, emulation::e_call_mode::record_elsewhere };

                const auto both{ devirt::judge::accesses_to_fail( *halves, there, k_function, { runs.data( ), 1 } ) };

                expect_true(
                    "the word is read once",
                    both.size( ) == 2
                        && both.back( ).m_access == emulation::outside_access_t{ .m_address = k_first_page + 0x28 } );
            }

            // round a loop: mov eax, [ rcx ]; dec edx; jnz back
            const auto round{ emulation::c_program::load(
                failing( { 0xBA, 3, 0, 0, 0, 0x8B, 0x01, 0xFF, 0xCA, 0x75, 0xFA }, 7, k_accesses_size ) ) };

            if ( round ) {
                emulation::c_emulator_pool there{ *round, 1, emulation::e_call_mode::record_elsewhere };

                expect_true(
                    "one instruction once in a run",
                    devirt::judge::accesses_to_fail( *round, there, k_function, { runs.data( ), 1 } ).size( ) == 1 );
            }

            expect_true( "no more of a third", std::ranges::none_of( chosen, []( const auto& c ) {
                             return c.m_run == 2;
                         } ) );
        }

        /// @brief a throw out of what a noexcept function calls ends the program, and destroys nothing before
        void check_noexcept( ) {
            auto file{ destroying( k_of_a_local ) };

            put( file, k_vm_handler_data + k_flags, k_noexcept );

            expect_equal( "noexcept in the protector's code alone", made_native( file ).m_why, k_goes_anywhere );

            put( file, k_handler_data + k_flags, k_noexcept );

            const auto made{ made_native( file ) };

            expect_equal( "noexcept: native", made.m_why, "" );

            const auto cxx{ made.m_handler && made.m_after
                                ? binary::pe::c_cxx_function::read( made.m_after->pe( ), *made.m_handler )
                                : std::nullopt };

            expect_true(
                "noexcept: a throw ends the program there too",
                cxx && cxx->is_noexcept( ) && !cxx->is_asynchronous( ) );
        }

        void check_not_destroying( ) {
            // nothing of it is seen, and nothing is left of it
            const auto silent{ made_native( destroying( k_of_a_local ) ) };

            expect_equal( "one that does nothing: native", silent.m_why, "" );
            expect_true( "with no handler", !silent.m_handler );

            // the fourth version has the program's handler call it with the address of an object, here of no memory
            auto far{ destroying( k_of_a_local, true ) };

            for ( const auto at : { k_handler_data, k_vm_handler_data } ) {
                put( far, at + 0x21, std::uint8_t{ 0x0A } );
                put( far, at + 0x26, std::uint32_t{ 0x2C0 << 3U | 0x3U } );
            }

            expect_true(
                "one given what is behind the arguments",
                not_lifted( far ).contains( "destroys something outside of its stack" ) );

            auto untold{ destroying( k_of_a_local ) };

            put( untold, k_vm_unwind, std::uint8_t{ 0x01 } );

            expect_true(
                "the protector's code has no table",
                not_lifted( untold ).contains( "it is not known what an exception does that is thrown at" ) );

            auto catching{ destroying( k_of_a_local ) };

            put( catching, k_handler_data + 12, std::uint32_t{ 1 } );

            expect_equal( "a try block that is none", made_native( catching ).m_why, "it handles exceptions itself" );
        }

        constexpr std::uint32_t k_vm_handler{ k_vm_code + 0x40 };
        constexpr std::uint32_t k_outer_handler{ k_vm_handler + 0x20 };
        constexpr std::uint32_t k_goes_on{ 0x10 }; ///< after a handler, from the start of the protector's code
        constexpr std::uint32_t k_a_type{ k_data + 0x40 };
        constexpr std::uint8_t  k_of_the_outer{ 0x77 };

        constexpr std::uint32_t k_without_handler{ k_table + 0x100 }; ///< what a function without any is listed with

        /// @brief a function that calls MulDiv in two nested try blocks. the inner handler gets the exception by
        ///        reference and makes the function return its first word, the outer one makes it return k_of_the_outer.
        ///        neither preserves rbx
        /// @param destructor is called on the way to a handler
        /// @param number what the inner handler returns in the fourth version. the second place is the right one
        /// @param object where the inner handler finds the exception in the frame
        /// @param how the outer one catches: a throw alone
        [[nodiscard]] bytes_t catching(
            const bytes_t&      destructor,
            const bool          by_fourth = false,
            const std::uint32_t number    = 1,
            const std::uint8_t  object    = 0x20,
            const std::uint32_t how       = binary::catch_t::k_any_thrown ) {
            auto file{ destroying( destructor, by_fourth ) };

            // mov eax, [ rsp + 20h ]; add rsp, 28h; ret
            std::ranges::copy(
                bytes_t{ 0x8B, 0x44, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x28, 0xC3 },
                file.begin( ) + k_vm_code + k_goes_on );

            // mov rax, [ rdx + object ]; mov eax, [ rax ]; mov [ rdx + 20h ], eax; xor ebx, ebx; lea rax, where it goes
            // on, or mov eax, the number of that; ret
            const bytes_t inner{ 0x48, 0x8B, 0x42, object, 0x8B, 0x00, 0x89, 0x42, 0x20 };
            const bytes_t outer{ 0xC7, 0x42, 0x20, k_of_the_outer, 0, 0, 0 };

            for ( const auto& [ at, does, which ] :
                  { std::tuple{ k_vm_handler, inner, number }, std::tuple{ k_outer_handler, outer, 0U } } ) {
                // it is listed with a frame by the third version alone
                auto code{ by_fourth ? bytes_t{ } : bytes_t{ 0x48, 0x83, 0xEC, 0x28 } };

                code.append_range( does );
                code.append_range(
                    by_fourth ? bytes_t{ 0x33, 0xDB, 0xB8, 0, 0, 0, 0 }
                              : bytes_t{ 0x33, 0xDB, 0x48, 0x8D, 0x05, 0, 0, 0, 0 } );

                const auto next{ static_cast< std::uint32_t >( code.size( ) ) };

                put( code, next - 4, by_fourth ? which : k_vm_code + k_goes_on - ( at + next ) );

                code.append_range( by_fourth ? bytes_t{ 0xC3 } : bytes_t{ 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

                std::ranges::copy( code, file.begin( ) + at );
            }

            constexpr std::uint32_t k_after_handler{ k_vm_code + k_goes_on };

            for ( const auto& [ at, begin, call ] : { std::array{ k_handler_data, k_text, 5U },
                                                      std::array{ k_vm_handler_data, k_vm_code, k_after_call } } ) {
                const cxx_tables_t tables{
                    .m_states = { { k_no_state, 0 }, { 0, 0 }, { 1, k_part }, { 0, 0 }, { k_no_state, 0 } },
                    .m_places = { { begin, k_no_state }, { begin + call, 2 }, { begin + call + 1, k_no_state } },
                    .m_tries  = {
                        { 1, 2, 3, { { 8, k_a_type, object, k_vm_handler, 0, { k_outer_handler, k_after_handler } } } },
                        { 0, 3, 4, { { how, 0, 0, k_outer_handler, 0, { k_after_handler } } } } } };

                if ( by_fourth )
                    put_packed_tables( file, at, tables, begin );
                else
                    put_tables( file, at, tables );
            }

            // the third version lists the handler with the table of the function
            put( file, k_table + 36, k_vm_handler );
            put( file, k_table + 40, k_vm_handler + 0x40 );
            put( file, k_table + 44, by_fourth ? k_without_handler : k_vm_unwind );
            put( file, k_exception_directory + 4, std::uint32_t{ 48 } );

            return file;
        }

        /// @brief a function in the protector's code that calls another there, and that calls MulDiv. both have the
        ///        same destructor for an exception; @p flags of the table of the first
        [[nodiscard]] bytes_t through_another( const std::uint32_t flags ) {
            constexpr std::uint32_t k_called{ k_vm_code + 0x40 };
            constexpr std::uint32_t k_called_unwind{ k_table + 0x500 };
            constexpr std::uint32_t k_called_handler_data{ k_table + 0x540 };

            auto file{ destroying( destructor_that_writes( ) ) };

            std::ranges::copy_n( file.begin( ) + k_vm_code, k_vm_size, file.begin( ) + k_called );
            std::ranges::copy_n( file.begin( ) + k_vm_unwind, 0x10, file.begin( ) + k_called_unwind );
            put( file, k_called + 6, k_slots - ( k_called + k_after_call ) );

            bytes_t call{ 0x90 }; // nop, for the call to return to the same place

            call.push_back( 0xE8 );
            call.resize( 6 );

            put( call, 2, k_called - ( k_vm_code + k_after_call ) );
            std::ranges::copy( call, file.begin( ) + k_vm_code + 4 );

            put_tables(
                file, k_called_handler_data,
                { .m_states = { { k_no_state, k_part } },
                  .m_places = { { k_called, k_no_state },
                                { k_called + k_after_call, 0 },
                                { k_called + k_after_call + 1, k_no_state } } } );

            put( file, k_called_unwind + 12, k_called_handler_data );
            put( file, k_handler_data + k_flags, flags );
            put( file, k_vm_handler_data + k_flags, flags );

            for ( std::uint32_t field{ }; const auto value : { k_called, k_called + k_vm_size, k_called_unwind } )
                put( file, k_table + 36 + 4 * field++, value );

            put( file, k_exception_directory + 4, std::uint32_t{ 48 } );

            return file;
        }

        /// @brief a handler can read and change the arguments on the stack through the frame it gets, and the function
        ///        sees that afterwards. the address of such an argument is the one that the caller has used
        void check_arguments_of_steps( ) {
            constexpr std::uint8_t  k_fifth{ 0x50 };
            constexpr std::uint32_t k_returned{ k_vm_code + k_goes_on + 3 }; ///< which word of the frame

            // mov rax, [ rdx + 50h ], shown
            expect_equal(
                "one that reads an argument on the stack",
                made_native( destroying( shown( { 0x48, 0x8B, 0x42, k_fifth }, k_rax_there ) ) ).m_why, "" );

            // lea rax, [ rdx + 50h ], shown
            const auto tells{ shown( { 0x48, 0x8D, 0x42, k_fifth }, k_rax_there ) };

            expect_equal( "one that passes its address on", made_native( destroying( tells ) ).m_why, "" );

            // inc dword [ rdx + 50h ]; ret
            auto changing{ catching( { 0xFF, 0x42, k_fifth, 0xC3 } ) };

            put( changing, k_returned, k_fifth );

            const auto before{ emulation::c_program::load( changing ) };
            const auto made{ made_native( changing ) };

            expect_equal( "one that changes it", made.m_why, "" );

            if ( !before || !made.m_after )
                return;

            for ( const auto& [ name, image ] :
                  { std::pair{ "before", &*before }, std::pair{ "after", &*made.m_after } } )
                expect_equal(
                    std::format( "{}: what the function reads then", name ),
                    std::to_string( thrown_in( *image, 5, 0, 0, 0x30 ).m_run.m_result.m_rax ), std::to_string( 0x31 ) );

            // what is thrown is put into the home of the first argument
            constexpr std::uint8_t k_home{ 0x30 };

            expect_equal(
                "one caught in memory of its own",
                made_native( catching( destructor_that_writes( ), false, 1, k_home ) ).m_why, "" );
            expect_true(
                "one caught where its arguments are",
                made_native( catching( tells, false, 1, k_home ) ).m_why.contains( "caught where its arguments are" ) );

            // mov eax, [ rcx ]; ret, given the address by the program's handler itself
            auto given{ destroying( { 0x8B, 0x01, 0xC3 }, true ) };

            for ( const auto at : { k_handler_data, k_vm_handler_data } ) {
                put( given, at + 0x21, std::uint8_t{ 0x0A } );
                put( given, at + 0x26, static_cast< std::uint8_t >( k_fifth << 1U ) );
            }

            expect_equal( "one given the address of an argument", made_native( given ).m_why, "" );
        }

        /// @brief an exception goes through the function it comes out of a call of, and then the one that called that;
        ///        one that would leave a noexcept one ends the program, and nothing is destroyed in either
        void check_through_another( ) {
            using emulation::c_emulator;

            for ( const auto nothing_out : { false, true } ) {
                const auto image{
                    emulation::c_program::load( through_another( nothing_out ? k_noexcept : k_of_a_throw ) ) };

                expect_equal( "the program loads", image ? "" : image.error( ), "" );

                if ( !image )
                    return;

                const auto thrown{ thrown_in( *image, 5, 0 ) };
                const auto frame{ c_emulator::k_entry_rsp - 0x28U };

                expect_true(
                    "a call in two functions",
                    thrown.m_callers.size( ) == 1
                        && thrown.m_callers.front( ).size( ) == 2
                        && thrown.m_callers.front( ).back( ).m_place
                               == image->address_of( binary::c_rva{ k_vm_code + k_after_call } )
                        && thrown.m_callers.front( ).back( ).m_end == c_emulator::k_entry_rsp );

                if ( nothing_out )
                    expect_true(
                        "noexcept further out: nothing is destroyed",
                        !c_emulator::in_stack( thrown.m_written )
                            && thrown.m_run.m_fault.m_trap == arch::e_trap::fail_fast );
                else
                    expect_true(
                        "it leaves both, and the outer one destroys last",
                        thrown.m_written == frame + 0x20U && thrown.m_run.m_fault.m_trap == arch::e_trap::thrown );
            }
        }

        /// @brief a noexcept function does not call its destructors for a throw it does not catch. for any other
        ///        exception it does
        void check_never_destroyed( ) {
            const auto steps_with{ []( bytes_t file, const std::uint32_t flags ) {
                put( file, k_handler_data + k_flags, flags );
                put( file, k_vm_handler_data + k_flags, flags );

                const auto image{ emulation::c_program::load( file ) };
                const auto steps{ image ? devirt::vmprotect::unwinding_after(
                                              *image, image->address_of( binary::c_rva{ k_vm_code + k_after_call } ),
                                              { }, binary::e_exception::thrown )
                                        : std::nullopt };

                return steps ? steps->size( ) : SIZE_MAX;
            } };

            const auto alone{ destroying( k_of_a_local ) };
            const auto caught{ catching( k_of_a_local, false ) };

            expect_true( "a destructor", steps_with( alone, k_of_a_throw ) == 1 );
            expect_true( "that a throw does not come to", steps_with( alone, k_noexcept ) == 0 );
            expect_true( "an access of bad memory does", steps_with( alone, k_nothing_out ) == 1 );
            expect_true(
                "one that is caught there comes to all before",
                steps_with( caught, k_of_a_throw ) == steps_with( caught, k_noexcept ) );
        }

        /// @brief an exception of the processor is caught by catch ( ... ), but by no handler with a type
        void check_catching_raised( ) {
            for ( const auto& [ name, flags, how, caught, steps ] :
                  { std::tuple{ "whatever it is", 0U, 0U, true, 2UZ },
                    std::tuple{ "whatever is thrown", 0U, binary::catch_t::k_any_thrown, false, 1UZ },
                    std::tuple{ "for a throw alone", k_of_a_throw, 0U, false, 0UZ } } ) {
                auto file{ catching( destructor_that_writes( ), false, 1, 0x20, how ) };

                put( file, k_handler_data + k_flags, flags );
                put( file, k_vm_handler_data + k_flags, flags );

                const auto image{ emulation::c_program::load( file ) };
                const auto told{ image ? devirt::vmprotect::unwinding_after(
                                             *image, image->address_of( binary::c_rva{ k_vm_code + k_after_call } ),
                                             { }, binary::e_exception::raised )
                                       : std::nullopt };

                expect_true( std::format( "{}: the steps", name ), told && told->size( ) == steps );
                expect_true(
                    std::format( "{}: who catches it", name ), told && std::ranges::any_of( *told, []( const auto& s ) {
                                                                           return !s.m_catches.empty( );
                                                                       } ) == caught );

                const auto made{ made_native( file ) };

                expect_equal( std::format( "{}: native", name ), made.m_why, "" );

                const auto cxx{ made.m_handler && made.m_after
                                    ? binary::pe::c_cxx_function::read( made.m_after->pe( ), *made.m_handler )
                                    : std::nullopt };

                expect_true(
                    std::format( "{}: the same in the new code", name ),
                    cxx && cxx->catches( ) && cxx->is_asynchronous( ) == ( flags == 0 ) );
            }
        }

        /// @brief one try block with two handlers: each has its own code
        void check_two_handlers( ) {
            auto file{ catching( destructor_that_writes( ) ) };

            for ( const auto& [ at, begin, call ] : { std::array{ k_handler_data, k_text, 5U },
                                                      std::array{ k_vm_handler_data, k_vm_code, k_after_call } } )
                put_tables(
                    file, at,
                    { .m_states = { { k_no_state, 0 }, { 0, 0 }, { 1, k_part }, { k_no_state, 0 }, { k_no_state, 0 } },
                      .m_places = { { begin, k_no_state }, { begin + call, 2 }, { begin + call + 1, k_no_state } },
                      .m_tries  = { { 0,
                                      2,
                                      4,
                                      { { 8, k_a_type, 0x20, k_vm_handler, 0 },
                                        { binary::catch_t::k_any_thrown, 0, 0, k_outer_handler, 0 } } } } } );

            const auto made{ made_native( file ) };

            expect_equal( "two handlers of a block: native", made.m_why, "" );

            if ( !made.m_after )
                return;

            for ( const auto& [ handler, returned ] :
                  { std::pair{ 0U, 5U }, std::pair{ 1U, std::uint32_t{ k_of_the_outer } } } )
                expect_true(
                    std::format( "handler {} of the two", handler ),
                    static_cast< std::uint32_t >( thrown_in( *made.m_after, 5, handler ).m_run.m_result.m_rax )
                        == returned );
        }

        /// @brief a handler of a noexcept function makes a call, in the fourth version. an exception out of that ends
        ///        in the function, so the handler needs no table
        void check_calling_handler_in_noexcept( ) {
            constexpr std::uint8_t  k_ends{ 0x40 };                  ///< in the header of the tables: noexcept
            constexpr std::uint32_t k_unwind_28h{ k_table + 0x600 }; ///< of a function that takes 28h of its stack

            auto file{ catching( destructor_that_writes( ), true ) };

            // sub rsp, 28h; mov rax, [ rdx + 20h ]; mov eax, [ rax ]; mov [ rdx + 20h ], eax; xor ebx, ebx; mov eax, 1;
            // add rsp, 28h; ret
            const bytes_t inner{ 0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x42, 0x20, 0x8B, 0x00, 0x89, 0x42, 0x20,
                                 0x33, 0xDB, 0xB8, 1,    0,    0,    0,    0x48, 0x83, 0xC4, 0x28, 0xC3 };
            // sub rsp, 28h; mov dword [ rdx + 20h ], k_of_the_outer; call [ slot1 ]
            bytes_t outer{ 0x48, 0x83, 0xEC, 0x28, 0xC7, 0x42, 0x20, k_of_the_outer, 0, 0, 0, 0xFF, 0x15, 0, 0, 0, 0 };

            put( outer, 13, k_slots + 8 - ( k_outer_handler + 17 ) );

            // xor ebx, ebx; xor eax, eax; add rsp, 28h; ret
            outer.append_range( bytes_t{ 0x33, 0xDB, 0x33, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            std::ranges::copy( inner, file.begin( ) + k_vm_handler );
            std::ranges::copy( outer, file.begin( ) + k_outer_handler );
            std::ranges::copy( bytes_t{ 1, 4, 1, 0, 4, 0x42, 0, 0 }, file.begin( ) + k_unwind_28h );

            put( file, k_table + 44, k_unwind_28h );

            file[ k_handler_data ] |= k_ends;
            file[ k_vm_handler_data ] |= k_ends;

            const auto made{ made_native( file ) };

            expect_equal( "a handler that calls, in a noexcept function: native", made.m_why, "" );
            expect_true(
                "it catches",
                made.m_after
                    && static_cast< std::uint32_t >( thrown_in( *made.m_after, 5, 1 ).m_run.m_result.m_rax )
                           == k_of_the_outer );
        }

        /// @brief who catches an exception does the same in the new code, and the destructors before it are run
        void check_catching( const bool by_fourth ) {
            const auto file{ catching( destructor_that_writes( ), by_fourth ) };
            const auto before{ emulation::c_program::load( file ) };
            const auto made{ made_native( file ) };

            expect_equal( by_fourth ? "fourth: a function that catches" : "a function that catches", made.m_why, "" );

            expect_true(
                "it is judged in its handlers too",
                made.m_reach.m_instructions != 0 && made.m_reach.m_reached == made.m_reach.m_instructions );

            if ( !before || !made.m_after )
                return;

            for ( const auto& [ name, image ] :
                  { std::pair{ "before", &*before }, std::pair{ "after", &*made.m_after } } )
                for ( const auto& [ word, handler, returned ] :
                      { std::tuple{ 5U, 0U, 5U }, std::tuple{ 0x1234'5678U, 0U, 0x1234'5678U },
                        std::tuple{ 5U, 1U, std::uint32_t{ k_of_the_outer } } } ) {
                    const auto [ run, written, _ ]{ thrown_in( *image, word, handler ) };

                    expect_equal( std::format( "{}: caught", name ), run.m_error, "" );
                    expect_true(
                        std::format( "{}: what is thrown is returned", name ),
                        static_cast< std::uint32_t >( run.m_result.m_rax ) == returned );
                    expect_true(
                        std::format( "{}: the caller's registers are kept", name ),
                        run.m_result.m_disturbed.m_registers.empty( ) );
                    expect_true(
                        std::format( "{}: the destructor is run", name ), emulation::c_emulator::in_stack( written ) );
                }

            const auto throwing{ thrown_in( *before, 5, 0, 1 ) };

            expect_equal( "a call that never comes back throws", throwing.m_run.m_error, "" );
            expect_true( "and what it throws is caught", throwing.m_run.m_result.m_rax == 5 );

            for ( const auto& [ name, image ] :
                  { std::pair{ "before", &*before }, std::pair{ "after", &*made.m_after } } ) {
                const auto [ run, written, _ ]{ thrown_in( *image, 5, 2 ) };

                expect_true(
                    std::format( "{}: it is not caught", name ),
                    emulation::c_emulator::in_stack( written ) && run.m_fault.m_trap == arch::e_trap::thrown );
            }

            using devirt::vmprotect::is_a_handler;
            using devirt::vmprotect::is_run_by_exceptions;

            const binary::c_rva handler{ k_vm_handler };
            const binary::c_rva destroys{ k_part };

            expect_true( "a handler", is_a_handler( *before, handler ) && is_run_by_exceptions( *before, handler ) );
            expect_true(
                "a destructor", !is_a_handler( *before, destroys ) && is_run_by_exceptions( *before, destroys ) );
            expect_true( "the function itself", !is_run_by_exceptions( *before, k_function ) );

            // a handler listed with nothing of its own
            auto silent{ file };

            put( silent, k_table + 44, k_without_handler );

            const auto image{ emulation::c_program::load( silent ) };
            const auto after{ [ &image ]( const std::uint32_t at, const std::vector< binary::try_t >& inside ) {
                const auto steps{
                    image ? devirt::vmprotect::unwinding_after(
                                *image, image->address_of( binary::c_rva{ at } ), inside, binary::e_exception::thrown )
                          : std::nullopt };

                std::vector< std::size_t > out{ };

                for ( const auto& step : steps.value_or( std::vector< binary::unwinding_t >{ } ) )
                    out.push_back( step.m_catches.size( ) );

                return out;
            } };

            const binary::c_rva begin{ by_fourth ? k_vm_code : 0 };
            const binary::try_t inner{ binary::c_rva{ k_vm_handler_data }, begin, 0 };
            const binary::try_t outer{ binary::c_rva{ k_vm_handler_data }, begin, 1 };

            using blocks_t = std::vector< std::size_t >;

            expect_true(
                "out of a call of the function", after( k_vm_code + k_after_call, { } ) == blocks_t{ 0, 1, 1 } );
            expect_true(
                "out of the handler of the inner block", after( k_vm_handler + 8, { inner } ) == blocks_t{ 1 } );
            expect_true( "out of that of the outer one", after( k_outer_handler + 8, { outer } ).empty( ) );
        }

        /// @brief a handler that the protector made virtual is a function to replace where the program calls it: a
        ///        function that has it runs by itself
        void check_whose_handler( ) {
            constexpr std::uint32_t k_try_blocks{ 12 }; ///< where a table has their number

            const auto is_of_native{ []( const bytes_t& file ) {
                const auto image{ emulation::c_program::load( file ) };

                return image && devirt::vmprotect::is_handler_of_native( *image, binary::c_rva{ k_vm_handler } );
            } };

            auto file{ catching( k_of_a_local ) };

            // sub rsp, 28h
            std::ranges::copy( bytes_t{ 0x48, 0x83, 0xEC, 0x28 }, file.begin( ) + k_text );

            expect_true( "a handler of code in the VM too", !is_of_native( file ) );

            put( file, k_vm_handler_data + k_try_blocks, std::uint32_t{ } );
            put( file, k_table + 44, k_unwind );

            expect_true( "one of a function that has its code, and of itself", is_of_native( file ) );

            std::ranges::copy( bytes_t{ 0xE9, 0, 0, 0 }, file.begin( ) + k_text );

            expect_true( "one of a function that has lost it", !is_of_native( file ) );

            put( file, k_handler_data + k_try_blocks, std::uint32_t{ } );

            expect_true( "a handler that belongs to no function", !is_of_native( file ) );
        }

        /// @brief a handler that returns a number without a place in the tables
        void check_no_place( ) {
            expect_true(
                "a handler that goes on nowhere", not_lifted( catching( destructor_that_writes( ), true, 2 ) )
                                                      .contains( "it is not known where it goes on after a handler" ) );
        }

        /// @brief which inputs with a throw are made of a run
        void check_throws( ) {
            using emulation::c_emulator;

            const auto                 image{ emulation::c_program::load( catching( k_of_a_local ) ) };
            devirt::judge::known_run_t run{ };

            if ( !image )
                return;

            const auto no_block{ image->address_of( binary::c_rva{ k_vm_code + 4 } ) };
            const auto two_blocks{ image->address_of( binary::c_rva{ k_vm_code + k_after_call } ) };

            run.m_input.m_given.m_scratch.resize( c_emulator::k_max_scratch );
            run.m_seen.m_calls.push_back( { .m_callers = { no_block } } );
            run.m_seen.m_calls.push_back( { .m_callers = { two_blocks } } );

            const auto thrown{ [ & ] { return devirt::judge::with_throws( *image, std::span{ &run, 1 } ); } };

            std::vector< std::size_t > handlers{ };

            for ( const auto& input : thrown( ) )
                if ( const auto& what{ input.m_given.m_throws }; what && what->m_call == 1 )
                    handlers.push_back( what->m_handler );

            run.m_input.m_given.m_no_return.m_call = 2;
            run.m_input.m_given.m_seconds          = { 1 };

            expect_true( "other calls are made after it", std::ranges::all_of( thrown( ), []( const auto& input ) {
                             return input.m_given.m_no_return.m_call == 0 && input.m_given.m_seconds.empty( );
                         } ) );

            // each with two objects; the first call is in no try block
            expect_true( "every handler, and none", handlers == std::vector< std::size_t >{ 0, 0, 1, 1, 2, 2 } );

            const auto last{ c_emulator::k_scratch
                             + ( c_emulator::k_scratch_pages - 1 ) * c_emulator::k_scratch_stride };

            run.m_input.m_given.m_pointers = { { "rcx", last.value( ) + 8 } };

            expect_true( "no room for what is thrown", thrown( ).empty( ) );

            run.m_input.m_given.m_pointers.clear( );
            run.m_seen.m_calls.back( ).m_callers.clear( );

            expect_true( "the caller is not known", thrown( ).empty( ) );

            const auto ends_through{ [ & ]( const std::vector< binary::c_address >& callers ) {
                run.m_seen.m_calls.back( ).m_callers = callers;

                std::set< std::size_t > out{ };

                for ( const auto& input : thrown( ) )
                    out.insert( input.m_given.m_throws->m_handler );

                return out.size( );
            } };

            expect_true( "out of an inner function", ends_through( { no_block, two_blocks } ) == 3 );
            expect_true( "through two that catch", ends_through( { two_blocks, two_blocks } ) == 5 );
            expect_true(
                "out of what is no code of the program",
                ends_through( { emulation::lent_function( 0 ), two_blocks } ) == 0 );
        }

        /// @brief which functions around a call may become a part of another one without their handlers
        void check_handling_part( ) {
            const auto                 image{ emulation::c_program::load( catching( k_of_a_local ) ) };
            devirt::judge::known_run_t run{ };

            if ( !image )
                return;

            const auto no_block{ image->address_of( binary::c_rva{ k_vm_code + 4 } ) };
            const auto two_blocks{ image->address_of( binary::c_rva{ k_vm_code + k_after_call } ) };

            const auto found{ [ & ]( std::vector< binary::c_address > callers ) {
                run.m_seen.m_calls.assign( 1, { .m_callers = std::move( callers ) } );

                return devirt::judge::handling_part( *image, std::span{ &run, 1 } );
            } };

            expect_true( "no part has a handler", !found( { no_block, no_block } ) );
            expect_true( "one has", found( { no_block, two_blocks, no_block } ) == two_blocks );
            expect_true( "only the function itself has", !found( { no_block, two_blocks } ) );
            expect_true(
                "a part that is no code of the program",
                found( { emulation::lent_function( 0 ), no_block } ) == emulation::lent_function( 0 ) );
            expect_true( "the callers are not known", !found( { } ) );
        }

        /// @brief the same out of what a noexcept function calls: one end, the program's
        void check_throws_in_noexcept( ) {
            auto file{ destroying( k_of_a_local ) };

            put( file, k_vm_handler_data + k_flags, k_noexcept );

            const auto image{ emulation::c_program::load( file ) };

            devirt::judge::known_run_t run{ };

            if ( !image )
                return;

            const auto place{ image->address_of( binary::c_rva{ k_vm_code + k_after_call } ) };

            run.m_input.m_given.m_scratch.resize( emulation::c_emulator::k_max_scratch );
            run.m_seen.m_calls.push_back( { .m_callers = { place, place } } );

            const auto thrown{ devirt::judge::with_throws( *image, std::span{ &run, 1 } ) };

            expect_true( "noexcept: a throw is tried", !thrown.empty( ) );
            expect_true( "it ends there", std::ranges::all_of( thrown, []( const auto& input ) {
                             return input.m_given.m_throws->m_handler == 0;
                         } ) );
        }

        /// @brief which handler the new code is to have, where the compiler has put a check of the cookie before it
        void check_handler( ) {
            const auto found{ []( const bytes_t& file ) {
                const auto image{ emulation::c_program::load( file ) };

                return image ? devirt::vmprotect::unwinder_code( *image, k_function ) : std::nullopt;
            } };

            constexpr std::uint32_t k_wrapper{ k_text + 0x300 };
            constexpr std::uint32_t k_cookie{ k_unwind + 16 }; ///< the data of the handler in the wrapper

            auto wrapped{ destroying( k_of_a_local ) };

            // call handler; ret
            put( wrapped, k_wrapper, std::uint8_t{ 0xE8 } );
            put( wrapped, k_wrapper + 1, k_other_function - ( k_wrapper + 5 ) );
            put( wrapped, k_wrapper + 5, std::uint8_t{ 0xC3 } );
            put( wrapped, k_unwind + 8, k_wrapper );
            put( wrapped, k_cookie, std::uint32_t{ 0x20 } );

            expect_true( "its own", found( destroying( k_of_a_local ) ) == binary::c_rva{ k_other_function } );
            expect_true( "the one behind it", found( wrapped ) == binary::c_rva{ k_other_function } );

            // no other function names the one behind it
            put( wrapped, k_vm_unwind + 8, k_wrapper );

            expect_true( "behind it none is known", !found( wrapped ) );

            put( wrapped, k_cookie, std::uint32_t{ } );

            expect_true( "there is no cookie in its data", found( wrapped ) == binary::c_rva{ k_wrapper } );

            put( wrapped, k_cookie, std::uint32_t{ 0x20 } );

            // mov eax, [ r9 + 38h ]; mov eax, [ rax + 4 ]; test al, 7; je done; call handler; done: ret
            const bytes_t by_flags{ 0x49, 0x8B, 0x41, 0x38, 0x8B, 0x40, 0x04, 0xA8, 0x07,
                                    0x74, 0x05, 0xE8, 0,    0,    0,    0,    0xC3 };
            const auto    behind{ k_wrapper + static_cast< std::uint32_t >( by_flags.size( ) ) - 1 };

            std::ranges::copy( by_flags, wrapped.begin( ) + k_wrapper );
            put( wrapped, behind - sizeof( behind ), k_other_function - behind );

            // xor eax, eax; ret
            put( wrapped, k_other_function, std::array< std::uint8_t, 3 >{ 0x33, 0xC0, 0xC3 } );

            // as any handler it is listed itself
            put( wrapped, k_table + 36, std::array{ k_wrapper, behind + 1, k_table + 0x100 } );
            put( wrapped, k_exception_directory + 4, std::uint32_t{ 48 } );

            expect_true( "it is seen to be called", found( wrapped ) == binary::c_rva{ k_other_function } );

            auto always{ wrapped };

            put( always, k_wrapper + 9, std::array< std::uint8_t, 2 >{ 0x66, 0x90 } ); // nop

            expect_true( "the flags are no matter to it", !found( always ) );

            // the same with xor ecx, ecx before the call
            const bytes_t by_another{ 0x49, 0x8B, 0x41, 0x38, 0x8B, 0x40, 0x04, 0xA8, 0x07, 0x74,
                                      0x07, 0x33, 0xC9, 0xE8, 0,    0,    0,    0,    0xC3 };

            std::ranges::copy( by_another, wrapped.begin( ) + k_wrapper );
            put( wrapped, behind + 2 - sizeof( behind ), k_other_function - ( behind + 2 ) );
            put( wrapped, k_table + 40, behind + 3 );

            expect_true( "it calls it with something else", !found( wrapped ) );
        }

    } // namespace

    static int run( ) {
        check_tables( );
        check_passing( );
        check_calls( );
        check_parts( );
        check_destroying( );
        check_followed( );
        check_paths_of_steps( );
        check_steps_in_order( );
        check_called_by_steps( );
        check_frame_of_steps( );
        check_any_exception( );
        check_passing_places( );
        check_failing_as_it_is( );
        check_failing_native( );
        check_failing_or_own( );
        check_failing_compared( );
        check_failing_chosen( );
        check_noexcept( );
        check_not_destroying( );
        check_arguments_of_steps( );
        check_catching( false );
        check_catching( true );
        check_whose_handler( );
        check_no_place( );
        check_throws( );
        check_handling_part( );
        check_throws_in_noexcept( );
        check_through_another( );
        check_never_destroyed( );
        check_in_another( );
        check_catching_raised( );
        check_two_handlers( );
        check_calling_handler_in_noexcept( );
        check_handler( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
