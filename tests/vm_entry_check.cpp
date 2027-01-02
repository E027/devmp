#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <initializer_list>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "binary/windows/shared_data.hpp"
#include "binary/windows/thread_block.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "devirt/recovery/blocks/vm_entry.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/processor/processor.hpp"
#include "emulation/program.hpp"
#include "recovered_code.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::tests {

    namespace {

        using devirt::recovery::blocks::c_static_machine;
        using devirt::recovery::blocks::c_vm_entry;
        using devirt::recovery::blocks::location_t;
        using devirt::recovery::blocks::state_t;
        using emulation::c_emulator;

        constexpr auto k_rbx{ static_cast< std::size_t >( arch::e_gpr::b ) };
        constexpr auto k_rbp{ static_cast< std::size_t >( arch::e_gpr::bp ) };
        constexpr auto k_rsi{ static_cast< std::size_t >( arch::e_gpr::si ) };

        constexpr std::uint8_t  k_word{ sizeof( std::uint64_t ) };
        constexpr std::uint64_t k_registers{ arch::k_gpr_count * std::uint64_t{ k_word } };
        constexpr std::uint64_t k_own{ 0x80 };      ///< bytes the VM keeps below the registers
        constexpr std::uint64_t k_further{ 0x200 }; ///< down the stack, a call from inside
        constexpr std::uint64_t k_first_value{ 0x1000 };

        constexpr auto k_saved{ c_emulator::k_entry_rsp - k_registers }; ///< the registers, as they are on the way in
        constexpr auto k_kept{ k_saved - 0x10U };                        ///< a word of the VM's own

        /// @brief a VM that is entered with all registers on the stack, rbp at them
        struct entered_t {
            const emulation::c_program& m_image;
            symbolic::c_arena           m_arena{ };
            c_static_machine            m_machine{ m_arena, m_image, nullptr, { } };
            binary::c_address           m_function{ m_image.address_of( k_function ) };
            state_t                     m_first{ first( ) };

            /// @brief a state the bytecode begins with, @p by further down the stack
            [[nodiscard]] state_t at( const std::uint64_t by ) {
                state_t out{ m_first };

                out.m_gpr[ arch::k_rsp ] = m_arena.constant( ( k_saved - k_own - by ).value( ), k_word );
                out.m_gpr[ k_rbp ]       = m_arena.constant( ( k_saved - by ).value( ), k_word );
                out.m_stack.store( k_kept - by, m_arena.constant( 7, k_word ), k_word );

                return out;
            }

            /// @brief a call from inside: each register is a number of its own, and it returns to @p back
            [[nodiscard]] state_t called( const std::uint64_t back ) {
                auto out{ at( k_further ) };

                for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                    out.m_stack.store(
                        k_saved - k_further + ( r * k_word ), m_arena.constant( k_first_value + r, k_word ), k_word );

                out.m_stack.store(
                    k_saved - k_further + ( arch::k_rsp * k_word ),
                    m_arena.constant( ( c_emulator::k_entry_rsp - k_further ).value( ), k_word ), k_word );
                out.m_stack.store( c_emulator::k_entry_rsp - k_further, m_arena.constant( back, k_word ), k_word );

                return out;
            }

            [[nodiscard]] c_vm_entry entry( std::set< location_t > idle = { } ) {
                return { m_arena, m_machine, m_function, std::move( idle ) };
            }

        private:
            [[nodiscard]] state_t first( ) {
                auto out{ m_machine.entered( m_function ) };

                for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                    out.m_stack.store( k_saved + ( r * k_word ), out.m_gpr[ r ], k_word );

                // the VM's own numbers
                for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                    out.m_gpr[ r ] = m_arena.constant( 1, k_word );

                return out;
            }
        };

        void check_call( const emulation::c_program& image ) {
            entered_t  vm{ image };
            const auto back{ ( vm.m_function + 5U ).value( ) };
            auto       entry{ vm.entry( ) };

            std::ignore = entry.begin( vm.at( 0 ) );

            const auto call{ entry.call( vm.called( back ) ) };

            expect_true( "a call", call.has_value( ) );

            if ( !call )
                return;

            for ( const auto r : { arch::k_rcx, arch::k_rdx, k_rbx } )
                expect_true(
                    std::string{ "is given " } + arch::k_gpr_names[ r ],
                    call->m_gpr[ r ] == vm.m_arena.constant( k_first_value + r, k_word ) );

            expect_true( "nothing else is other", call->m_other.empty( ) );
            expect_true( "one that returns to no code", !entry.call( vm.called( 0x1234 ) ).has_value( ) );

            // it returns to what is read: which of two calls it is has to be known first
            auto       from_two{ vm.called( back ) };
            const auto either{ vm.m_arena.symbol( "either", k_word ) };

            from_two.m_stack.store( c_emulator::k_entry_rsp - k_further, either, k_word );

            const auto undecided{ entry.call( from_two ) };

            expect_true( "one of two", !undecided && undecided.error( ) == either );
        }

        /// @brief what is other in a call is left to chance on the way in, in the next try
        void check_idle( const emulation::c_program& image ) {
            constexpr auto k_flag{ 2UZ };

            entered_t  vm{ image };
            const auto back{ ( vm.m_function + 5U ).value( ) };
            auto       entry{ vm.entry( ) };
            auto       other{ vm.called( back ) };
            const auto flag{ devirt::recovery::blocks::k_flags[ k_flag ] };

            vm.m_first.m_flags.*flag = vm.m_arena.constant( 0, 1 );
            other.m_flags            = vm.m_first.m_flags;
            other.m_flags.*flag      = vm.m_arena.constant( 1, 1 );
            other.m_gpr[ k_rbx ]     = vm.m_arena.constant( 2, k_word );

            other.m_stack.store( k_kept - k_further, vm.m_arena.constant( 8, 1 ), 1 );

            std::ignore = entry.begin( vm.at( 0 ) );

            const auto call{ entry.call( other ) };

            const std::set< location_t > expected{ { location_t::e_where::gpr, k_rbx, k_word },
                                                   { location_t::e_where::flag, k_flag, 1 },
                                                   { location_t::e_where::stack, k_kept.value( ), 1 } };

            expect_true( "what is other in it", call && call->m_other == expected );

            if ( !call )
                return;

            expect_true( "it is not known to be idle", !entry.admits( *call ) );
            expect_true( "from then on it is", entry.admits( *call ) && entry.idle( ) == expected );

            const auto is_chance{ [ & ]( const symbolic::id_t e ) {
                const auto& n{ vm.m_arena.at( e ) };

                return n.m_kind == symbolic::e_kind::symbol && devirt::recovery::blocks::is_garbage( n.m_symbol );
            } };

            auto       next{ vm.entry( entry.idle( ) ) };
            const auto begun{ next.begin( vm.at( 0 ) ) };

            expect_true( "a register", is_chance( begun.m_gpr[ k_rbx ] ) );
            expect_true( "a flag", is_chance( begun.m_flags.*flag ) );
            expect_true( "a byte of the stack", !begun.m_stack.holds( k_kept ) && begun.m_stack.holds( k_kept + 1U ) );
            expect_true(
                "the rest is as it was",
                begun.m_gpr[ k_rsi ] == vm.m_first.m_gpr[ k_rsi ] && begun.m_flags.m_cf == vm.m_first.m_flags.m_cf );
        }

        /// @brief what a run is to leave alone where the function begins inside the VM
        void check_inner( const emulation::c_program& image ) {
            entered_t vm{ image };

            const auto inner_with{ [ & ]( std::set< location_t > idle ) {
                auto entry{ vm.entry( std::move( idle ) ) };

                std::ignore = entry.begin( vm.at( 0 ) );

                expect_true( "nothing is known before a call from inside", !entry.inner( ) );
                expect_true( "there is one", entry.call( vm.called( ( vm.m_function + 5U ).value( ) ) ).has_value( ) );

                return entry.inner( );
            } };

            const auto inner{ inner_with( { } ) };

            expect_true( "it is known", inner.has_value( ) );

            if ( !inner )
                return;

            expect_true( "by a register with an address of the stack", inner->m_base == k_rbp );
            expect_true( "how far down the VM is", inner->m_depth == k_own );
            expect_true( "where the return address is", inner->m_return == k_registers );
            expect_true( "a word the VM has", inner->m_held == std::vector{ ( k_saved - k_kept ) } );
            expect_true(
                "a register to keep", std::ranges::contains( inner->m_saved, std::pair{ k_rbx * k_word, k_rbx } ) );
            expect_true(
                "one that is not preserved",
                !std::ranges::contains( inner->m_saved, arch::k_rcx, []( const auto& saved ) {
                    return saved.second;
                } ) );

            const auto idle{ inner_with( { { location_t::e_where::gpr, k_rsi, k_word } } ) };

            expect_true(
                "a number that differs in each call does not identify it",
                idle && idle->m_registers.size( ) + 1 == inner->m_registers.size( ) );

            std::set< location_t > word{ };

            for ( std::uint8_t i{ }; i < k_word; ++i )
                word.insert( { location_t::e_where::stack, ( k_kept + i ).value( ), 1 } );

            const auto of_chance{ inner_with( word ) };

            expect_true( "nor does the VM have such a word", of_chance && of_chance->m_held.empty( ) );
        }

        /// @brief a condition decided by one value is decided in all others too
        void check_decided( const emulation::c_program& image ) {
            entered_t  vm{ image };
            auto&      a{ vm.m_arena };
            const auto number{ [ &a ]( const std::uint64_t v ) { return a.constant( v, k_word ); } };
            const auto condition{ a.compare( symbolic::e_kind::cmp_eq, a.symbol( "rcx", k_word ), number( 5 ) ) };

            auto state{ vm.m_first };

            state.m_gpr[ k_rbx ] = a.select( condition, number( 0x11 ), a.symbol( "rdx", k_word ) );
            state.m_stack.store( k_kept, a.select( condition, number( 0x22 ), number( 0x33 ) ), k_word );

            const devirt::recovery::blocks::choice_t to{ .m_of     = a.select( condition, number( 7 ), number( 9 ) ),
                                                         .m_values = { 7, 9 } };

            const auto yes{ vm.m_machine.decide( state, to, 0 ) };
            const auto no{ vm.m_machine.decide( state, to, 1 ) };

            expect_true( "a register, where it holds", yes.m_gpr[ k_rbx ] == number( 0x11 ) );
            expect_true( "where it does not", no.m_gpr[ k_rbx ] == a.symbol( "rdx", k_word ) );
            expect_true( "a word of the stack", no.m_stack.load( a, k_kept, k_word, std::nullopt ) == number( 0x33 ) );
        }

        constexpr std::uint32_t k_piece{ k_text + 0x100 };        ///< a second beginning in the program's own code
        constexpr std::uint32_t k_second_in{ k_vm_code + 0x100 }; ///< and how it enters the VM
        constexpr std::uint32_t k_first_handler{ k_vm_code + 0x200 };
        constexpr std::uint32_t k_second_handler{ k_vm_code + 0x300 };
        constexpr std::uint32_t k_first_bytecode{ k_vm_code + 0x800 };
        constexpr std::uint32_t k_second_bytecode{ k_vm_code + 0x808 };

        /// @brief mov rax, [ rbp + 70h ]; add rax, rax; lea rsp, [ rbp + 80h ]; mov rbp, [ rbp + 50h ]; ret
        const bytes_t k_doubles{ 0x48, 0x8B, 0x45, 0x70, 0x48, 0x03, 0xC0, 0x48, 0x8D, 0xA5,
                                 0x80, 0,    0,    0,    0x48, 0x8B, 0x6D, 0x50, 0xC3 };

        /// @brief as @ref to, in code that is to be at @p at
        void to_from(
            const std::uint32_t                         at,
            bytes_t&                                    code,
            const std::initializer_list< std::uint8_t > instruction,
            const std::uint32_t                         rva ) {
            to( code, instruction, rva - ( at - k_text ) );
        }

        /// @brief the function and the one at k_piece, each run by a VM: all registers on the stack, rbp at them, and
        ///        on to the handler its bytecode names, which are @p first and @p second
        [[nodiscard]] bytes_t two_in_vm( const bytes_t& first, const bytes_t& second ) {
            auto       out{ called( { } ) };
            const auto code_at{ [ &out ]( const std::uint32_t at, const bytes_t& code ) {
                std::ranges::copy( code, out.begin( ) + at );
            } };
            const auto enter{ [ & ](
                                  const std::uint32_t at, const std::uint32_t in, const std::uint32_t bytecode,
                                  const std::uint32_t handler ) {
                bytes_t jump{ };
                // push rax ... push r15; mov rbp, rsp; sub rsp, 80h
                bytes_t code{ 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51,
                              0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                              0x48, 0x8B, 0xEC, 0x48, 0x81, 0xEC, 0x80, 0,    0,    0 };

                to_from( at, jump, { 0xE9 }, in );
                to_from( in, code, { 0x48, 0x8B, 0x05 }, bytecode ); // mov rax, [ bytecode ]
                plain( code, { 0xFF, 0xE0 } );                       // jmp rax

                code_at( at, jump );
                code_at( in, code );
                put( out, bytecode, ( k_base + handler ).value( ) );
            } };

            enter( k_function.value( ), k_vm_code, k_first_bytecode, k_first_handler );
            enter( k_piece, k_second_in, k_second_bytecode, k_second_handler );

            code_at( k_first_handler, first );
            code_at( k_second_handler, second );

            return out;
        }

        /// @brief what the VM begins with where the program is elsewhere: the address of its bytecode is there too, a
        ///        number that only looks like it is not
        void check_moved( ) {
            constexpr std::uint64_t k_distance{ 0x5'0000'0000 };
            constexpr std::uint32_t k_from_code{ 0x200 }; ///< what the bytecode is: how far on the handler is
            constexpr std::uint64_t k_address{ ( k_base + k_first_bytecode ).value( ) };

            bytes_t jump{ };
            bytes_t code{ };

            to( jump, { 0xE9 }, k_vm_code );
            to_from( k_vm_code, code, { 0x48, 0x8D, 0x35 }, k_first_bytecode ); // lea rsi, [ bytecode ]
            plain( code, { 0x48, 0xBB } );                                      // mov rbx, the same as a number

            code.resize( code.size( ) + k_word );

            put( code, code.size( ) - k_word, k_address );

            plain( code, { 0x48, 0x63, 0x06 } );                         // movsxd rax, [ rsi ]
            to_from( k_vm_code, code, { 0x48, 0x8D, 0x15 }, k_vm_code ); // lea rdx, [ this code ]
            plain( code, { 0x48, 0x03, 0xC2 } );                         // add rax, rdx
            plain( code, { 0xFF, 0xE0 } );                               // jmp rax

            auto file{ called( jump ) };

            std::ranges::copy( code, file.begin( ) + k_vm_code );
            put( file, k_first_bytecode, k_from_code );

            const auto image{ emulation::c_program::load( file ) };
            const auto there{ image ? image->elsewhere( k_distance ) : std::nullopt };

            expect_true( "a program that may be moved", there.has_value( ) );

            if ( !there )
                return;

            const auto                     handler{ k_base + k_first_handler };
            const emulation::inner_entry_t entry{ .m_function  = k_base + k_function.value( ),
                                                  .m_at        = handler,
                                                  .m_registers = { { k_rsi, k_address }, { k_rbx, k_address } },
                                                  .m_base      = k_rbp };

            // this one never enters the VM
            auto plain_one{ entry };

            plain_one.m_function = k_base + k_other_function;

            const auto moved{ devirt::recovery::blocks::moved( std::array{ entry, plain_one }, *there, k_distance ) };

            expect_equal( "those that enter the VM there", std::to_string( moved.size( ) ), "1" );

            if ( moved.size( ) != 1 )
                return;

            expect_true(
                "its places are there", moved.front( ).m_function == entry.m_function + k_distance
                                            && moved.front( ).m_at == handler + k_distance );
            expect_true(
                "its address is, its number is not",
                moved.front( ).m_registers
                    == decltype( entry.m_registers ){ { k_rsi, k_address + k_distance }, { k_rbx, k_address } } );
        }

        /// @brief how the function of @p file is recovered where the one at k_piece is known
        [[nodiscard]] tried_t with_known( const bytes_t& file ) {
            const auto image{ emulation::c_program::load( file ) };

            if ( !image )
                return { .m_why = image.error( ) };

            const std::vector< devirt::vmprotect::vm_function_t > found{ { .m_head_rva = binary::c_rva{ k_piece } } };
            const devirt::recovery::blocks::c_vm_functions        known{ *image, found };

            expect_true(
                "where it begins", known.at( k_base + k_second_handler, k_base + k_second_bytecode )
                                       == image->address_of( found.front( ).m_head_rva ) );

            return tried_in( file, false, { .m_others = &known } );
        }

        /// @brief two paths to the same call. only the return address shows which one was taken
        void check_from_two_places( ) {
            constexpr std::uint32_t k_back{ k_first_handler + 0x80 };
            constexpr std::uint32_t k_other_back{ k_back + 0x20 };

            // lea rsp, [ rbp + 80h ]; mov rbp, [ rbp + 50h ]; sub rsp, 28h; test rdx, rdx; je other
            bytes_t first{ 0x48, 0x8D, 0xA5, 0x80, 0,    0,    0,    0x48, 0x8B, 0x6D,
                           0x50, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x85, 0xD2, 0x74, 0x09 };

            to_from( k_first_handler, first, { 0x48, 0x8D, 0x05 }, k_back );       // lea rax, [ back ]
            plain( first, { 0xEB, 0x07 } );                                        // jmp met
            to_from( k_first_handler, first, { 0x48, 0x8D, 0x05 }, k_other_back ); // other: lea rax, [ other back ]
            plain( first, { 0x50 } );                                              // met: push rax
            to_from( k_first_handler, first, { 0xE9 }, k_second_in );

            first.resize( k_back - k_first_handler );

            plain( first, { 0x48, 0x83, 0xC0, 0x01, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rax, 1; add rsp, 28h; ret

            first.resize( k_other_back - k_first_handler );

            plain( first, { 0x48, 0x83, 0xC0, 0x02, 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rax, 2; the same

            const auto got{ with_known( two_in_vm( first, k_doubles ) ) };

            expect_equal( "a call from two places: native", got.m_why, "" );
            expect_equal( "it is there for each", std::to_string( got.m_calls ), "2" );
        }

        /// @brief the protector calls pieces of its own by an instruction for that, a virtual function by none
        void check_called_directly( ) {
            // lea rsp, [ rbp + 80h ]; mov rbp, [ rbp + 50h ]; sub rsp, 28h
            bytes_t first{ 0x48, 0x8D, 0xA5, 0x80, 0, 0, 0, 0x48, 0x8B, 0x6D, 0x50, 0x48, 0x83, 0xEC, 0x28 };

            to_from( k_first_handler, first, { 0xE8 }, k_second_in );
            plain( first, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

            const auto got{ with_known( two_in_vm( first, k_doubles ) ) };

            expect_equal( "a direct call: native", got.m_why, "" );
            expect_equal( "it is a part of the function", std::to_string( got.m_calls ), "0" );
        }

        /// @brief which function a beginning inside the VM is known to be of
        void check_begins( ) {
            const auto file{ two_in_vm( { 0xC3 }, { 0xC3 } ) };

            // the second goes the way of the first
            auto       alike{ file };
            bytes_t    jump{ };
            const auto begins{ []( const bytes_t& program, const std::vector< std::uint32_t >& found ) {
                const auto image{ emulation::c_program::load( program ) };

                std::vector< devirt::vmprotect::vm_function_t > functions{ };

                functions.reserve( found.size( ) );

                for ( const auto at : found )
                    functions.push_back( { .m_head_rva = binary::c_rva{ at } } );

                const auto at{ image ? devirt::recovery::blocks::c_vm_functions{ *image, functions }.at(
                                           k_base + k_first_handler, k_base + k_first_bytecode )
                                     : std::nullopt };

                return at ? static_cast< std::uint32_t >( *at - k_base ) : 0U;
            } };

            to_from( k_piece, jump, { 0xE9 }, k_vm_code );
            std::ranges::copy( jump, alike.begin( ) + k_piece );

            expect_true( "of the one found", begins( file, { k_function.value( ) } ) == k_function.value( ) );
            expect_true( "of another it is not", begins( file, { k_piece } ) == 0 );
            expect_true(
                "of that one, not of a piece of its path",
                begins( file, { k_function.value( ), k_vm_code } ) == k_function.value( ) );
            expect_true( "of one of two", begins( alike, { k_function.value( ), k_piece } ) == 0 );
        }

        constexpr std::uint32_t k_third_handler{ k_vm_code + 0x400 };

        constexpr std::uint32_t k_build{ 19'045 };

        /// @brief what the loader of a program has left: the build of windows, as the PEB and the shared page have it
        [[nodiscard]] emulation::loader_t loader( ) {
            constexpr binary::c_address k_peb{ 0x7FF0'2000'0000 };

            emulation::process_region_t thread{ emulation::layout::k_teb, bytes_t( 0x100 ) };
            emulation::process_region_t process{ k_peb, bytes_t( 0x200 ) };
            emulation::process_region_t shared{ binary::windows::k_shared_data,
                                                bytes_t( binary::windows::k_shared_data_size ) };

            put( thread.m_bytes, binary::windows::k_teb_peb, k_peb );
            put( process.m_bytes, binary::windows::k_peb_build, static_cast< std::uint16_t >( k_build ) );
            put( shared.m_bytes, binary::windows::k_shared_data_build, k_build );

            return { .m_entry = k_function, .m_process = { thread, process, shared } };
        }

        /// @brief where the function begins if its first handler is @p looks, which goes on to the next one: the
        ///        handler and its bytecode
        /// @param further where the bytecode of that one is
        /// @param has_loader the program has one, as with protected imports
        [[nodiscard]] std::string begun(
            const bytes_t& looks, const std::uint32_t further, const bool has_loader = true ) {
            const auto goes_on{ []( const std::uint32_t at, bytes_t code, const std::uint32_t bytecode ) {
                to_from( at, code, { 0x48, 0x8B, 0x05 }, bytecode ); // mov rax, [ bytecode ]
                plain( code, { 0xFF, 0xE0 } );                       // jmp rax

                return code;
            } };

            auto file{ two_in_vm(
                goes_on( k_first_handler, looks, further ), goes_on( k_second_handler, { }, further + k_word ) ) };

            put( file, further, ( k_base + k_second_handler ).value( ) );
            put( file, further + k_word, ( k_base + k_third_handler ).value( ) );
            std::ranges::copy( k_doubles, file.begin( ) + k_third_handler );

            const auto program{ emulation::c_program::load( file ) };

            if ( !program )
                return program.error( );

            const auto image{ has_loader ? program->with_loader( loader( ), program->imports( ), { } ) : program };

            if ( !image )
                return image.error( );

            symbolic::c_arena arena{ };
            c_static_machine  machine{ arena, *image, nullptr, { } };
            const auto        path{ devirt::recovery::blocks::path_to_vm( machine, k_base + k_function.value( ) ) };

            return path ? std::format( "{:#x} {:#x}", path->m_state.m_rip - k_base, path->m_state.m_bytecode - k_base )
                        : "nowhere";
        }

        /// @brief in a program with a loader a function looks at its computer first, and begins after that
        void check_begins_later( ) {
            constexpr std::uint32_t k_far{ k_first_bytecode + 0x40 };

            const bytes_t looks{ 0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0, 0, 0 }; // mov rcx, gs:[ 60h ]
            const bytes_t reads{ 0x48, 0x8B, 0x0D, 0xF9, 0xCD, 0xFF, 0xFF };    // mov rcx, [ a variable ]
            const bytes_t forgets{ 0x48, 0xC7, 0x45, 0x10, 0, 0, 0, 0 };        // mov qword ptr [ rbp + 10h ], 0
            const bytes_t goes_down{ 0x48, 0x83, 0xED, 0x08 };                  // sub rbp, 8
            const bytes_t clears{ 0x48, 0xC7, 0x45, 0x20, 0, 0, 0, 0 };         // the same where r11 is
            const bytes_t drops_number{ 0x0F, 0x57, 0xC0 };                     // xorps xmm0, xmm0

            // mov rcx, [ rbp + 68h ]; mov cx, 1234h; mov [ rbp + 20h ], rcx: most of rdx
            const bytes_t partly{ 0x48, 0x8B, 0x4D, 0x68, 0x66, 0xB9, 0x34, 0x12, 0x48, 0x89, 0x4D, 0x20 };

            // mov rcx, [ rbp + 68h ]; sub rcx, [ rbp + 38h ]; mov [ rbp + 20h ], rcx: rdx - r8 where r11 is
            const bytes_t     compares{ 0x48, 0x8B, 0x4D, 0x68, 0x48, 0x2B, 0x4D, 0x38, 0x48, 0x89, 0x4D, 0x20 };
            const std::string first{ std::format( "{:#x} {:#x}", k_first_handler, k_first_bytecode ) };
            const std::string second{ std::format( "{:#x} {:#x}", k_second_handler, k_far ) };

            expect_equal( "behind the look", begun( looks, k_far ), second );
            expect_equal( "a program without a loader", begun( looks, k_far, false ), first );
            expect_equal( "still the same bytecode", begun( looks, k_first_bytecode + k_word ), first );
            expect_equal( "the program itself has done something", begun( reads, k_far ), first );
            expect_equal( "a register of the caller is gone", begun( forgets, k_far ), first );
            expect_equal( "the registers are not where they were", begun( goes_down, k_far ), first );
            expect_equal( "one that calls may change is gone", begun( clears, k_far ), second );
            expect_equal( "a number it was given is gone", begun( drops_number, k_far ), first );
            expect_equal( "the arguments are compared already", begun( compares, k_far ), first );
            expect_equal( "one is written over in part", begun( partly, k_far ), second );

            // @p code, and on if the flags say equal: else ret
            const auto if_equal{ []( bytes_t code, const std::uint32_t number ) {
                code.resize( code.size( ) + sizeof( number ) );

                put( code, code.size( ) - sizeof( number ), number );
                plain( code, { 0x74, 0x01, 0xC3 } );

                return code;
            } };

            // mov rcx, gs:[ 60h ]; movzx ecx, word ptr [ rcx + 120h ]; cmp ecx, number
            const bytes_t build{ 0x65, 0x48, 0x8B, 0x0C, 0x25, 0x60, 0, 0,    0,
                                 0x0F, 0xB7, 0x89, 0x20, 0x01, 0,    0, 0x81, 0xF9 };
            // mov ecx, [ the same in the shared page ]; cmp ecx, number
            const bytes_t shared_build{ 0x8B, 0x0C, 0x25, 0x60, 0x02, 0xFE, 0x7F, 0x81, 0xF9 };
            // mov ecx, [ the ticks there ]; cmp ecx, number
            const bytes_t ticks{ 0x8B, 0x0C, 0x25, 0x20, 0x03, 0xFE, 0x7F, 0x81, 0xF9 };
            // mov eax, 1; xor ecx, ecx; cpuid; cmp eax, number
            const bytes_t processor{ 0xB8, 0x01, 0, 0, 0, 0x33, 0xC9, 0x0F, 0xA2, 0x3D };

            const auto model{ emulation::computer_t{ }.m_processor( 1, 0 )[ 0 ] };

            expect_equal( "the build of windows is known", begun( if_equal( build, k_build ), k_far ), second );
            expect_equal( "it is no other", begun( if_equal( build, k_build + 1 ), k_far ), first );
            expect_equal( "in the shared page too", begun( if_equal( shared_build, k_build ), k_far ), second );
            expect_equal( "the time there is not", begun( if_equal( ticks, 0 ), k_far ), first );
            expect_equal( "the processor is known", begun( if_equal( processor, model ), k_far ), second );
        }

        /// @brief a piece of the protector's that was taken for a function: on no way there is a place of the program
        ///        where that would come back to
        void check_piece( ) {
            // lea rsp, [ rbp + 80h ]; mov rbp, [ rbp + 50h ]; push rdx
            bytes_t first{ 0x48, 0x8D, 0xA5, 0x80, 0, 0, 0, 0x48, 0x8B, 0x6D, 0x50, 0x52 };

            to_from( k_first_handler, first, { 0xE9 }, k_second_in );

            // mov rax, [ rbp + 70h ]; add rax, [ rbp + 80h ]; lea rsp, [ rbp + 88h ]; mov rbp, [ rbp + 50h ]; ret
            const auto got{ with_known(
                two_in_vm( first, { 0x48, 0x8B, 0x45, 0x70, 0x48, 0x03, 0x85, 0x80, 0,    0,    0,   0x48,
                                    0x8D, 0xA5, 0x88, 0,    0,    0,    0x48, 0x8B, 0x6D, 0x50, 0xC3 } ) ) };

            expect_equal( "a piece of the path: native", got.m_why, "" );
            expect_equal( "it is not called", std::to_string( got.m_calls ), "0" );
        }

        /// @brief a function whose VM calls another of the program and goes on at an old place of its own, from where
        ///        the code at @p further is jumped to; @p then: a handler the VM is entered for at k_second_in
        [[nodiscard]] tried_t leaving_behind_call( const std::uint32_t further, const bytes_t& then ) {
            constexpr std::uint32_t k_old_place{ k_text + 0x40 };

            // lea rsp, [ rbp + 80h ]; mov rbp, [ rbp + 50h ]; sub rsp, 28h
            bytes_t first{ 0x48, 0x8D, 0xA5, 0x80, 0, 0, 0, 0x48, 0x8B, 0x6D, 0x50, 0x48, 0x83, 0xEC, 0x28 };
            bytes_t old{ 0x90 };

            to_from( k_first_handler, first, { 0xE8 }, k_other_function );
            to_from( k_first_handler, first, { 0xE9 }, k_old_place );
            to_from( k_old_place, old, { 0xE9 }, further );

            auto file{ two_in_vm( first, then ) };

            std::ranges::copy( old, file.begin( ) + k_old_place );
            put( file, k_other_function, std::array< std::uint8_t, 4 >{ 0x8D, 0x41, 0x05, 0xC3 } ); // lea eax, ...; ret
            list_functions( file, { { k_text, k_piece }, { k_other_function, k_other_function + 4 } } );

            return tried_in( file );
        }

        /// @brief the VM goes on behind a call in what is left of the function's old code: that call does not come
        ///        back, unless the VM is entered from there
        void check_left_behind_call( ) {
            // mov rax, [ rbp + 70h ]; add rax, rax; lea rsp, [ rbp + 0A8h ]; mov rbp, [ rbp + 50h ]; ret
            const bytes_t doubles{ 0x48, 0x8B, 0x45, 0x70, 0x48, 0x03, 0xC0, 0x48, 0x8D, 0xA5,
                                   0xA8, 0,    0,    0,    0x48, 0x8B, 0x6D, 0x50, 0xC3 };

            // test edx, edx; je over; ret; over: ret
            const auto no_way_in{ leaving_behind_call( k_second_handler, { 0x85, 0xD2, 0x74, 0x01, 0xC3, 0xC3 } ) };
            const auto way_in{ leaving_behind_call( k_second_in, doubles ) };

            expect_equal( "left behind a call: native", no_way_in.m_why, "" );
            expect_equal( "left behind a call: it does not come back", std::to_string( no_way_in.m_lost ), "1" );
            expect_equal( "entered behind a call: native", way_in.m_why, "" );
            expect_equal( "entered behind a call: it comes back", std::to_string( way_in.m_lost ), "0" );
            expect_equal( "entered behind a call: it is there", std::to_string( way_in.m_calls ), "1" );
        }

    } // namespace

    static int run( ) {
        if ( const auto image{ emulation::c_program::load( called( { 0xC3 } ) ) } ) {
            check_call( *image );
            check_idle( *image );
            check_inner( *image );
            check_decided( *image );
        }
        else {
            expect_equal( "the image", image.error( ), "" );
        }

        check_moved( );
        check_from_two_places( );
        check_called_directly( );
        check_begins( );
        check_begins_later( );
        check_piece( );
        check_left_behind_call( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
