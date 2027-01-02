#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <optional>
#include <random>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "check.hpp"
#include "emulation/processor/machine.hpp"

namespace devmp::tests {

    namespace {

        using arch::c_register_set;
        using emulation::e_register;

        using bytes_t = std::vector< std::uint8_t >;

        constexpr binary::c_address k_code{ 0x10000 };
        constexpr binary::c_address k_data{ 0x20000 };
        constexpr std::size_t       k_xmm_count{ 16 };

        /// CF, PF, AF, ZF, SF, OF
        constexpr std::array< std::uint64_t, 6 > k_flags{ 0x1, 0x4, 0x10, 0x40, 0x80, 0x800 };

        struct state_t {
            arch::gprs_t                                  m_gpr{ };
            std::array< emulation::xmm_t, k_xmm_count >   m_xmm{ };
            std::uint64_t                                 m_flags{ };
            std::array< std::uint8_t, emulation::k_page > m_data{ };
        };

        class c_processor {
        public:
            explicit c_processor( const std::span< const std::uint8_t > code )
                : m_size{ code.size( ) },
                  m_ready{
                      m_machine.map(
                          k_code, emulation::k_page, emulation::k_read | emulation::k_write | emulation::k_execute )
                      && m_machine.map( k_data, emulation::k_page, emulation::k_read | emulation::k_write )
                      && m_machine.write( k_code, code ) } {}

            /// @brief the state after @p steps instructions, none if one of them fails
            [[nodiscard]] std::optional< state_t > run( const state_t& before, const std::uint64_t steps = 1 ) {
                for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
                    m_machine.set_gpr( i, before.m_gpr[ i ] );

                for ( std::size_t i{ }; i < k_xmm_count; ++i )
                    m_machine.set_xmm( i, before.m_xmm[ i ] );

                m_machine.set( e_register::flags, before.m_flags );

                if ( !m_ready || !m_machine.write( k_data, before.m_data ) )
                    return std::nullopt;

                const auto ran{ m_machine.run(
                    { .m_from = k_code, .m_until = k_code + m_size, .m_max_steps = steps, .m_record = true } ) };

                if ( ran.m_steps.empty( )
                     || ( ran.m_fault.m_kind != emulation::e_fault::none
                          && ran.m_fault.m_kind != emulation::e_fault::step_limit ) )
                    return std::nullopt;

                state_t after{ .m_gpr = m_machine.gprs( ), .m_flags = m_machine.reg( e_register::flags ) };

                for ( std::size_t i{ }; i < k_xmm_count; ++i )
                    after.m_xmm[ i ] = m_machine.xmm( i );

                return m_machine.read( k_data, after.m_data ) ? std::optional{ after } : std::nullopt;
            }

        private:
            emulation::c_machine m_machine{ };
            std::size_t          m_size;
            bool                 m_ready{ };
        };

        /// @brief a state whose every register points into the page of data
        [[nodiscard]] state_t random_state( std::mt19937_64& next ) {
            state_t out{ .m_flags = arch::k_user_flags | ( next( ) & arch::k_arithmetic_flags ) };

            for ( auto& r : out.m_gpr )
                r = ( k_data + 0x200 + ( next( ) & 0xBFF ) ).value( );

            for ( auto& x : out.m_xmm )
                x = { next( ), next( ) };

            for ( auto& b : out.m_data )
                b = static_cast< std::uint8_t >( next( ) );

            return out;
        }

        [[nodiscard]] std::uint64_t flags_written( const arch::x64::writes_t& w ) {
            const std::array written{ w.m_cf, w.m_pf, w.m_af, w.m_zf, w.m_sf, w.m_of };
            std::uint64_t    out{ };

            for ( std::size_t i{ }; i < written.size( ); ++i )
                out |= written[ i ] ? k_flags[ i ] : 0;

            return out;
        }

        /// @brief whether register @p r, a general one or then an xmm one, is the same in the two states
        [[nodiscard]] bool same_register( const state_t& a, const state_t& b, const std::size_t r ) {
            return r < arch::k_gpr_count ? a.m_gpr[ r ] == b.m_gpr[ r ]
                                         : a.m_xmm[ r - arch::k_gpr_count ] == b.m_xmm[ r - arch::k_gpr_count ];
        }

        /// @brief the registers that differ between the two states
        [[nodiscard]] c_register_set changed( const state_t& a, const state_t& b ) {
            c_register_set out{ };

            for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
                if ( a.m_gpr[ i ] != b.m_gpr[ i ] )
                    out |= c_register_set::gpr( i );

            for ( std::size_t i{ }; i < k_xmm_count; ++i )
                if ( a.m_xmm[ i ] != b.m_xmm[ i ] )
                    out |= c_register_set::xmm( i );

            return out;
        }

        void check_effects( const std::string& name, const bytes_t& code ) {
            constexpr int k_trials{ 24 };

            const auto i{ arch::x64::decode( code ) };

            expect_true( name + ": decodes whole", i && i->m_length == code.size( ) );

            if ( !i )
                return;

            c_processor     processor{ code };
            std::mt19937_64 next{ 0xDEC0DEULL };
            int             ran{ };
            c_register_set  beyond_written{ };
            c_register_set  beyond_read{ };
            bool            flags_beyond{ };

            for ( int trial{ }; trial < k_trials; ++trial ) {
                const auto before{ random_state( next ) };
                const auto after{ processor.run( before ) };

                if ( !after )
                    continue; // a division that overflows

                ++ran;
                beyond_written |= changed( before, *after ) - i->m_writes.m_registers;

                flags_beyond = flags_beyond
                            || ( ( before.m_flags ^ after->m_flags )
                                 & arch::k_arithmetic_flags
                                 & ~flags_written( i->m_writes ) );

                const auto other{ random_state( next ) };

                for ( std::size_t r{ }; r < arch::k_gpr_count + k_xmm_count; ++r ) {
                    const auto vector{ r >= arch::k_gpr_count };
                    const auto one{ vector ? c_register_set::xmm( r - arch::k_gpr_count ) : c_register_set::gpr( r ) };

                    if ( i->m_reads.meets( one ) )
                        continue;

                    auto varied{ before };

                    if ( vector )
                        varied.m_xmm[ r - arch::k_gpr_count ] = other.m_xmm[ r - arch::k_gpr_count ];
                    else
                        varied.m_gpr[ r ] = other.m_gpr[ r ];

                    const auto then{ processor.run( varied ) };

                    if ( !then
                         || !( changed( *then, *after ) - one ).empty( )
                         || then->m_data != after->m_data
                         // written, and yet each run left what it was given: the old value went through
                         || ( i->m_writes.m_registers.meets( one )
                              && same_register( before, *after, r )
                              && same_register( varied, *then, r ) )
                         || ( ( then->m_flags ^ after->m_flags ) & arch::k_arithmetic_flags ) != 0 )
                        beyond_read |= one;
                }
            }

            expect_true( name + ": ran", ran != 0 );
            expect_true(
                std::format( "{}: writes {:#x} more", name, beyond_written.bits( ) ), beyond_written.empty( ) );
            expect_true( std::format( "{}: reads {:#x} more", name, beyond_read.bits( ) ), beyond_read.empty( ) );
            expect_true( name + ": writes no more flags", !flags_beyond );
        }

        void check_all_effects( ) {
            check_effects( "mov rcx, rdx", { 0x48, 0x89, 0xD1 } );
            check_effects( "mov cl, dh", { 0x88, 0xF1 } );
            check_effects( "mov ah, cl", { 0x88, 0xCC } );
            check_effects( "mov eax, [ rcx + rdx - 20000h ]", { 0x8B, 0x84, 0x11, 0x00, 0x00, 0xFE, 0xFF } );
            check_effects( "mov [ ecx ], edx", { 0x67, 0x89, 0x11 } );
            check_effects( "lea rax, [ r8 + r9 * 4 ]", { 0x4B, 0x8D, 0x04, 0x88 } );
            check_effects( "add [ rcx ], rax", { 0x48, 0x01, 0x01 } );
            check_effects( "adc eax, ecx", { 0x11, 0xC8 } );
            check_effects( "cmp rax, [ rbx ]", { 0x48, 0x3B, 0x03 } );
            check_effects( "push r11", { 0x41, 0x53 } );
            check_effects( "pop qword [ rsp + 8 ]", { 0x8F, 0x44, 0x24, 0x08 } );
            check_effects( "xchg rcx, rdx", { 0x48, 0x87, 0xD1 } );
            check_effects( "xadd [ rcx ], rdx", { 0x48, 0x0F, 0xC1, 0x11 } );
            check_effects( "imul rcx, rdx, 7", { 0x48, 0x6B, 0xCA, 0x07 } );
            check_effects( "imul rcx", { 0x48, 0xF7, 0xE9 } );
            check_effects( "mul cl", { 0xF6, 0xE1 } );
            check_effects( "div ecx", { 0xF7, 0xF1 } );
            check_effects( "setz cl", { 0x0F, 0x94, 0xC1 } );
            check_effects( "cmovc ecx, edx", { 0x0F, 0x42, 0xCA } );
            check_effects( "bswap r10", { 0x49, 0x0F, 0xCA } );
            check_effects( "shl rdx, cl", { 0x48, 0xD3, 0xE2 } );
            check_effects( "bt rcx, rdx", { 0x48, 0x0F, 0xA3, 0xD1 } );
            check_effects( "bts ecx, 5", { 0x0F, 0xBA, 0xE9, 0x05 } );
            check_effects( "btr rcx, rdx", { 0x48, 0x0F, 0xB3, 0xD1 } );
            check_effects( "btc rcx, rdx", { 0x48, 0x0F, 0xBB, 0xD1 } );
            check_effects( "bsf ecx, edx", { 0x0F, 0xBC, 0xCA } );
            check_effects( "bsr rcx, rdx", { 0x48, 0x0F, 0xBD, 0xCA } );
            check_effects( "tzcnt ecx, edx", { 0xF3, 0x0F, 0xBC, 0xCA } );
            check_effects( "lzcnt rcx, rdx", { 0xF3, 0x48, 0x0F, 0xBD, 0xCA } );
            check_effects( "popcnt ecx, edx", { 0xF3, 0x0F, 0xB8, 0xCA } );
            check_effects( "rcl ecx, 3", { 0xC1, 0xD1, 0x03 } );
            check_effects( "rcr rdx, cl", { 0x48, 0xD3, 0xDA } );
            check_effects( "shld rcx, rdx, 9", { 0x48, 0x0F, 0xA4, 0xD1, 0x09 } );
            check_effects( "shrd edx, eax, cl", { 0x0F, 0xAD, 0xC2 } );
            check_effects( "lock cmpxchg [ rcx ], rdx", { 0xF0, 0x48, 0x0F, 0xB1, 0x11 } );
            check_effects( "cmpxchg ecx, edx", { 0x0F, 0xB1, 0xD1 } );
            check_effects( "cbw", { 0x66, 0x98 } );
            check_effects( "cwde", { 0x98 } );
            check_effects( "cdqe", { 0x48, 0x98 } );
            check_effects( "cwd", { 0x66, 0x99 } );
            check_effects( "cdq", { 0x99 } );
            check_effects( "cqo", { 0x48, 0x99 } );
            check_effects( "lahf", { 0x9F } );
            check_effects( "sahf", { 0x9E } );
            check_effects( "clc", { 0xF8 } );
            check_effects( "stc", { 0xF9 } );
            check_effects( "cmc", { 0xF5 } );
            check_effects( "movsb", { 0xA4 } );
            check_effects( "movsq", { 0x48, 0xA5 } );
            check_effects( "stosd", { 0xAB } );
            check_effects( "nop eax", { 0x0F, 0x1F, 0xC0 } );
            check_effects( "pushfq", { 0x9C } );
            check_effects( "movd xmm0, ecx", { 0x66, 0x0F, 0x6E, 0xC1 } );
            check_effects( "movq rdx, xmm3", { 0x66, 0x48, 0x0F, 0x7E, 0xDA } );
            check_effects( "paddd xmm1, xmm2", { 0x66, 0x0F, 0xFE, 0xCA } );
            check_effects( "pshufd xmm1, xmm2, 1Bh", { 0x66, 0x0F, 0x70, 0xCA, 0x1B } );
            check_effects( "pmovmskb eax, xmm5", { 0x66, 0x0F, 0xD7, 0xC5 } );
        }

        /// @brief the fields that replace looking at the bytes
        void check_fields( ) {
            using namespace arch::x64;

            const auto is{ []( const std::string& name, const bytes_t& code, const auto& holds ) {
                const auto i{ decode( code ) };

                expect_true( name, i && i->m_length == code.size( ) && holds( *i ) );
            } };
            const auto string{ []( const e_mnemonic m, const int bits, const e_repeat repeat ) {
                return [ = ]( const instruction_t& i ) {
                    return i.m_mnemonic == m
                        && i.m_operand_bits == bits
                        && i.m_repeat == repeat
                        && i.m_operands[ 0 ].m_base == register_t{ e_register_class::general, 7, 64, 0 };
                };
            } };

            is( "movsb", { 0xA4 }, string( e_mnemonic::movs, 8, e_repeat::none ) );
            is( "rep movsw", { 0xF3, 0x66, 0xA5 }, string( e_mnemonic::movs, 16, e_repeat::rep ) );
            is( "rep movsd", { 0xF3, 0xA5 }, string( e_mnemonic::movs, 32, e_repeat::rep ) );
            is( "rep movsq", { 0xF3, 0x48, 0xA5 }, string( e_mnemonic::movs, 64, e_repeat::rep ) );
            is( "repne stosb", { 0xF2, 0xAA }, string( e_mnemonic::stos, 8, e_repeat::repne ) );
            is( "rep stosq", { 0xF3, 0x48, 0xAB }, string( e_mnemonic::stos, 64, e_repeat::rep ) );
            is( "movsd xmm0, xmm1 is no string", { 0xF2, 0x0F, 0x10, 0xC1 },
                []( const instruction_t& i ) { return i.m_mnemonic == e_mnemonic::other; } );
            is( "prefetcht2 [ r9 ] does nothing", { 0x41, 0x0F, 0x18, 0x19 },
                []( const instruction_t& i ) { return i.m_mnemonic == e_mnemonic::nop; } );
            is( "prefetchw [ rcx ] does nothing", { 0x0F, 0x0D, 0x09 },
                []( const instruction_t& i ) { return i.m_mnemonic == e_mnemonic::nop; } );
            is( "vzeroupper writes nothing anyone keeps", { 0xC5, 0xF8, 0x77 }, []( const instruction_t& i ) {
                return i.m_mnemonic == e_mnemonic::nop && i.m_writes.m_registers.empty( );
            } );
            is( "lfence does nothing", { 0x0F, 0xAE, 0xE8 },
                []( const instruction_t& i ) { return i.m_mnemonic == e_mnemonic::nop; } );
            is( "sfence", { 0x0F, 0xAE, 0xF8 },
                []( const instruction_t& i ) { return i.m_mnemonic == e_mnemonic::sfence; } );
            is( "repe cmpsw", { 0xF3, 0x66, 0xA7 }, []( const instruction_t& i ) {
                return i.m_mnemonic == e_mnemonic::cmps && i.m_operand_bits == 16 && i.m_repeat == e_repeat::rep;
            } );
            is( "repne scasb", { 0xF2, 0xAE }, []( const instruction_t& i ) {
                return i.m_mnemonic == e_mnemonic::scas && i.m_operand_count == 2 && i.m_repeat == e_repeat::repne;
            } );
            is( "movsb of 32-bit addresses", { 0x67, 0xA4 },
                []( const instruction_t& i ) { return i.m_operands[ 0 ].m_address_bits == 32; } );
            is( "mov rax, gs:[ 60h ]", { 0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0, 0, 0 },
                []( const instruction_t& i ) { return i.m_segment == e_segment::gs; } );
            is( "mov rax, fs:[ rcx ]", { 0x64, 0x48, 0x8B, 0x01 },
                []( const instruction_t& i ) { return i.m_segment == e_segment::fs; } );
            is( "mov rax, [ rcx ]", { 0x48, 0x8B, 0x01 },
                []( const instruction_t& i ) { return i.m_segment == e_segment::none; } );
            is( "cs changes nothing", { 0x2E, 0x48, 0x8B, 0x01 },
                []( const instruction_t& i ) { return i.m_segment == e_segment::none; } );

            const auto widened{ []( const int bits ) {
                return [ = ]( const instruction_t& i ) {
                    return i.m_mnemonic == e_mnemonic::cdqe && i.m_operand_bits == bits;
                };
            } };

            is( "cbw", { 0x66, 0x98 }, widened( 16 ) );
            is( "cwde", { 0x98 }, widened( 32 ) );
            is( "cdqe", { 0x48, 0x98 }, widened( 64 ) );
            is( "cdqe, REX.W over 66", { 0x66, 0x48, 0x98 }, widened( 64 ) );

            const auto leaves{ []( const bool to_value ) {
                return [ = ]( const instruction_t& i ) { return i.jumps_to_value( ) == to_value; };
            } };

            is( "ret", { 0xC3 }, leaves( true ) );
            is( "ret 8", { 0xC2, 8, 0 }, leaves( true ) );
            is( "jmp rax", { 0xFF, 0xE0 }, leaves( true ) );
            is( "jmp [ rip ]", { 0xFF, 0x25, 0, 0, 0, 0 }, leaves( true ) );
            is( "jmp +0", { 0xE9, 0, 0, 0, 0 }, leaves( false ) );
            is( "call rax", { 0xFF, 0xD0 }, leaves( false ) );

            const auto relative{ []( const std::uint8_t offset, const std::uint8_t size ) {
                return [ = ]( const instruction_t& i ) {
                    return i.m_relative.m_offset == offset && i.m_relative.m_size == size;
                };
            } };

            is( "jz short", { 0x74, 0x10 }, relative( 1, 1 ) );
            is( "jz near", { 0x0F, 0x84, 1, 2, 3, 4 }, relative( 2, 4 ) );
            is( "call near", { 0xE8, 1, 2, 3, 4 }, relative( 1, 4 ) );
            is( "lea rax, [ rip + 4030201h ]", { 0x48, 0x8D, 0x05, 1, 2, 3, 4 }, relative( 3, 4 ) );
            is( "mov dword [ rip + 4030201h ], 8070605h", { 0xC7, 0x05, 1, 2, 3, 4, 5, 6, 7, 8 }, relative( 2, 4 ) );
            is( "mov eax, [ rcx + 4030201h ]", { 0x8B, 0x81, 1, 2, 3, 4 }, relative( 0, 0 ) );

            const auto first{ []( const register_t want ) {
                return [ = ]( const instruction_t& i ) { return i.m_operands[ 0 ].m_register == want; };
            } };

            is( "bh", { 0x88, 0xDF }, first( { e_register_class::general, 3, 8, 8 } ) );
            is( "sil", { 0x40, 0x88, 0xDE }, first( { e_register_class::general, 6, 8, 0 } ) );
            is( "xmm9", { 0x44, 0x0F, 0x28, 0xC8 }, first( { e_register_class::vector, 9, 128, 0 } ) );
            is( "ymm1 is no xmm register", { 0xC5, 0xFD, 0x6F, 0xC8 }, []( const instruction_t& i ) {
                const auto& r{ i.m_operands[ 0 ].m_register };

                return r.m_class == e_register_class::vector && r.m_bits == 256 && !r.xmm( );
            } );
        }

        /// @brief every register through each instruction that takes one
        void check_encoder( ) {
            using arch::e_gpr;

            constexpr std::uint64_t k_value{ 0x1122'3344'5566'7788 };

            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
                if ( r == arch::k_rsp )
                    continue;

                const auto  reg{ static_cast< e_gpr >( r ) };
                const auto  value{ k_value + r };
                const auto* name{ arch::k_gpr_names[ r ] };

                arch::x64::c_encoder code{ };

                // the call goes to the ret behind it, which comes back to the instruction after the call
                const auto back{ k_code + 48 };

                code.move_rsp( -0x40 ).move( reg, value ).store_on_stack( 0x18, reg ).move( reg, back.value( ) );
                code.call( reg ).move_rsp( 0x30 ).pad( 48 );

                expect_true( std::format( "{}: fits", name ), code.bytes( ).size( ) == 48 );

                code.ret( );

                c_processor     processor{ code.bytes( ) };
                std::mt19937_64 next{ r };
                const auto      before{ random_state( next ) };
                const auto      after{ processor.run( before, 7 ) };

                expect_true( std::format( "{}: runs", name ), after.has_value( ) );

                if ( !after )
                    continue;

                const auto at{ before.m_gpr[ arch::k_rsp ] - 0x40 + 0x18 - k_data.value( ) };

                expect_true(
                    std::format( "{}: stored", name ), binary::read< std::uint64_t >( after->m_data, at ) == value );
                expect_true( std::format( "{}: called", name ), after->m_gpr[ r ] == back.value( ) );
                expect_true(
                    std::format( "{}: rsp", name ), after->m_gpr[ arch::k_rsp ] == before.m_gpr[ arch::k_rsp ] - 0x10 );
            }

            arch::x64::c_encoder padded{ };

            expect_true( "nothing is cut", padded.ret( ).ret( ).pad( 1 ).bytes( ).size( ) == 2 );
            expect_true( "int3 fills", std::ranges::contains( padded.pad( 3 ).bytes( ), arch::x64::k_int3 ) );
        }

        /// @brief the instructions that use the slot of an import, read back by the decoder
        void check_uses_of_imports( ) {
            using arch::x64::e_control_flow;

            constexpr binary::c_rva k_at{ 0x1000 };
            constexpr binary::c_rva k_slot{ 0x2F008 };

            const auto names_slot{ [ & ]( const arch::x64::instruction_t& i, const arch::x64::operand_t& by ) {
                return by.rip_relative( )
                    && i.m_length + static_cast< std::uint64_t >( by.m_displacement ) == std::uint64_t{ k_slot - k_at };
            } };

            const auto call{ arch::x64::decode( *arch::x64::call_through( k_at, k_slot ) ) };
            const auto jump{ arch::x64::decode( *arch::x64::jump_through( k_at, k_slot ) ) };

            expect_true(
                "a call through a slot",
                call && call->m_flow == e_control_flow::call && names_slot( *call, call->m_operands[ 0 ] ) );
            expect_true(
                "a jump through a slot", jump
                                             && jump->m_flow == e_control_flow::unconditional_branch
                                             && names_slot( *jump, jump->m_operands[ 0 ] ) );

            for ( std::uint8_t r{ }; r < arch::k_gpr_count; ++r ) {
                const auto load{
                    arch::x64::decode( *arch::x64::load_through( k_at, static_cast< arch::e_gpr >( r ), k_slot ) ) };

                const auto to{ load ? load->m_operands[ 0 ].m_register.gpr( ) : std::nullopt };

                expect_true(
                    std::format( "a load of a slot to {}", arch::k_gpr_names[ r ] ),
                    to && to->m_index == r && to->m_bits == 64 && names_slot( *load, load->m_operands[ 1 ] ) );
            }
        }

        [[nodiscard]] int run( ) {
            check_all_effects( );
            check_fields( );
            check_encoder( );
            check_uses_of_imports( );

            return summary( );
        }

    } // namespace

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
