#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <format>
#include <intrin.h>
#include <memory>
#include <optional>
#include <source_location>
#include <span>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>
#include <windows.h>
// after windows.h, which it needs
#include <psapi.h>

#include "arch/registers.hpp"
#include "check.hpp"
#include "emulation/processor/host_processor.hpp"
#include "emulation/processor/machine.hpp"

namespace devmp::tests {

    namespace {

        using namespace emulation;

        using bytes_t = std::vector< std::uint8_t >;

        constexpr binary::c_address k_code{ 0x10000 };
        constexpr binary::c_address k_data{ 0x20000 };
        constexpr binary::c_address k_stub{ 0x30000 };
        constexpr binary::c_address k_nothing{ 0x40000 };
        constexpr binary::c_address k_end{ 0x50000 }; ///< not mapped: a run ends before it would fetch there
        constexpr auto              k_stack{ k_data + 0x800 };

        constexpr std::array k_modes{ e_mode::record, e_mode::count_instructions, e_mode::count_blocks };

        /// @brief counts a check of @p value, named after its line; the value, for what makes sense only when it holds
        bool check( const bool value, const std::source_location where = std::source_location::current( ) ) {
            expect_true( std::format( "line {}", where.line( ) ), value );

            return value;
        }

        [[nodiscard]] std::array< std::uint32_t, 4 > some_processor(
            const std::uint32_t leaf, const std::uint32_t subleaf ) {
            return { leaf + 1, subleaf + 2, 3, 4 };
        }

        /// @brief a machine with code at k_code, a page of data that is the stack too, and a page of ret
        struct setup_t {
            bytes_t   m_code;
            bytes_t   m_rets;
            c_machine m_machine;

            explicit setup_t( bytes_t code, const machine_options_t& options = { } )
                : m_code{ std::move( code ) },
                  m_rets( k_page, 0xC3 ),
                  m_machine{ options } {
                check( m_machine.map( k_code, m_code, k_read | k_write | k_execute ) );
                check( m_machine.map( k_stub, m_rets, k_read | k_execute ) );
                check( m_machine.map( k_data, k_page, k_read | k_write ) );
                m_machine.add_code( k_code, k_code + m_code.size( ) );
                enter( );
            }

            void enter( ) {
                m_machine.set( e_register::rsp, k_stack );

                check( m_machine.put( k_stack, k_end.value( ) ) );
            }

            [[nodiscard]] run_t run( const std::uint64_t most = 1000 ) {
                return m_machine.run( { .m_from = k_code, .m_until = k_end, .m_max_steps = most, .m_record = true } );
            }
        };

        void memory( ) {
            c_machine m{ };

            check( m.map( k_data, k_page, k_read | k_write ) );
            check( !m.map( k_data, k_page, k_read ) );
            check( m.put( k_data + 8, std::uint32_t{ 0x1122'3344 } ) );
            check( m.get< std::uint64_t >( k_data + 8 ) == 0x1122'3344 );
            check( m.get< std::uint8_t >( k_data + 9 ) == 0x33 );
            check( !m.get< std::uint32_t >( k_data + k_page - 2 ) );
            check( !m.put( k_nothing, 1 ) );
            check( m.unmap( k_data, k_page ) );
            check( !m.get< std::uint8_t >( k_data ) );

            m.set( e_register::r11, 7 );
            m.set_xmm( 3, { 5, 6 } );

            check( m.reg( e_register::r11 ) == 7 && m.gprs( )[ 11 ] == 7 );
            check( m.xmm( 3 ) == xmm_t{ 5, 6 } );
        }

        /// push rcx; pop rax; add al, 1; mov [k_data], ax; ret
        const bytes_t k_plain{ 0x51, 0x58, 0x04, 0x01, 0x66, 0x89, 0x04, 0x25, 0x00, 0x00, 0x02, 0x00, 0xC3 };

        void recorded( ) {
            setup_t s{ k_plain };

            s.m_machine.set( e_register::rcx, 0x1234 );

            const auto r{ s.run( ) };

            check( r.m_fault.m_kind == e_fault::none && !r.m_stopped );
            check( s.m_machine.reg( e_register::rax ) == 0x1235 );
            check( s.m_machine.steps_run( ) == 5 );

            if ( !check( r.m_steps.size( ) == 5 ) || !check( r.m_accesses.size( ) == 4 ) )
                return;

            // the registers just before the step
            check( r.m_steps[ 0 ].rsp( ) == k_stack && r.m_steps[ 1 ].rsp( ) == k_stack - 8 );
            check( r.m_steps[ 1 ].m_gpr[ 0 ] == 0 && r.m_steps[ 2 ].m_gpr[ 0 ] == 0x1234 );
            check( r.m_steps[ 3 ].m_address == k_code + 4 && r.m_steps[ 3 ].m_length == 8 );
            check( r.m_steps[ 3 ].m_bytes[ 1 ] == 0x89 );

            const auto& push{ r.m_accesses[ 0 ] };
            const auto& pop{ r.m_accesses[ 1 ] };
            const auto& store{ r.m_accesses[ 2 ] };

            check( push.m_write && push.m_step == 0 && push.m_address == k_stack - 8 && push.m_value == 0x1234 );
            check( !pop.m_write && pop.m_step == 1 && pop.m_size == 8 && pop.m_value == 0x1234 );
            check( store.m_write && store.m_step == 3 && store.m_size == 2 && store.m_value == 0x1235 );
            check( r.m_accesses[ 3 ].m_step == 4 && r.m_accesses[ 3 ].m_value == k_end.value( ) );

            s.enter( );

            const auto quiet{ s.m_machine.run( { .m_from = k_code, .m_until = k_end, .m_max_steps = 1000 } ) };

            check( quiet.m_steps.empty( ) && quiet.m_accesses.empty( ) && s.m_machine.steps_run( ) == 5 );
        }

        void counted( ) {
            for ( const auto mode : k_modes ) {
                setup_t    s{ k_plain, { .m_mode = mode } };
                const auto blocks{ mode == e_mode::count_blocks };

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( s.m_machine.steps_run( ) == ( blocks ? 1U : 5U ) );

                // just enough, and one too few
                s.enter( );

                check( s.run( blocks ? 1 : 5 ).m_fault.m_kind == e_fault::none );

                s.enter( );

                const auto short_of{ s.run( blocks ? 0 : 4 ) };

                check( short_of.m_fault.m_kind == e_fault::step_limit && short_of.m_reason.empty( ) );
            }
        }

        void faults( ) {
            for ( const auto mode : k_modes ) {
                // mov eax, [rcx]
                setup_t s{ { 0x90, 0x8B, 0x01, 0xC3 }, { .m_mode = mode } };

                s.m_machine.set( e_register::rcx, k_nothing + 4 );

                const auto read{ s.run( ) };

                check( read.m_fault.m_kind == e_fault::unmapped_read && unmapped( read.m_fault ) );
                check( read.m_fault.m_address == k_nothing + 4 && read.m_fault.m_size == 4 );
                // no hook per instruction: only the block is known
                check( read.m_fault.m_rip == ( mode == e_mode::record ? k_code + 1 : k_code ) );
                check( !read.m_reason.empty( ) );
                check( past( read.m_fault, k_nothing ) == 4 );

                // an address in the upper half
                constexpr binary::c_address k_upper{ 0xFFFF'FFFF'FFFF'F008 };

                setup_t n{ { 0x8B, 0x01, 0xC3 }, { .m_mode = mode } };

                n.m_machine.set( e_register::rcx, k_upper );

                check( n.run( ).m_fault.m_address == k_upper );

                // mov [rcx], al
                setup_t w{ { 0x88, 0x01, 0xC3 }, { .m_mode = mode } };

                w.m_machine.set( e_register::rcx, k_nothing );

                check( w.run( ).m_fault.m_kind == e_fault::unmapped_write );

                // jmp rcx
                setup_t f{ { 0xFF, 0xE1 }, { .m_mode = mode } };

                f.m_machine.set( e_register::rcx, k_nothing );

                const auto fetch{ f.run( ) };

                check( fetch.m_fault.m_kind == e_fault::unmapped_fetch && fetch.m_fault.m_address == k_nothing );

                // ud2
                setup_t u{ { 0x0F, 0x0B }, { .m_mode = mode } };

                check( u.run( ).m_fault.m_kind == e_fault::cpu_exception );

                // Unicorn stops at hlt without an error
                setup_t h{ { 0xF4 }, { .m_mode = mode } };

                check( h.run( ).m_fault.m_kind == e_fault::not_returned );
            }
        }

        /// @brief finds the instruction that has raised an exception
        void trapped( ) {
            using arch::e_trap;

            const std::vector< std::pair< e_trap, bytes_t > > k_cases{
                { e_trap::fail_fast, { 0xCD, 0x29, 0x0F, 0x0B } },                // int 29h; ud2
                { e_trap::fail_fast, { 0xCD, 0x29, 0xF7, 0xF1 } },                // int 29h; div ecx
                { e_trap::breakpoint, { 0xCC, 0x0F, 0x0B } },                     // int3; ud2
                { e_trap::undefined, { 0xEB, 0x02, 0xCD, 0x29, 0x0F, 0x0B } },    // jmp $+4; int 29h; ud2
                { e_trap::undefined, { 0xEB, 0x01, 0xCC, 0x0F, 0x0B } },          // jmp $+3; int3; ud2
                { e_trap::undefined, { 0x0F, 0xB9, 0x40, 0x02 } },                // ud1 eax, [ rax + 2 ]
                { e_trap::undefined, { 0x67, 0x0F, 0xB9, 0x40, 0x02 } },          // the same with eax
                { e_trap::divide, { 0x31, 0xC9, 0xEB, 0x01, 0xCC, 0xF7, 0xF1 } }, // xor ecx, ecx; the same; div ecx
                { e_trap::divide, { 0x31, 0xC9, 0x48, 0xF7, 0xF9 } },             // xor ecx, ecx; idiv rcx
                // mov ecx, 1; mov edx, ecx; div ecx
                { e_trap::divide_overflow, { 0xB9, 1, 0, 0, 0, 0x89, 0xCA, 0xF7, 0xF1 } },
                { e_trap::none, { 0xEB, 0x02, 0xCD, 0x29, 0x0F, 0x04 } }, // jmp $+4; int 29h; no instruction
            };

            for ( const auto mode : k_modes )
                for ( const auto& [ trap, code ] : k_cases ) {
                    setup_t s{ code, { .m_mode = mode } };

                    // and the same after any number of them
                    for ( int run{ }; run < 4; ++run ) {
                        s.enter( );

                        const auto done{ s.run( ) };

                        check( done.m_fault.m_kind == e_fault::cpu_exception );
                        expect_true(
                            std::format(
                                "run {} of {} byte(s), the first {:#x}, ends as before", run, code.size( ),
                                code.front( ) ),
                            done.m_fault.m_trap == trap );
                    }
                }

            // the end of one run must not show up in the next: test ecx, ecx; je $+3; int3; ud2
            setup_t s{ { 0x85, 0xC9, 0x74, 0x01, 0xCC, 0x0F, 0x0B } };

            for ( const auto& [ rcx, trap ] : { std::pair{ 1ULL, e_trap::breakpoint }, { 0ULL, e_trap::undefined } } ) {
                s.enter( );
                s.m_machine.set( e_register::rcx, rcx );

                check( s.run( ).m_fault.m_trap == trap );
            }
        }

        /// @brief instructions Unicorn takes for others: with three operands, of 256 bits
        void run_apart( ) {
            // vmovdqu xmm1, [ rcx ]; vmovd xmm2, eax; vpaddd xmm3, xmm1, xmm2; vmovdqu [ rcx + 10h ], xmm3;
            // vpbroadcastd ymm4, xmm2; vmovdqu [ rcx + 20h ], ymm4; vzeroupper; ret
            const bytes_t k_sums{ 0xC5, 0xFA, 0x6F, 0x09, 0xC5, 0xF9, 0x6E, 0xD0, 0xC5, 0xF1, 0xFE,
                                  0xDA, 0xC5, 0xFA, 0x7F, 0x59, 0x10, 0xC4, 0xE2, 0x7D, 0x58, 0xE2,
                                  0xC5, 0xFE, 0x7F, 0x61, 0x20, 0xC5, 0xF8, 0x77, 0xC3 };

            for ( const auto mode : k_modes ) {
                setup_t s{ k_sums, { .m_mode = mode } };
                auto&   m{ s.m_machine };

                using numbers_t = std::array< std::uint32_t, 4 >;

                check( m.put( k_data, numbers_t{ 1, 2, 3, 4 } ) );

                // what was found in the first run holds in the second
                for ( const std::uint32_t added : { 10U, 20U } ) {
                    s.enter( );
                    m.set( e_register::rax, added );
                    m.set( e_register::rcx, k_data );

                    const auto r{ s.run( ) };

                    check( r.m_fault.m_kind == e_fault::none && r.m_reason.empty( ) );
                    check( m.get< numbers_t >( k_data + 0x10 ) == numbers_t{ 1 + added, 2, 3, 4 } );
                    check( m.get< numbers_t >( k_data + 0x20 ) == numbers_t{ added, added, added, added } );
                    check( m.get< numbers_t >( k_data + 0x30 ) == numbers_t{ added, added, added, added } );
                    check( m.xmm( 1 ) == xmm_t{ 0x2'0000'0001, 0x4'0000'0003 } );
                    check( mode == e_mode::count_blocks || m.steps_run( ) == 8 );

                    if ( mode != e_mode::record || !check( r.m_steps.size( ) == 8 && r.m_accesses.size( ) == 9 ) )
                        continue;

                    check( !r.m_accesses[ 1 ].m_write && r.m_accesses[ 1 ].m_value == 0x4'0000'0003 );
                    check( r.m_accesses[ 2 ].m_write && r.m_accesses[ 2 ].m_step == 3 );
                    check( r.m_accesses[ 2 ].m_value == 0x2'0000'0001 + std::uint64_t{ added } );
                }
            }
        }

        void run_apart_with_other_registers( ) {
            for ( const auto mode : k_modes ) {
                // vmovdqu xmm9, [ r9 + r10 * 2 ]; vptest xmm9, xmm9; sete al; ret
                setup_t s{ { 0xC4, 0x01, 0x7A, 0x6F, 0x0C, 0x51, 0xC4, 0x42, 0x79, 0x17, 0xC9, 0x0F, 0x94, 0xC0, 0xC3 },
                           { .m_mode = mode } };
                auto&   m{ s.m_machine };

                m.set( e_register::r9, k_data );
                m.set( e_register::r10, 8 );

                check( s.run( ).m_fault.m_kind == e_fault::none && m.reg( e_register::rax ) == 1 );
                check( m.put( k_data + 0x18, 5 ) );

                s.enter( );

                check( s.run( ).m_fault.m_kind == e_fault::none && m.reg( e_register::rax ) == 0 );
                check( m.xmm( 9 ) == xmm_t{ 0, 5 } && m.reg( e_register::r9 ) == k_data.value( ) );
            }
        }

        /// @brief one Unicorn does not know, behind one it does: it ends a block with it
        void run_apart_behind_a_block( ) {
            for ( const auto mode : k_modes ) {
                // nop; vpbroadcastd ymm0, xmm1; ret
                setup_t s{ { 0x90, 0xC4, 0xE2, 0x7D, 0x58, 0xC1, 0xC3 }, { .m_mode = mode } };

                s.m_machine.set_xmm( 1, xmm_t{ 7, 0 } );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( s.m_machine.xmm( 0 ) == xmm_t{ 0x7'0000'0007, 0x7'0000'0007 } );
            }
        }

        /// @brief the program can change the floating-point control register. exceptions it allows must not happen in
        ///        this process, but its rounding mode is used
        void run_apart_rounding( ) {
            constexpr std::uint32_t k_up{ 0x4000 }; ///< and every exception allowed
            constexpr std::uint32_t k_third_up{ 0x3EAA'AAAB };

            for ( const auto mode : k_modes ) {
                // vldmxcsr [ rcx ]; vmovss xmm0, [ rcx + 4 ]; vdivss xmm0, xmm0, [ rcx + 8 ]; vmovd eax, xmm0; vstmxcsr
                // [ rcx + 0Ch ]; ret
                setup_t s{ { 0xC5, 0xF8, 0xAE, 0x11, 0xC5, 0xFA, 0x10, 0x41, 0x04, 0xC5, 0xFA, 0x5E,
                             0x41, 0x08, 0xC5, 0xF9, 0x7E, 0xC0, 0xC5, 0xF8, 0xAE, 0x59, 0x0C, 0xC3 },
                           { .m_mode = mode } };
                auto&   m{ s.m_machine };

                check( m.put( k_data, k_up ) && m.put( k_data + 4, 1.0F ) && m.put( k_data + 8, 3.0F ) );

                m.set( e_register::rcx, k_data );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( m.reg( e_register::rax ) == k_third_up );
                check( m.get< std::uint32_t >( k_data + 0xC ) == k_up );
            }
        }

        /// @brief bits of the control register that mean nothing. a processor raises an exception for them, Unicorn
        ///        does not, so a program can bring them here
        void run_apart_with_reserved_bits( ) {
            constexpr std::uint32_t k_all{ 0xFFFF'BFFF }; ///< rounding down, and every bit that means nothing

            for ( const auto mode : k_modes ) {
                // ldmxcsr [ rcx ]; vmovss xmm0, [ rcx + 4 ]; vdivss xmm0, xmm0, [ rcx + 8 ]; vmovd eax, xmm0; ret
                setup_t s{ { 0x0F, 0xAE, 0x11, 0xC5, 0xFA, 0x10, 0x41, 0x04, 0xC5, 0xFA, 0x5E, 0x41, 0x08, 0xC5, 0xF9,
                             0x7E, 0xC0, 0xC3 },
                           { .m_mode = mode } };
                auto&   m{ s.m_machine };

                check( m.put( k_data, k_all ) && m.put( k_data + 4, 1.0F ) && m.put( k_data + 8, 3.0F ) );

                m.set( e_register::rcx, k_data );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( m.reg( e_register::rax ) == 0x3EAA'AAAA );
            }
        }

        /// @brief whatever exception an instruction raises on this processor, the caller goes on with the mode it had
        void run_apart_with_exceptions( ) {
            constexpr std::uint32_t k_up{ arch::k_mxcsr | 0x4000 };

            const auto       before{ _mm_getcsr( ) };
            c_host_processor processor{ };

            for ( const auto& code : {
                      bytes_t{ 0x48, 0x8B, 0x01 }, // mov rax, [ rcx ]
                      bytes_t{ 0xF7, 0xF1 },       // div ecx
                      bytes_t{ 0x0F, 0x0B },       // ud2
                      bytes_t{ 0xF4 },             // hlt
                      bytes_t{ 0xCC },             // int3
                  } ) {
                host_registers_t registers{ .m_mxcsr = k_up };

                check( !processor.run( code, registers ) );
                check( _mm_getcsr( ) == before );
            }
        }

        void not_run_apart( ) {
            for ( const auto mode : k_modes ) {
                const auto ends{ [ mode ]( const bytes_t& code, const binary::c_address rcx ) {
                    setup_t s{ code, { .m_mode = mode } };

                    s.m_machine.set( e_register::rcx, rcx );

                    return s.run( );
                } };

                const auto read{ ends( { 0x90, 0xC5, 0xFA, 0x6F, 0x09, 0xC3 }, k_nothing - 8 ) }; // from [ rcx ]

                check( read.m_fault.m_kind == e_fault::unmapped_read && read.m_fault.m_rip == k_code + 1 );
                check( read.m_fault.m_address == k_nothing - 8 && !read.m_reason.empty( ) );

                const auto written{ ends( { 0xC5, 0xFA, 0x7F, 0x09, 0xC3 }, k_nothing ) }; // to [ rcx ]

                check( written.m_fault.m_kind == e_fault::unmapped_write && written.m_fault.m_address == k_nothing );

                // what may only be read
                check( ends( { 0xC5, 0xFA, 0x7F, 0x09, 0xC3 }, k_stub ).m_fault.m_kind == e_fault::cpu_exception );

                // vmaskmovps [ rcx ], xmm1, xmm2: a part of it is not written
                check(
                    ends( { 0xC4, 0xE2, 0x71, 0x2E, 0x11, 0xC3 }, k_data ).m_fault.m_kind == e_fault::cpu_exception );
            }
        }

        void answered( ) {
            for ( const auto mode : k_modes ) {
                // call rcx; add rax, 1; ret
                setup_t                          s{ { 0xFF, 0xD1, 0x48, 0x83, 0xC0, 0x01, 0xC3 }, { .m_mode = mode } };
                auto&                            m{ s.m_machine };
                std::vector< binary::c_address > at{ };

                m.on_run_at( k_stub, k_stub + 0x10, [ & ]( const binary::c_address address ) {
                    at.push_back( address );
                    m.set( e_register::rax, 41 );
                } );
                m.on_run_at( k_stub + 0x20, [ & ]( binary::c_address ) { m.set( e_register::rax, 99 ); } );
                m.set( e_register::rcx, k_stub + 8 );

                const auto r{ s.run( ) };

                check( r.m_fault.m_kind == e_fault::none && at == std::vector{ k_stub + 8 } );
                check( m.reg( e_register::rax ) == 42 );

                // the step at the stub has the registers it was entered with, the next one the answer
                if ( mode == e_mode::record && check( r.m_steps.size( ) == 4 ) )
                    check(
                        r.m_steps[ 1 ].m_address == k_stub + 8
                        && r.m_steps[ 1 ].m_gpr[ 0 ] == 0
                        && r.m_steps[ 2 ].m_gpr[ 0 ] == 41 );

                // past the range: a ret like any other
                s.enter( );
                m.set( e_register::rcx, k_stub + 0x10 );
                m.set( e_register::rax, 0 );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( at.size( ) == 1 && m.reg( e_register::rax ) == 1 );

                // the second range, answered on its own
                s.enter( );
                m.set( e_register::rcx, k_stub + 0x20 );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( at.size( ) == 1 && m.reg( e_register::rax ) == 100 );
            }
        }

        /// @brief a place that has run before is answered from the next time on, and also where the run is at one that
        ///        is before it
        void answered_later( ) {
            for ( const auto mode : k_modes ) {
                // call f; call f; ret; f: add rax, 1; ret
                setup_t s{ { 0xE8, 0x06, 0, 0, 0, 0xE8, 0x01, 0, 0, 0, 0xC3, 0x48, 0x83, 0xC0, 0x01, 0xC3 },
                           { .m_mode = mode } };

                constexpr auto k_again{ k_code + 5 };
                constexpr auto k_back{ k_code + 10 };
                constexpr auto k_called{ k_code + 11 };

                auto&       m{ s.m_machine };
                std::size_t called{ };
                std::size_t back{ };

                check( s.run( ).m_fault.m_kind == e_fault::none && m.reg( e_register::rax ) == 2 );

                m.on_run_at( k_called, [ & ]( binary::c_address ) { ++called; } );
                m.on_run_at( k_again, [ & ]( binary::c_address ) {
                    if ( back == 0 && called == 1 )
                        m.on_run_at( k_back, [ & ]( binary::c_address ) { ++back; } );
                } );

                s.enter( );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( called == 2 && back == 1 );
            }
        }

        /// @brief asked about where a run goes only when it goes there: not from the instruction before
        void crossed( ) {
            using places_t = std::vector< binary::c_address >;

            for ( const auto mode : k_modes ) {
                // call f; ret; f: nop; nop; jmp to the next; ret
                setup_t s{ { 0xE8, 0x01, 0, 0, 0, 0xC3, 0x90, 0x90, 0xEB, 0x00, 0xC3 }, { .m_mode = mode } };

                constexpr auto k_back{ k_code + 5 };
                constexpr auto k_called{ k_code + 6 };
                constexpr auto k_fallen_into{ k_code + 8 };
                constexpr auto k_jumped_to{ k_code + 10 };

                auto&    m{ s.m_machine };
                places_t at{ };
                bool     away{ };

                using from_t = std::vector< std::optional< binary::c_address > >;

                from_t from{ };

                m.on_jump_into(
                    k_back, k_jumped_to + 1,
                    [ & ]( const binary::c_address address, const std::optional< binary::c_address > before ) {
                        at.push_back( address );
                        from.push_back( before );

                        return away && address == k_called ? std::optional{ k_stub } : std::nullopt;
                    } );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( at == places_t{ k_called, k_jumped_to, k_back } );
                check( from == from_t{ std::nullopt, k_fallen_into, k_jumped_to } );

                away = true;

                at.clear( );
                s.enter( );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( at == places_t{ k_called, k_back } );

                if ( mode != e_mode::record )
                    continue;

                // ended before the place the next run begins at
                away = false;

                s.enter( );

                check( s.run( 2 ).m_fault.m_kind != e_fault::none );

                at.clear( );
                s.enter( );

                check(
                    m.run( { .m_from = k_fallen_into, .m_until = k_end, .m_max_steps = 10 } ).m_fault.m_kind
                    == e_fault::none );
                check( at == places_t{ k_fallen_into, k_jumped_to } );
            }
        }

        void stopped( ) {
            for ( const auto mode : k_modes ) {
                // call rcx; ret
                setup_t s{ { 0xFF, 0xD1, 0xC3 }, { .m_mode = mode } };
                auto&   m{ s.m_machine };
                bool    fails{ };

                m.on_run_at( k_stub, [ & ]( binary::c_address ) {
                    if ( fails )
                        throw std::out_of_range( "from a callback" );

                    m.stop( );
                } );
                m.set( e_register::rcx, k_stub );

                const auto r{ s.run( ) };

                check( r.m_stopped && r.m_fault.m_kind == e_fault::none );

                fails = true;

                s.enter( );

                bool caught{ };

                try {
                    std::ignore = s.run( );
                }
                catch ( const std::out_of_range& ) {
                    caught = true;
                }

                check( caught );

                // and it runs again
                fails = false;

                s.enter( );

                check( s.run( ).m_stopped );
            }
        }

        void called_back( ) {
            for ( const auto mode : k_modes ) {
                // mov eax, 9; syscall; int3; jmp +0; ret
                setup_t s{ { 0xB8, 0x09, 0, 0, 0, 0x0F, 0x05, 0xCC, 0xEB, 0x00, 0xC3 }, { .m_mode = mode } };
                auto&   m{ s.m_machine };
                std::vector< binary::c_address > blocks{ };
                std::vector< std::uint32_t >     interrupts{ };
                std::uint64_t                    number{ };

                m.on_block( [ & ]( const binary::c_address address ) { blocks.push_back( address ); } );
                m.on_system_call( [ & ] { number = m.reg( e_register::rax ); } );
                m.on_interrupt( [ & ]( const std::uint32_t n ) { interrupts.push_back( n ); } );

                check( s.run( ).m_fault.m_kind == e_fault::none );
                check( number == 9 && interrupts == std::vector{ 3U } );
                check( !blocks.empty( ) && blocks.front( ) == k_code && blocks.back( ) == k_code + 10 );
            }
        }

        /// the code writes its own last instruction: mov byte [rip+1], cl; add al, 1; ret
        const bytes_t k_changes_itself{ 0x88, 0x0D, 0x01, 0x00, 0x00, 0x00, 0x04, 0x01, 0xC3 };

        void put_back( ) {
            for ( const auto mode : k_modes ) {
                setup_t    s{ k_changes_itself, { .m_mode = mode } };
                auto&      m{ s.m_machine };
                const auto answer{ [ & ]( const std::uint8_t cl ) {
                    s.enter( );
                    m.set( e_register::rax, 0 );
                    m.set( e_register::rcx, cl );

                    check( s.run( ).m_fault.m_kind == e_fault::none );

                    return m.reg( e_register::rax );
                } };

                check( answer( 5 ) == 5 );
                check( m.get< std::uint8_t >( k_code + 7 ) == 5 );
                check( m.reset( ) );
                check( m.get< std::uint8_t >( k_code + 7 ) == 1 );
            }

            // code can be changed between runs, by the program and from outside
            for ( const auto mode : k_modes ) {
                // mov [rdx], cl; jmp to the add; add al, 1; ret
                setup_t s{ { 0x88, 0x0A, 0xEB, 0x00, 0x04, 0x01, 0xC3 }, { .m_mode = mode } };
                auto&   m{ s.m_machine };

                const auto answer{ [ & ]( const binary::c_address to, const std::uint8_t cl ) {
                    s.enter( );
                    m.set( e_register::rax, 0 );
                    m.set( e_register::rcx, cl );
                    m.set( e_register::rdx, to.value( ) );

                    check( s.run( ).m_fault.m_kind == e_fault::none );

                    return m.reg( e_register::rax );
                } };

                check( answer( k_data, 7 ) == 1 );
                check( answer( k_code + 5, 7 ) == 7 );
                check( m.reset( ) );
                check( answer( k_data, 7 ) == 1 );

                const std::array< std::uint8_t, 1 > nine{ 9 };

                check( m.patch( k_code + 5, nine ) );
                check( answer( k_data, 7 ) == 9 );
                check( m.reset( ) );
                check( answer( k_data, 7 ) == 1 );
            }
        }

        /// @brief what was mapped with contents: its written pages are known, and reset puts back those
        void written( ) {
            bytes_t contents( ( 3 * k_page ) + 0x10 );

            contents[ 0 ]          = 1;
            contents[ 3 * k_page ] = 3;

            c_machine m{ };

            check( m.map( k_data, contents, k_read | k_write ) );
            check( m.written_pages( ).empty( ) );
            check( m.get< std::uint8_t >( k_data ) == 1 && m.get< std::uint8_t >( k_data + ( 3 * k_page ) ) == 3 );

            // a page of zeroes, and the last one past the end of the contents
            const auto past{ k_data + ( 3 * k_page ) + 0x20 };

            check( m.put( k_data + k_page + 8, std::uint8_t{ 9 } ) && m.put( past, std::uint8_t{ 9 } ) );
            check( m.written_pages( ) == std::vector{ k_data + k_page, k_data + ( 3 * k_page ) } );

            check( m.reset( ) );
            check( m.written_pages( ).empty( ) );
            check( m.get< std::uint8_t >( k_data + k_page + 8 ) == 0 && m.get< std::uint8_t >( past ) == 0 );
            check( m.get< std::uint8_t >( k_data + ( 3 * k_page ) ) == 3 );

            // by the program: more pages than are asked for at once. mov [rdx], cl; add rdx, 0x1000; dec rcx; jne; ret
            setup_t s{ { 0x88, 0x0A, 0x48, 0x81, 0xC2, 0x00, 0x10, 0x00, 0x00, 0x48, 0xFF, 0xC9, 0x75, 0xF2, 0xC3 } };
            const bytes_t               zeroes( 200 * k_page );
            constexpr binary::c_address k_many{ 0x1000000 };

            check( s.m_machine.map( k_many, zeroes, k_read | k_write ) );

            s.m_machine.set( e_register::rcx, 150 );
            s.m_machine.set( e_register::rdx, k_many );

            check( s.run( ).m_fault.m_kind == e_fault::none );
            check( s.m_machine.written_pages( ).size( ) == 150 );
            check( s.m_machine.reset( ) );
            check( s.m_machine.get< std::uint8_t >( k_many + ( 149 * k_page ) ) == 0 );
        }

        [[nodiscard]] std::size_t most_memory( ) {
            PROCESS_MEMORY_COUNTERS counters{ };

            check( K32GetProcessMemoryInfo( GetCurrentProcess( ), &counters, sizeof( counters ) ) != 0 );

            return counters.PeakWorkingSetSize;
        }

        /// @brief a zeroed section costs the machines that map it nothing, before and after a reset
        void zeroes_are_free( ) {
            constexpr std::size_t   k_size{ 32U << 20U };
            const auto              contents{ std::make_unique< std::uint8_t[] >( k_size ) };
            const auto              before{ most_memory( ) };
            std::deque< c_machine > machines{ };

            for ( std::size_t i{ }; i < 8; ++i ) {
                auto& m{ machines.emplace_back( ) };

                check( m.map( k_data, { contents.get( ), k_size }, k_read | k_write ) );
                check( m.put( k_data, 1 ) && m.reset( ) );
            }

            // the contents themselves are read, once
            check( most_memory( ) - before < 3 * k_size );
        }

        /// @brief many threads open machines, run them once and close them. this process once ended while they did
        void closed_by_others( ) {
            constexpr std::size_t k_threads{ 12 };
            constexpr std::size_t k_machines{ 5000 };
            constexpr std::array  k_sets_eax{ std::to_array< std::uint8_t >( { 0xB8, 7, 0, 0, 0 } ) };

            std::atomic< std::size_t > right{ };

            {
                std::vector< std::jthread > threads{ };

                for ( std::size_t i{ }; i < k_threads; ++i )
                    threads.emplace_back( [ & ] {
                        for ( std::size_t k{ }; k < k_machines; ++k ) {
                            c_machine m{ };

                            if ( !m.map( k_code, k_page, k_read | k_execute ) || !m.write( k_code, k_sets_eax ) )
                                return;

                            std::ignore = m.run(
                                { .m_from = k_code, .m_until = k_code + k_sets_eax.size( ), .m_max_steps = 2 } );

                            if ( m.reg( e_register::rax ) == 7 )
                                ++right;
                        }
                    } );
            }

            check( right == k_threads * k_machines );
        }

        /// @brief a hook handles a bad read, and the run goes on
        void gone_on_after( ) {
            for ( const auto mode : { e_mode::record, e_mode::count_instructions } ) {
                // nop; mov eax, [ rcx ]; mov edx, 5; ret
                setup_t s{ { 0x90, 0x8B, 0x01, 0xBA, 5, 0, 0, 0, 0xC3 }, { .m_mode = mode } };
                auto&   m{ s.m_machine };

                std::vector< binary::c_address > failed{ };

                m.on_fault( [ & ]( const fault_t& f ) {
                    failed.push_back( f.m_rip );
                    m.set( e_register::rip, k_code + 3 );

                    return f.m_trap == arch::e_trap::read && f.m_code == 0x10;
                } );

                m.set( e_register::rcx, 0x10 );

                // of a block the first time only its beginning is known
                const auto first{ s.run( ) };

                check( first.m_again == ( mode != e_mode::record ) );

                if ( first.m_again ) {
                    check( failed.empty( ) );

                    s.enter( );

                    check( !s.run( ).m_again );
                }

                check( failed == std::vector{ k_code + 1 } );
                check( m.reg( e_register::rdx ) == 5 );

                // the hook does not go on
                m.on_fault( { } );
                s.enter( );

                const auto ended{ s.run( ) };

                check( ended.m_fault.m_trap == arch::e_trap::read && !ended.m_again );
            }
        }

        /// @brief makes a certain access of valid memory fail
        void failed_at( ) {
            // mov eax, [ rcx ]; mov edx, [ rcx ]; movups [ rcx + 10h ], xmm0; ret
            setup_t s{ { 0x8B, 0x01, 0x8B, 0x11, 0x0F, 0x11, 0x41, 0x10, 0xC3 } };
            auto&   m{ s.m_machine };

            const auto run_twice{ [ & ] {
                m.set( e_register::rcx, k_data );
                s.enter( );

                auto found{ s.run( ) };

                if ( !found.m_again )
                    return found;

                // the run that found it went on up to the end of the instruction
                check( m.put( k_data + 0x10, std::uint64_t{ } ) && m.put( k_data + 0x18, std::uint64_t{ } ) );

                m.set( e_register::rcx, k_data );
                m.set( e_register::rdx, 0 );
                s.enter( );

                return s.run( );
            } };

            check( m.put( k_data, 7 ) );

            std::size_t reads{ };

            m.fail_at( [ & ]( const access_t& a ) { return !a.m_write && a.m_address == k_data && reads++ == 1; } );

            const auto second{ run_twice( ) };

            check( second.m_fault.m_kind == e_fault::unmapped_read && second.m_fault.m_trap == arch::e_trap::read );
            check( second.m_fault.m_rip == k_code + 2 && second.m_fault.m_address == k_data );
            check( second.m_fault.m_code == k_data.value( ) );
            check( m.reg( e_register::rax ) == 7 && m.reg( e_register::rdx ) == 0 );

            // a wide access is one: its second half is not asked about, and nothing of it is written
            std::vector< binary::c_address > asked{ };

            m.set_xmm( 0, { 1, 2 } );
            m.fail_at( [ & ]( const access_t& a ) {
                if ( a.m_write )
                    asked.push_back( a.m_address );

                return false;
            } );

            check( run_twice( ).m_fault.m_kind == e_fault::none );
            check( asked == std::vector{ k_data + 0x10 } );

            m.fail_at( []( const access_t& a ) { return a.m_write; } );

            const auto wide{ run_twice( ) };

            check( wide.m_fault.m_kind == e_fault::unmapped_write && wide.m_fault.m_trap == arch::e_trap::write );
            check( wide.m_fault.m_rip == k_code + 4 && m.get< std::uint64_t >( k_data + 0x10 ) == 0 );

            m.fail_at( { } );

            check( run_twice( ).m_fault.m_kind == e_fault::none );
            check( m.get< std::uint64_t >( k_data + 0x18 ) == 2 );
        }

        void processor( ) {
            // mov eax, 6; mov ecx, 8; cpuid; ret
            setup_t s{ { 0xB8, 6, 0, 0, 0, 0xB9, 8, 0, 0, 0, 0x0F, 0xA2, 0xC3 },
                       { .m_computer = { .m_processor = &some_processor } } };
            auto&   m{ s.m_machine };

            check( s.run( ).m_fault.m_kind == e_fault::none );
            check( m.reg( e_register::rax ) == 7 && m.reg( e_register::rbx ) == 10 );
            check( m.reg( e_register::rcx ) == 3 && m.reg( e_register::rdx ) == 4 );

            // this computer's, with no trace of a hypervisor
            check( ( machine_cpuid( 1, 0 )[ 2 ] >> 31 ) == 0 );
            check( machine_cpuid( 0x4000'0000, 0 ) == std::array< std::uint32_t, 4 >{ } );

            // rdtsc; mov ecx, eax; nop; rdtsc; sub eax, ecx; ret: it counts the steps, not the host's time
            for ( const auto mode : { e_mode::record, e_mode::count_instructions } ) {
                setup_t c{ { 0x0F, 0x31, 0x89, 0xC1, 0x90, 0x0F, 0x31, 0x29, 0xC8, 0xC3 },
                           { .m_mode = mode, .m_cycles_per_step = 10 } };

                check( c.run( ).m_fault.m_kind == e_fault::none );

                if ( mode == e_mode::record )
                    check( c.m_machine.reg( e_register::rax ) == 30 );

                const auto first{ c.m_machine.reg( e_register::rcx ) };

                c.enter( );

                check( c.run( ).m_fault.m_kind == e_fault::none && c.m_machine.reg( e_register::rcx ) == first );
            }
        }

    } // namespace

    static int run( ) {
        memory( );
        recorded( );
        counted( );
        faults( );
        trapped( );
        run_apart( );
        run_apart_behind_a_block( );
        run_apart_with_other_registers( );
        run_apart_rounding( );
        run_apart_with_reserved_bits( );
        run_apart_with_exceptions( );
        not_run_apart( );
        answered( );
        answered_later( );
        crossed( );
        stopped( );
        called_back( );
        written( );
        zeroes_are_free( );
        put_back( );
        processor( );
        closed_by_others( );
        gone_on_after( );
        failed_at( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
