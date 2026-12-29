#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <format>
#include <functional>
#include <intrin.h>
#include <iostream>
#include <map>
#include <optional>
#include <random>
#include <set>
#include <smmintrin.h>
#include <span>
#include <string>
#include <tmmintrin.h>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/execute.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/instruction.hpp"
#include "check.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/host_processor.hpp"

namespace devmp::tests {

    namespace {

        /// @brief a machine of registers and flags only
        class c_register_machine final : public arch::x64::c_machine {
        public:
            /// @param with_upper it has whole ymm registers
            explicit c_register_machine( symbolic::c_arena& arena, const bool with_upper = false )
                : m_arena{ arena },
                  m_with_upper{ with_upper } {
                for ( std::size_t i{ }; i < 16; ++i )
                    m_registers[ i ] = arena.symbol( arch::k_gpr_names[ i ], 8 );

                for ( std::size_t i{ }; i < 32; ++i )
                    m_xmm[ i ] = arena.symbol( xmm_name( i ), 8 );

                for ( std::size_t i{ }; i < 32; ++i )
                    m_upper[ i ] = arena.symbol( upper_name( i ), 8 );
            }

            /// @brief the symbol of half @p i of what is above the xmm registers
            static std::string upper_name( const std::size_t i ) { return 'u' + xmm_name( i ); }

            [[nodiscard]] bool has_upper( ) const noexcept override { return m_with_upper; }

            /// @brief the symbol of xmm half @p i (register i / 2, half i % 2)
            static std::string xmm_name( const std::size_t i ) {
                return std::format( "x{}{}", i / 2, i % 2 == 0 ? 'l' : 'h' );
            }

            arch::x64::c_registers           m_registers{ };
            std::array< symbolic::id_t, 32 > m_xmm{ };
            std::array< symbolic::id_t, 32 > m_upper{ };
            arch::x64::flags_t               m_flags{ };
            std::vector< std::string >       m_unexpected{ }; ///< machine calls a register-only sequence must not make
            std::vector< symbolic::id_t >    m_assumed{ };
            int                              m_unmodelled{ };
            bool                             m_with_upper{ };

            symbolic::c_arena& arena( ) override { return m_arena; }

            arch::x64::flags_t& flags( ) override { return m_flags; }

            symbolic::c_value read_register( const arch::x64::gpr_view_t v ) override {
                return { m_arena, m_registers.read( m_arena, v ) };
            }

            void write_register( const arch::x64::gpr_view_t v, const symbolic::c_value value ) override {
                m_registers.write( m_arena, v, value.id( ) );
            }

            symbolic::c_value read_xmm( const std::uint8_t r, const std::uint8_t h ) override {
                return { m_arena, h < 2 ? m_xmm[ ( r * 2U ) + h ] : m_upper[ ( r * 2U ) + h - 2 ] };
            }

            void write_xmm( const std::uint8_t r, const std::uint8_t h, const symbolic::c_value value ) override {
                ( h < 2 ? m_xmm[ ( r * 2U ) + h ] : m_upper[ ( r * 2U ) + h - 2 ] ) = value.as( 8 ).id( );
            }

            symbolic::c_value read( const arch::x64::operand_t& op, const std::uint16_t bits ) override {
                if ( op.m_kind == arch::x64::e_operand_kind::immediate )
                    return symbolic::c_value::number(
                        m_arena, static_cast< std::uint64_t >( op.m_immediate ),
                        static_cast< std::uint8_t >( bits / 8 ) );

                if ( const auto v{ op.m_register.gpr( ) }; op.m_kind == arch::x64::e_operand_kind::reg && v )
                    return { m_arena, m_registers.read( m_arena, *v ) };

                m_unexpected.emplace_back( "read of a non-register operand" );

                return symbolic::c_value::unknown( m_arena, static_cast< std::uint8_t >( bits / 8 ) );
            }

            void write( const arch::x64::operand_t& op, const symbolic::c_value value ) override {
                if ( const auto v{ op.m_register.gpr( ) }; op.m_kind == arch::x64::e_operand_kind::reg && v )
                    m_registers.write( m_arena, *v, value.id( ) );
                else
                    m_unexpected.emplace_back( "write to a non-register operand" );
            }

            symbolic::c_value condition( const arch::x64::e_condition c ) override {
                const auto e{ arch::x64::condition( m_arena, m_flags, c ) };
                return e ? *e : symbolic::c_value::unknown( m_arena, 1 );
            }

            bool assume( const symbolic::c_value condition ) override {
                if ( const auto known{ condition.constant( ) } )
                    return *known != 0;

                m_assumed.push_back( condition.id( ) );

                return true;
            }

            void move_rsp( std::int64_t ) override { m_unexpected.emplace_back( "move_rsp" ); }

            void lea( const arch::x64::operand_t&, const arch::x64::operand_t& ) override {
                m_unexpected.emplace_back( "lea" );
            }

            void push( symbolic::c_value ) override { m_unexpected.emplace_back( "push" ); }

            symbolic::c_value pop( ) override {
                m_unexpected.emplace_back( "pop" );
                return symbolic::c_value::unknown( m_arena, 8 );
            }

            void push_flags( ) override { m_unexpected.emplace_back( "pushfq" ); }

            void pop_flags( ) override { m_unexpected.emplace_back( "popfq" ); }

            void jump( const arch::x64::instruction_t& ) override { m_unexpected.emplace_back( "jmp" ); }

            void call( const arch::x64::instruction_t& ) override { m_unexpected.emplace_back( "call" ); }

            void ret( std::int64_t ) override { m_unexpected.emplace_back( "ret" ); }

            void unmodelled( const arch::x64::instruction_t& ) override { ++m_unmodelled; }

        private:
            symbolic::c_arena& m_arena;
        };

        using regs_t = std::array< std::uint64_t, 16 >; // rax rcx rdx rbx rsp rbp rsi rdi r8 .. r15
        constexpr std::size_t k_rax{ 0 };
        constexpr std::size_t k_rcx{ 1 };
        constexpr std::size_t k_rdx{ 2 };
        constexpr std::size_t k_rbx{ 3 };

        std::uint64_t z32( const std::uint64_t v ) {
            return v & 0xFFFF'FFFFULL;
        }

        /// run @p bytes on a fresh machine, then compare every register with @p native over random register values
        void check(
            const std::string&                            name,
            const std::vector< std::uint8_t >&            bytes,
            const std::function< void( regs_t& ) >&       native,
            const std::function< bool( const regs_t& ) >& valid = { } ) {
            symbolic::c_arena  arena{ };
            c_register_machine m{ arena };

            for ( std::size_t at{ }; at < bytes.size( ); ) {
                const auto dec{ arch::x64::decode( std::span{ bytes }.subspan( at ) ) };

                if ( !dec ) {
                    expect_true( name + ": decodes", false );
                    return;
                }

                arch::x64::execute_instruction( m, *dec );

                at += dec->m_length;
            }

            expect_true( name + ": register-only (no memory/stack/flow asked)", m.m_unexpected.empty( ) );
            std::mt19937_64 rnd{ std::hash< std::string >{ }( name ) };

            for ( int trial{ }; trial < 64; ++trial ) {
                regs_t in{ };

                for ( auto& r : in )
                    r = trial < 8 ? std::array< std::uint64_t, 8 >{ 0,
                                                                    1,
                                                                    ~0ULL,
                                                                    0x8000'0000'0000'0000ULL,
                                                                    0x7FFF'FFFFULL,
                                                                    0x8000'0000ULL,
                                                                    5,
                                                                    0xFF }[ ( &r - in.data( ) + trial ) % 8 ]
                                  : rnd( );

                if ( trial % 5 == 0 )
                    in[ k_rbx ] = in[ k_rax ]; // equal operands: ZF / borrow edges

                if ( valid && !valid( in ) )
                    continue;

                std::unordered_map< std::string, std::uint64_t > bind{ };

                for ( std::size_t i{ }; i < 16; ++i )
                    bind[ arch::k_gpr_names[ i ] ] = in[ i ];

                regs_t want{ in };
                native( want );

                for ( std::size_t i{ }; i < 16; ++i ) {
                    const auto got{ arena.evaluate( m.m_registers[ i ], bind ) };
                    expect_true(
                        std::format(
                            "{}: {} (rax={:#x} rbx={:#x} rcx={:#x} rdx={:#x}) want {:#x} got {}", name,
                            arch::k_gpr_names[ i ], in[ k_rax ], in[ k_rbx ], in[ k_rcx ], in[ k_rdx ], want[ i ],
                            got ? std::format( "{:#x}", *got ) : "none" ),
                        got && *got == want[ i ] );
                }
            }
        }

        using xmm_t = std::array< std::uint64_t, 32 >; ///< xmm0..15 as (low, high) halves

        __m128i load( const xmm_t& x, const std::size_t r ) {
            return _mm_set_epi64x(
                static_cast< std::int64_t >( x[ ( r * 2 ) + 1 ] ), static_cast< std::int64_t >( x[ r * 2 ] ) );
        }

        void store( xmm_t& x, const std::size_t r, const __m128i v ) {
            x[ r * 2 ]         = static_cast< std::uint64_t >( _mm_cvtsi128_si64( v ) );
            x[ ( r * 2 ) + 1 ] = static_cast< std::uint64_t >( _mm_cvtsi128_si64( _mm_unpackhi_epi64( v, v ) ) );
        }

        /// runs the SSE instructions @p bytes symbolically, and compares all registers with @p native, the same
        /// instructions as intrinsics, for random values. xmm1 is often a copy of xmm0 with a few other bytes, so that
        /// comparisons also find equal lanes
        void check_vector(
            const std::string&                              name,
            const std::vector< std::uint8_t >&              bytes,
            const std::function< void( regs_t&, xmm_t& ) >& native ) {
            symbolic::c_arena  arena{ };
            c_register_machine m{ arena };

            for ( std::size_t at{ }; at < bytes.size( ); ) {
                const auto dec{ arch::x64::decode( std::span{ bytes }.subspan( at ) ) };

                if ( !dec ) {
                    expect_true( name + ": decodes", false );
                    return;
                }

                arch::x64::execute_instruction( m, *dec );

                at += dec->m_length;
            }

            expect_true( name + ": modelled, register-only", m.m_unexpected.empty( ) && m.m_unmodelled == 0 );
            std::mt19937_64 rnd{ std::hash< std::string >{ }( name ) };
            // about a quarter of the bits set: two draws and-ed
            const auto sparse{ [ & ] {
                const auto first{ rnd( ) };
                return first & rnd( );
            } };

            for ( int trial{ }; trial < 64; ++trial ) {
                regs_t in{ };
                xmm_t  xin{ };

                for ( auto& r : in )
                    r = rnd( );

                for ( auto& h : xin )
                    h = rnd( );

                if ( trial % 3 == 0 )
                    for ( std::size_t h{ 2 }; h < 4; ++h )
                        xin[ h ] = xin[ h - 2 ] ^ ( sparse( ) & 0xFF00'FF00'00FF'00FFULL ); // some lanes equal

                if ( trial % 4 == 1 )
                    xin[ 2 ] = trial % 8; // a small shift count in xmm1

                std::unordered_map< std::string, std::uint64_t > bind{ };

                for ( std::size_t i{ }; i < 16; ++i )
                    bind[ arch::k_gpr_names[ i ] ] = in[ i ];

                for ( std::size_t i{ }; i < 32; ++i )
                    bind[ c_register_machine::xmm_name( i ) ] = xin[ i ];

                regs_t want{ in };
                xmm_t  xwant{ xin };
                native( want, xwant );

                for ( std::size_t i{ }; i < 16; ++i ) {
                    const auto got{ arena.evaluate( m.m_registers[ i ], bind ) };
                    expect_true(
                        std::format(
                            "{}: {} want {:#x} got {}", name, arch::k_gpr_names[ i ], want[ i ],
                            got ? std::format( "{:#x}", *got ) : "none" ),
                        got && *got == want[ i ] );
                }

                for ( std::size_t i{ }; i < 32; ++i ) {
                    const auto got{ arena.evaluate( m.m_xmm[ i ], bind ) };
                    expect_true(
                        std::format(
                            "{}: {} want {:#x} got {}", name, c_register_machine::xmm_name( i ), xwant[ i ],
                            got ? std::format( "{:#x}", *got ) : "none" ),
                        got && *got == xwant[ i ] );
                }
            }
        }

        /// the SSE cases: each instruction form arch/x64/vector models, against the CPU
        void check_vectors( ) {
            using binary_op_t = __m128i ( * )( __m128i, __m128i );
            const auto two{ [ & ]( const char* name, const std::vector< std::uint8_t >& b, const binary_op_t f ) {
                check_vector( name, b, [ f ]( regs_t&, xmm_t& x ) { store( x, 0, f( load( x, 0 ), load( x, 1 ) ) ); } );
            } };

            two( "movdqa xmm0, xmm1", { 0x66, 0x0F, 0x6F, 0xC1 }, []( __m128i, __m128i b ) { return b; } );
            two( "movss xmm0, xmm1", { 0xF3, 0x0F, 0x10, 0xC1 }, []( __m128i a, __m128i b ) {
                return _mm_castps_si128( _mm_move_ss( _mm_castsi128_ps( a ), _mm_castsi128_ps( b ) ) );
            } );
            two( "movsd xmm0, xmm1", { 0xF2, 0x0F, 0x10, 0xC1 }, []( __m128i a, __m128i b ) {
                return _mm_castpd_si128( _mm_move_sd( _mm_castsi128_pd( a ), _mm_castsi128_pd( b ) ) );
            } );
            two( "movlhps xmm0, xmm1", { 0x0F, 0x16, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi64( a, b ); } );
            two( "movhlps xmm0, xmm1", { 0x0F, 0x12, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpackhi_epi64( b, a ); } );
            two( "pxor xmm0, xmm1", { 0x66, 0x0F, 0xEF, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_xor_si128( a, b ); } );
            two( "xorps xmm0, xmm1", { 0x0F, 0x57, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_xor_si128( a, b ); } );
            two( "por xmm0, xmm1", { 0x66, 0x0F, 0xEB, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_or_si128( a, b ); } );
            two( "pand xmm0, xmm1", { 0x66, 0x0F, 0xDB, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_and_si128( a, b ); } );
            two( "pandn xmm0, xmm1", { 0x66, 0x0F, 0xDF, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_andnot_si128( a, b ); } );
            two( "paddb xmm0, xmm1", { 0x66, 0x0F, 0xFC, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_add_epi8( a, b ); } );
            two( "paddw xmm0, xmm1", { 0x66, 0x0F, 0xFD, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_add_epi16( a, b ); } );
            two( "paddd xmm0, xmm1", { 0x66, 0x0F, 0xFE, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_add_epi32( a, b ); } );
            two( "paddq xmm0, xmm1", { 0x66, 0x0F, 0xD4, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_add_epi64( a, b ); } );
            two( "psubb xmm0, xmm1", { 0x66, 0x0F, 0xF8, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_sub_epi8( a, b ); } );
            two( "psubd xmm0, xmm1", { 0x66, 0x0F, 0xFA, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_sub_epi32( a, b ); } );
            two( "psubq xmm0, xmm1", { 0x66, 0x0F, 0xFB, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_sub_epi64( a, b ); } );
            two( "pmulld xmm0, xmm1", { 0x66, 0x0F, 0x38, 0x40, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_mullo_epi32( a, b ); } );
            two( "pmuludq xmm0, xmm1", { 0x66, 0x0F, 0xF4, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_mul_epu32( a, b ); } );
            two( "pminub xmm0, xmm1", { 0x66, 0x0F, 0xDA, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_min_epu8( a, b ); } );
            two( "pcmpeqb xmm0, xmm1", { 0x66, 0x0F, 0x74, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_cmpeq_epi8( a, b ); } );
            two( "pcmpeqw xmm0, xmm1", { 0x66, 0x0F, 0x75, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_cmpeq_epi16( a, b ); } );
            two( "pcmpeqd xmm0, xmm1", { 0x66, 0x0F, 0x76, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_cmpeq_epi32( a, b ); } );
            two( "punpcklbw xmm0, xmm1", { 0x66, 0x0F, 0x60, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi8( a, b ); } );
            two( "punpcklwd xmm0, xmm1", { 0x66, 0x0F, 0x61, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi16( a, b ); } );
            two( "punpckldq xmm0, xmm1", { 0x66, 0x0F, 0x62, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi32( a, b ); } );
            two( "punpcklqdq xmm0, xmm1", { 0x66, 0x0F, 0x6C, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi64( a, b ); } );
            two( "punpckhdq xmm0, xmm1", { 0x66, 0x0F, 0x6A, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpackhi_epi32( a, b ); } );
            two( "punpckhqdq xmm0, xmm1", { 0x66, 0x0F, 0x6D, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpackhi_epi64( a, b ); } );
            two( "orpd xmm0, xmm1", { 0x66, 0x0F, 0x56, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_or_si128( a, b ); } );
            two( "andpd xmm0, xmm1", { 0x66, 0x0F, 0x54, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_and_si128( a, b ); } );
            two( "andnpd xmm0, xmm1", { 0x66, 0x0F, 0x55, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_andnot_si128( a, b ); } );
            two( "unpcklps xmm0, xmm1", { 0x0F, 0x14, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi32( a, b ); } );
            two( "unpcklpd xmm0, xmm1", { 0x66, 0x0F, 0x14, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpacklo_epi64( a, b ); } );
            two( "unpckhps xmm0, xmm1", { 0x0F, 0x15, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpackhi_epi32( a, b ); } );
            two( "unpckhpd xmm0, xmm1", { 0x66, 0x0F, 0x15, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_unpackhi_epi64( a, b ); } );
            two( "psrld xmm0, xmm1", { 0x66, 0x0F, 0xD2, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_srl_epi32( a, b ); } );
            two( "psllq xmm0, xmm1", { 0x66, 0x0F, 0xF3, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_sll_epi64( a, b ); } );

            check_vector( "pshufd xmm0, xmm1, 0x1B", { 0x66, 0x0F, 0x70, 0xC1, 0x1B }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_shuffle_epi32( load( x, 1 ), 0x1B ) );
            } );
            check_vector( "pshufd xmm0, xmm1, 0", { 0x66, 0x0F, 0x70, 0xC1, 0x00 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_shuffle_epi32( load( x, 1 ), 0 ) );
            } );
            check_vector( "psrldq xmm0, 5", { 0x66, 0x0F, 0x73, 0xD8, 0x05 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_srli_si128( load( x, 0 ), 5 ) );
            } );
            check_vector( "pslldq xmm0, 3", { 0x66, 0x0F, 0x73, 0xF8, 0x03 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_slli_si128( load( x, 0 ), 3 ) );
            } );
            check_vector( "psrldq xmm0, 20", { 0x66, 0x0F, 0x73, 0xD8, 0x14 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_setzero_si128( ) );
            } );
            check_vector( "psrld xmm0, 3", { 0x66, 0x0F, 0x72, 0xD0, 0x03 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_srli_epi32( load( x, 0 ), 3 ) );
            } );
            check_vector( "psllw xmm0, 5", { 0x66, 0x0F, 0x71, 0xF0, 0x05 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_slli_epi16( load( x, 0 ), 5 ) );
            } );
            check_vector( "psrlq xmm0, 70", { 0x66, 0x0F, 0x73, 0xD0, 0x46 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_srli_epi64( load( x, 0 ), 70 ) );
            } );
            check_vector( "pmovmskb eax, xmm0", { 0x66, 0x0F, 0xD7, 0xC0 }, []( regs_t& r, xmm_t& x ) {
                r[ k_rax ] = static_cast< std::uint32_t >( _mm_movemask_epi8( load( x, 0 ) ) );
            } );
            check_vector( "movd xmm0, eax", { 0x66, 0x0F, 0x6E, 0xC0 }, []( regs_t& r, xmm_t& x ) {
                store( x, 0, _mm_cvtsi32_si128( static_cast< int >( r[ k_rax ] ) ) );
            } );
            check_vector( "movd eax, xmm0", { 0x66, 0x0F, 0x7E, 0xC0 }, []( regs_t& r, xmm_t& x ) {
                r[ k_rax ] = static_cast< std::uint32_t >( _mm_cvtsi128_si32( load( x, 0 ) ) );
            } );
            check_vector( "movq xmm0, rax", { 0x66, 0x48, 0x0F, 0x6E, 0xC0 }, []( regs_t& r, xmm_t& x ) {
                store( x, 0, _mm_cvtsi64_si128( static_cast< std::int64_t >( r[ k_rax ] ) ) );
            } );
            check_vector( "movq rax, xmm0", { 0x66, 0x48, 0x0F, 0x7E, 0xC0 }, []( regs_t& r, xmm_t& x ) {
                r[ k_rax ] = static_cast< std::uint64_t >( _mm_cvtsi128_si64( load( x, 0 ) ) );
            } );
            check_vector( "movq xmm0, xmm1", { 0xF3, 0x0F, 0x7E, 0xC1 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_move_epi64( load( x, 1 ) ) );
            } );
            two( "pshufb xmm0, xmm1", { 0x66, 0x0F, 0x38, 0x00, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_shuffle_epi8( a, b ); } );
            two( "psadbw xmm0, xmm1", { 0x66, 0x0F, 0xF6, 0xC1 },
                 []( __m128i a, __m128i b ) { return _mm_sad_epu8( a, b ); } );

            // VEX 128-bit forms: xmm0 = xmm1 op xmm2, xmm1 and xmm2 kept (the destination is only written)
            const auto three{ [ & ]( const char* name, const std::vector< std::uint8_t >& b, const binary_op_t f ) {
                check_vector( name, b, [ f ]( regs_t&, xmm_t& x ) { store( x, 0, f( load( x, 1 ), load( x, 2 ) ) ); } );
            } };
            three( "vpxor xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xEF, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_xor_si128( a, b );
            } );
            three( "vpaddd xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xFE, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_add_epi32( a, b );
            } );
            three( "vpsubq xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xFB, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_sub_epi64( a, b );
            } );
            three( "vpandn xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xDF, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_andnot_si128( a, b );
            } );
            three( "vpcmpeqb xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0x74, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_cmpeq_epi8( a, b );
            } );
            three( "vpunpcklbw xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0x60, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_unpacklo_epi8( a, b );
            } );
            three( "vpsadbw xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xF6, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_sad_epu8( a, b );
            } );
            three( "vpshufb xmm0, xmm1, xmm2", { 0xC4, 0xE2, 0x71, 0x00, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_shuffle_epi8( a, b );
            } );
            three( "vpsrld xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xD2, 0xC2 }, []( __m128i a, __m128i b ) {
                return _mm_srl_epi32( a, b );
            } );
            check_vector( "vmovdqa xmm0, xmm1", { 0xC5, 0xF9, 0x6F, 0xC1 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, load( x, 1 ) );
            } );
            check_vector( "vpsrldq xmm0, xmm1, 3", { 0xC5, 0xF9, 0x73, 0xD9, 0x03 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_srli_si128( load( x, 1 ), 3 ) );
            } );
            check_vector( "vpsrld xmm0, xmm1, 5", { 0xC5, 0xF9, 0x72, 0xD1, 0x05 }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_srli_epi32( load( x, 1 ), 5 ) );
            } );
            check_vector( "vpshufd xmm0, xmm1, 0x1B", { 0xC5, 0xF9, 0x70, 0xC1, 0x1B }, []( regs_t&, xmm_t& x ) {
                store( x, 0, _mm_shuffle_epi32( load( x, 1 ), 0x1B ) );
            } );
            check_vector( "vpmovmskb eax, xmm1", { 0xC5, 0xF9, 0xD7, 0xC1 }, []( regs_t& r, xmm_t& x ) {
                r[ k_rax ] = static_cast< std::uint32_t >( _mm_movemask_epi8( load( x, 1 ) ) );
            } );

            // who keeps no whole ymm registers is handed the instruction
            {
                symbolic::c_arena                   arena{ };
                c_register_machine                  m{ arena };
                const std::array< std::uint8_t, 4 > vpxor256{ 0xC5, 0xF5, 0xEF, 0xC2 };
                arch::x64::execute_instruction( m, *arch::x64::decode( vpxor256 ) );
                expect_true( "vpxor ymm0, ymm1, ymm2: unmodelled", m.m_unmodelled == 1 );
            }
        }

    } // namespace

    /// @brief runs @p code, which writes xmm register @p to, on numbers of any kind
    /// @return whether each time the upper half of it was what had been that of register @p from
    [[nodiscard]] static bool passes_upper_half(
        const std::vector< std::uint8_t >& code, const std::size_t to, const std::size_t from ) {
        emulation::c_host_processor processor{ };
        std::mt19937_64             rnd{ code.back( ) };

        for ( int trial{ }; trial < 8; ++trial ) {
            emulation::host_registers_t now{ .m_mxcsr = 0x1F80 };

            for ( auto& r : now.m_vectors )
                std::ranges::generate( r, std::ref( rnd ) );

            std::ranges::generate( now.m_gprs, std::ref( rnd ) );

            const auto before{ now.m_vectors[ from ][ 1 ] };

            if ( !processor.run( code, now ) || now.m_vectors[ to ][ 1 ] != before )
                return false;
        }

        return true;
    }

    /// @brief an SSE instruction of xmm1 and xmm2, or the AVX one with xmm0 as its first source
    /// @param prefix 0 for none
    /// @param map the byte behind 0Fh, 0 for none
    /// @param by the immediate, for those that have one
    [[nodiscard]] static std::vector< std::uint8_t > with_two_registers(
        const std::uint8_t prefix,
        const std::uint8_t map,
        const std::uint8_t opcode,
        const std::uint8_t by,
        const bool         is_avx ) {
        constexpr std::uint8_t k_registers{ 0xCA };

        if ( is_avx ) {
            const auto number_of{ []( const std::uint8_t value, const std::array< std::uint8_t, 4 >& all ) {
                return static_cast< std::uint8_t >( std::ranges::find( all, value ) - all.begin( ) );
            } };

            const auto of_map{ number_of( map, { 0xFF, 0x00, 0x38, 0x3A } ) };
            const auto of_prefix{ number_of( prefix, { 0x00, 0x66, 0xF3, 0xF2 } ) };

            return { 0xC4,
                     static_cast< std::uint8_t >( 0xE0 | of_map ),
                     static_cast< std::uint8_t >( 0x78 | of_prefix ),
                     opcode,
                     k_registers,
                     by };
        }

        std::vector< std::uint8_t > out{ 0x0F };

        if ( prefix != 0 )
            out.insert( out.begin( ), prefix );

        if ( map != 0 )
            out.push_back( map );

        out.insert( out.end( ), { opcode, k_registers, by } );

        return out;
    }

    /// @brief calls @p check with all of these that only compute, and a name for each. this processor may lack some
    static void for_each_of_two( const std::uint8_t by, const auto& check ) {
        constexpr std::array< std::uint8_t, 4 > k_prefixes{ 0x00, 0x66, 0xF2, 0xF3 };
        constexpr std::array< std::uint8_t, 3 > k_maps{ 0x00, 0x38, 0x3A };

        emulation::c_host_processor processor{ };

        for ( const auto [ is_avx, prefix, map, opcode ] : std::views::cartesian_product(
                  std::array{ false, true }, k_prefixes, k_maps, std::views::iota( 0, 0x100 ) ) ) {
            // these begin the instructions of another map
            if ( map == 0 && std::ranges::contains( k_maps, opcode ) )
                continue;

            auto code{ with_two_registers( prefix, map, static_cast< std::uint8_t >( opcode ), by, is_avx ) };

            const auto                  i{ arch::x64::decode( code ) };
            emulation::host_registers_t any{ .m_mxcsr = 0x1F80 };

            if ( !i || !i->m_computes )
                continue;

            code.resize( i->m_length );

            if ( processor.run( code, any ) )
                check(
                    *i, code,
                    std::format( "{}{:#x} {:#x} {:#x}, {:#x}", is_avx ? "avx " : "", prefix, map, opcode, by ) );
        }
    }

    static void check_passed_halves( ) {
        for_each_of_two( 2, []( const auto& i, const auto& code, const std::string& what ) {
            const auto to{ i.m_operands[ 0 ].m_register.xmm( ) };

            if ( !to || !i.m_writes.m_registers.has_xmm( *to ) ) {
                expect_true( what + ": no result, so no upper half", i.m_upper_half_of.empty( ) );
                return;
            }

            for ( const std::size_t from : { 0, 1, 2 } )
                expect_true(
                    std::format( "{}: the upper half of xmm{}", what, from ),
                    i.m_upper_half_of.has_xmm( from )
                        == ( passes_upper_half( code, *to, from ) && !i.m_reads_upper.has_xmm( from ) ) );
        } );
    }

    /// @brief a number of a kind that changes with @p trial: any, one that is a count of bits to shift by, and one
    ///        whose elements are often equal to those of another
    [[nodiscard]] static std::uint64_t some_number( const int trial, std::mt19937_64& rnd ) {
        switch ( trial % 3 ) {
            case 0:  return rnd( );
            case 1:  return rnd( ) % 8;
            default: return rnd( ) & 0x0101'0101'0101'0101;
        }
    }

    /// @brief whether the result of @p i depends on half @p half of register @p r, going by a few numbers. bits that
    ///        only stay where they are do not count, but for a lower half that gets a new upper one. neither do those
    ///        that a scalar operation passes on to the same place of its result
    [[nodiscard]] static bool depends_on_half(
        const arch::x64::instruction_t&    i,
        const std::vector< std::uint8_t >& code,
        const std::size_t                  r,
        const std::size_t                  half ) {
        emulation::c_host_processor processor{ };
        std::mt19937_64             rnd{ code.back( ) };
        std::uint64_t               changed{ };
        std::uint64_t               different{ };

        for ( int trial{ }; trial < 48; ++trial ) {
            emulation::host_registers_t one{ .m_mxcsr = 0x1F80 };

            // the lengths of the strings that pcmpestri compares
            one.m_gprs[ k_rax ] = one.m_gprs[ arch::k_rdx ] = 5;

            for ( auto& v : one.m_vectors )
                std::ranges::generate( v, [ & ] { return some_number( trial, rnd ); } );

            auto other{ one };

            other.m_vectors[ r ][ half ] = some_number( trial, rnd );

            const auto of_one{ one.m_vectors[ r ][ half ] };
            const auto of_other{ other.m_vectors[ r ][ half ] };

            if ( !processor.run( code, one ) || !processor.run( code, other ) )
                return false;

            auto& after{ one.m_vectors[ r ][ half ] };
            auto& after_other{ other.m_vectors[ r ][ half ] };

            if ( const auto to{ i.m_operands[ 0 ].m_register.xmm( ) }; i.m_upper_half_of.has_xmm( r ) && *to != r ) {
                const auto now{ one.m_vectors[ *to ][ half ] };
                auto&      now_other{ other.m_vectors[ *to ][ half ] };
                const auto passed{ half == 1 ? ~0ULL : ~0ULL << 32U };

                if ( ( ( now ^ of_one ) & passed ) == 0 && ( ( now_other ^ of_other ) & passed ) == 0 )
                    now_other = ( now_other & ~passed ) | ( now & passed );
            }

            changed |= ( after ^ of_one ) | ( after_other ^ of_other );
            different |= after ^ after_other;

            after_other = after;

            if ( one.m_vectors != other.m_vectors || one.m_gprs != other.m_gprs || one.m_flags != other.m_flags )
                return true;
        }

        const auto is_joined{ half == 0 && changed == 0 && i.m_writes.m_registers.has_xmm( r ) };

        return is_joined || ( changed & different ) != 0;
    }

    static void check_read_halves( ) {
        /// what is so for one of the immediates at least
        struct known_t {
            bool m_described{ }; ///< the decoder has the register as read
            bool m_found{ };     ///< the processor needs it
            bool m_upper_described{ };
            bool m_upper_found{ };
        };

        /// they leave some elements of the target or need only some of a source, which the decoder does not say: pinsr,
        /// insertps, the blends and sha256
        const std::set< std::string > k_rough{ "0x66 0x0 0xc4",  "0x66 0x3a 0x20", "0x66 0x3a 0x21",
                                               "0x66 0x3a 0x22", "0x66 0x3a 0xc",  "0x66 0x3a 0xd",
                                               "0x66 0x3a 0xe",  "0x0 0x38 0xcb",  "0x0 0x38 0xcc" };

        std::map< std::pair< std::string, std::size_t >, known_t > all{ };

        // the shuffles are the ones whose immediate matters
        for ( const auto by :
              { 0x00, 0x01, 0x02, 0x04, 0x05, 0x08, 0x0C, 0x10, 0x20, 0x40, 0x44, 0x50, 0x80, 0xE0, 0xEE } )
            for_each_of_two(
                static_cast< std::uint8_t >( by ),
                [ &all ]( const auto& i, const auto& code, const std::string& what ) {
                    using enum arch::x64::e_vector_op;

                    const auto is_shuffle{ i.m_vector == pshufd || code.end( )[ -3 ] == 0xC6 };

                    for ( const std::size_t r : { 0, 1, 2 } ) {
                        const auto of_upper{ depends_on_half( i, code, r, 1 ) };
                        auto&      known{ all[ { what.substr( 0, what.rfind( ',' ) ), r } ] };

                        known.m_described |= i.m_reads.has_xmm( r );
                        known.m_found |= of_upper || depends_on_half( i, code, r, 0 );
                        known.m_upper_described |= i.m_reads_upper.has_xmm( r );
                        known.m_upper_found |= of_upper;

                        if ( is_shuffle )
                            expect_true(
                                std::format( "{}: the upper half of xmm{}", what, r ),
                                i.m_reads_upper.has_xmm( r ) == of_upper );
                    }
                } );

        for ( const auto& [ what, known ] : all ) {
            const auto name{ std::format( "{} reads xmm{}", what.first, what.second ) };

            expect_true( name, known.m_described == known.m_found );
            expect_true(
                name + ", the upper half", known.m_upper_described == known.m_upper_found
                                               || ( known.m_upper_described && k_rough.contains( what.first ) ) );
        }

        const auto reads_xmm1{
            []( const std::vector< std::uint8_t >& code ) { return arch::x64::decode( code )->m_reads.has_xmm( 1 ); } };

        // these have no form with two registers
        expect_true( "movlpd xmm1, [rcx] replaces the lower half", !reads_xmm1( { 0x66, 0x0F, 0x12, 0x09 } ) );
        expect_true( "so does movlps", !reads_xmm1( { 0x0F, 0x12, 0x09 } ) );
        expect_true( "movhpd xmm1, [rcx] joins it with a new upper one", reads_xmm1( { 0x66, 0x0F, 0x16, 0x09 } ) );
        expect_true( "so does movhps", reads_xmm1( { 0x0F, 0x16, 0x09 } ) );
        expect_true( "vmovsd [rcx], xmm1 stores it", reads_xmm1( { 0xC5, 0xFB, 0x11, 0x09 } ) );
    }

    /// @brief what the machine with whole ymm registers makes of @p code, against this processor
    static void check_wide_one( const std::string& name, const std::vector< std::uint8_t >& code ) {
        symbolic::c_arena           arena{ };
        c_register_machine          m{ arena, true };
        emulation::c_host_processor processor{ };
        std::mt19937_64             rnd{ code.back( ) };

        arch::x64::execute_instruction( m, *arch::x64::decode( code ) );
        expect_true( name + ": modelled", m.m_unexpected.empty( ) && m.m_unmodelled == 0 );

        for ( int trial{ }; trial < 16; ++trial ) {
            emulation::host_registers_t                      now{ .m_mxcsr = 0x1F80 };
            std::unordered_map< std::string, std::uint64_t > bind{ };

            bind[ arch::k_gpr_names[ k_rax ] ] = now.m_gprs[ k_rax ] = rnd( );

            // lanes of the second and the third register are the same here and there
            for ( std::size_t r{ }; r < now.m_vectors.size( ); ++r )
                for ( std::size_t q{ }; q < now.m_vectors[ r ].size( ); ++q ) {
                    auto& v{ now.m_vectors[ r ][ q ] };

                    v = r == 2 ? now.m_vectors[ 1 ][ q ] ^ ( rnd( ) & 0xFF00'0000'FFFF'0000 ) : rnd( );

                    const auto half{ ( r * 2 ) + ( q % 2 ) };

                    bind[ q < 2 ? c_register_machine::xmm_name( half ) : c_register_machine::upper_name( half ) ] = v;
                }

            if ( !processor.run( code, now ) ) {
                std::cout << "no ymm registers here: " << name << " is not compared\n";
                return;
            }

            auto same{ arena.evaluate( m.m_registers[ k_rax ], bind ) == now.m_gprs[ k_rax ] };

            for ( std::size_t h{ }; h < 32; ++h )
                same = same
                    && arena.evaluate( m.m_xmm[ h ], bind ) == now.m_vectors[ h / 2 ][ h % 2 ]
                    && arena.evaluate( m.m_upper[ h ], bind ) == now.m_vectors[ h / 2 ][ ( h % 2 ) + 2 ];

            expect_true( name, same );
        }
    }

    static void check_wide( ) {
        const std::vector< std::pair< std::string, std::vector< std::uint8_t > > > all{
            { "vpxor ymm0, ymm1, ymm2", { 0xC5, 0xF5, 0xEF, 0xC2 } },
            { "vpxor xmm0, xmm1, xmm2", { 0xC5, 0xF1, 0xEF, 0xC2 } },
            { "pxor xmm0, xmm1", { 0x66, 0x0F, 0xEF, 0xC1 } },
            { "vpcmpeqw ymm0, ymm1, ymm2", { 0xC5, 0xF5, 0x75, 0xC2 } },
            { "vpcmpeqb ymm1, ymm1, ymm2", { 0xC5, 0xF5, 0x74, 0xCA } },
            { "vpand ymm2, ymm1, ymm2", { 0xC5, 0xF5, 0xDB, 0xD2 } },
            { "vpaddd ymm0, ymm1, ymm2", { 0xC5, 0xF5, 0xFE, 0xC2 } },
            { "vpminub ymm0, ymm1, ymm2", { 0xC5, 0xF5, 0xDA, 0xC2 } },
            { "vpunpckhdq ymm0, ymm1, ymm2", { 0xC5, 0xF5, 0x6A, 0xC2 } },
            { "vpshufb ymm0, ymm1, ymm2", { 0xC4, 0xE2, 0x75, 0x00, 0xC2 } },
            { "vpshufd ymm0, ymm1, 1Bh", { 0xC5, 0xFD, 0x70, 0xC1, 0x1B } },
            { "vpsrldq ymm0, ymm1, 3", { 0xC5, 0xFD, 0x73, 0xD9, 0x03 } },
            { "vpslld ymm0, ymm1, 5", { 0xC5, 0xFD, 0x72, 0xF1, 0x05 } },
            { "vmovdqu ymm0, ymm1", { 0xC5, 0xFE, 0x6F, 0xC1 } },
            { "vmovdqa xmm0, xmm1", { 0xC5, 0xF9, 0x6F, 0xC1 } },
            { "vpmovmskb eax, ymm1", { 0xC5, 0xFD, 0xD7, 0xC1 } },
            { "vzeroupper", { 0xC5, 0xF8, 0x77 } },
        };

        for ( const auto& [ name, code ] : all )
            check_wide_one( name, code );

        // the count is for both halves in the lower one of a register that may be the one written
        symbolic::c_arena  arena{ };
        c_register_machine m{ arena, true };

        arch::x64::execute_instruction(
            m, *arch::x64::decode( std::array< std::uint8_t, 4 >{ 0xC5, 0xF5, 0xF2, 0xC2 } ) );

        expect_true( "vpslld ymm0, ymm1, xmm2: unmodelled", m.m_unmodelled == 1 );
    }

    static void check_double_shifts( ) {
        // 16-bit shld / shrd by cl, counts over 16 included (VMProtect's mutation uses them): as QEMU computes them,
        // the 64-bit dst:src:dst shifted by cl & 31
        const auto double16{ []( regs_t& r, const bool left ) {
            const auto d{ r[ k_rax ] & 0xFFFF };
            const auto c{ r[ k_rcx ] & 31 };

            if ( c == 0 )
                return;

            const auto x{ ( d << 32 ) | ( ( r[ k_rbx ] & 0xFFFF ) << 16 ) | d };
            r[ k_rax ] = ( r[ k_rax ] & ~0xFFFFULL ) | ( ( left ? ( x << c ) >> 32 : x >> c ) & 0xFFFF );
        } };
        check( "shld ax, bx, cl", { 0x66, 0x0F, 0xA5, 0xD8 }, [ & ]( regs_t& r ) { double16( r, true ); } );
        check( "shrd ax, bx, cl", { 0x66, 0x0F, 0xAD, 0xD8 }, [ & ]( regs_t& r ) { double16( r, false ); } );

        for ( std::uint8_t c{ }; c < 32; ++c ) {
            // every count, through a constant cl: mov cl, c; shld / shrd ax, bx, cl
            check(
                std::format( "mov cl, {}; shld ax, bx, cl", c ), { 0xB1, c, 0x66, 0x0F, 0xA5, 0xD8 },
                [ & ]( regs_t& r ) {
                    r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | c;
                    double16( r, true );
                } );
            check(
                std::format( "mov cl, {}; shrd ax, bx, cl", c ), { 0xB1, c, 0x66, 0x0F, 0xAD, 0xD8 },
                [ & ]( regs_t& r ) {
                    r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | c;
                    double16( r, false );
                } );
        }
    }

    /// @brief VMProtect's mutation junk, as Unicorn/QEMU compute it (formulas checked against Unicorn): each after add
    ///        rsi, rdi (an arithmetic result for the flags), each followed by setb cl; seto dl so CF and OF land in
    ///        registers
    static void check_mutation( ) {
        constexpr std::size_t k_rsi{ 6 };
        constexpr std::size_t k_rdi{ 7 };
        const auto            flags_out{ []( regs_t& r, const std::uint64_t cf, const std::uint64_t of ) {
            r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | cf;
            r[ k_rdx ] = ( r[ k_rdx ] & ~0xFFULL ) | of;
        } };
        const auto            with_flags{ []( std::vector< std::uint8_t > body ) {
            std::vector< std::uint8_t > out{ 0x48, 0x01, 0xFE };

            out.insert( out.end( ), body.begin( ), body.end( ) );
            out.insert( out.end( ), { 0x0F, 0x92, 0xC1, 0x0F, 0x90, 0xC2 } );

            return out;
        } };

        // bt, bts, btr, btc for kind 0 to 3. CF is the bit, OF is still the one of the add. Unicorn keeps the other
        // flags if there is a hook for each instruction, as in a trace
        const auto bt{ [ & ]( regs_t& r, const int kind, const unsigned w, const std::uint64_t index ) {
            const auto sum{ r[ k_rsi ] + r[ k_rdi ] };
            const auto of{ ( ( ( r[ k_rsi ] ^ sum ) & ( r[ k_rdi ] ^ sum ) ) >> 63 ) & 1 };
            r[ k_rsi ] = sum;
            const auto    mask{ w == 64 ? ~0ULL : ( 1ULL << w ) - 1 };
            const auto    k{ index & ( w - 1 ) };
            const auto    d{ r[ k_rax ] & mask };
            const auto    cf{ ( d >> k ) & 1 };
            const auto    bit{ 1ULL << k };
            std::uint64_t nd{ d }; // bt leaves it, bts sets, btr clears, btc flips

            switch ( kind ) {
                case 1:  nd = d | bit; break;
                case 2:  nd = d & ~bit; break;
                case 3:  nd = d ^ bit; break;
                default: break;
            }

            if ( kind != 0 )
                r[ k_rax ] = w == 32 ? nd : ( r[ k_rax ] & ~mask ) | nd;

            flags_out( r, cf, of );
        } };
        check( "bt rax, rbx", with_flags( { 0x48, 0x0F, 0xA3, 0xD8 } ), [ & ]( regs_t& r ) {
            bt( r, 0, 64, r[ k_rbx ] );
        } );
        check( "bts rax, rbx", with_flags( { 0x48, 0x0F, 0xAB, 0xD8 } ), [ & ]( regs_t& r ) {
            bt( r, 1, 64, r[ k_rbx ] );
        } );
        check( "btr rax, rbx", with_flags( { 0x48, 0x0F, 0xB3, 0xD8 } ), [ & ]( regs_t& r ) {
            bt( r, 2, 64, r[ k_rbx ] );
        } );
        check( "btc rax, rbx", with_flags( { 0x48, 0x0F, 0xBB, 0xD8 } ), [ & ]( regs_t& r ) {
            bt( r, 3, 64, r[ k_rbx ] );
        } );
        check( "bt eax, ebx", with_flags( { 0x0F, 0xA3, 0xD8 } ), [ & ]( regs_t& r ) { bt( r, 0, 32, r[ k_rbx ] ); } );
        check( "btc eax, ebx", with_flags( { 0x0F, 0xBB, 0xD8 } ), [ & ]( regs_t& r ) { bt( r, 3, 32, r[ k_rbx ] ); } );
        check( "bts ax, bx", with_flags( { 0x66, 0x0F, 0xAB, 0xD8 } ), [ & ]( regs_t& r ) {
            bt( r, 1, 16, r[ k_rbx ] );
        } );

        for ( const std::uint8_t imm :
              { std::uint8_t{ 0 }, std::uint8_t{ 5 }, std::uint8_t{ 31 }, std::uint8_t{ 0xB1 }, std::uint8_t{ 0xFF } } )
            for ( int kind{ }; kind < 4; ++kind ) {
                const auto modrm{ static_cast< std::uint8_t >( 0xE0 | ( kind << 3 ) ) };
                check(
                    std::format( "bt-{} rax, {:#x}", kind, imm ), with_flags( { 0x48, 0x0F, 0xBA, modrm, imm } ),
                    [ & ]( regs_t& r ) { bt( r, kind, 64, imm ); } );
                check(
                    std::format( "bt-{} eax, {:#x}", kind, imm ), with_flags( { 0x0F, 0xBA, modrm, imm } ),
                    [ & ]( regs_t& r ) { bt( r, kind, 32, imm ); } );
            }

        // rcl / rcr by a constant: carry in from the add
        const auto rc{ [ & ]( regs_t& r, const bool left, const unsigned w, unsigned c ) {
            const auto cin{ r[ k_rsi ] + r[ k_rdi ] < r[ k_rsi ] ? 1ULL : 0ULL };

            r[ k_rsi ] += r[ k_rdi ];
            c &= w == 64 ? 0x3F : 0x1F;

            if ( w == 8 )
                c %= 9;

            if ( w == 16 )
                c %= 17;

            const auto mask{ w == 64 ? ~0ULL : ( 1ULL << w ) - 1 };
            const auto src{ r[ k_rax ] & mask };

            if ( c == 0 ) {
                flags_out( r, cin, 0 ); // add rsi, rdi of two values whose sum's OF the add set: recomputed below
                return false;
            }

            std::uint64_t res{ };
            std::uint64_t cf{ };

            if ( left ) {
                res = ( ( src << c ) | ( cin << ( c - 1 ) ) ) & mask;

                if ( c > 1 )
                    res |= src >> ( w + 1 - c );

                cf = ( src >> ( w - c ) ) & 1;
            }
            else {
                res = ( ( src >> c ) | ( cin << ( w - c ) ) ) & mask;

                if ( c > 1 )
                    res |= ( src << ( w + 1 - c ) ) & mask;

                cf = ( src >> ( c - 1 ) ) & 1;
            }

            r[ k_rax ] = w == 32 ? res : ( r[ k_rax ] & ~mask ) | res;
            flags_out( r, cf, ( ( src ^ res ) >> ( w - 1 ) ) & 1 );
            return true;
        } };

        for ( const std::uint8_t c :
              { std::uint8_t{ 1 }, std::uint8_t{ 3 }, std::uint8_t{ 8 }, std::uint8_t{ 9 }, std::uint8_t{ 16 },
                std::uint8_t{ 17 }, std::uint8_t{ 31 }, std::uint8_t{ 0x3A }, std::uint8_t{ 63 } } )
            for ( const bool left : { true, false } ) {
                const auto modrm{ static_cast< std::uint8_t >( left ? 0xD0 : 0xD8 ) };

                for ( const auto& [ w, prefix ] :
                      std::initializer_list< std::pair< unsigned, std::vector< std::uint8_t > > >{
                          { 64, { 0x48, 0xC1 } }, { 32, { 0xC1 } }, { 16, { 0x66, 0xC1 } }, { 8, { 0xC0 } } } ) {
                    auto body{ prefix };

                    body.insert( body.end( ), { modrm, c } );

                    const auto wc{ w };
                    const auto masked{ ( c & ( w == 64 ? 0x3FU : 0x1FU ) ) % ( w == 8 ? 9U : w == 16 ? 17U : 1000U ) };

                    if ( masked == 0 )
                        continue; // a zero count leaves the add's flags; its OF is not computed here

                    check(
                        std::format( "rc{} r{}, {}", left ? 'l' : 'r', w, c ), with_flags( body ),
                        [ & ]( regs_t& r ) { std::ignore = rc( r, left, wc, c ); } );
                }
            }

        // rcl / rcr by cl (D2 / D3), cl set first
        for ( const bool left : { true, false } )
            for ( const std::uint8_t c : { std::uint8_t{ 1 }, std::uint8_t{ 5 }, std::uint8_t{ 8 },
                                           std::uint8_t{ 0x2B } } ) // no zero count mod 9
                check(
                    std::format( "mov cl, {}; rc{} al, cl", c, left ? 'l' : 'r' ),
                    { 0xB1, c, 0x48, 0x01, 0xFE, 0xD2, static_cast< std::uint8_t >( left ? 0xD0 : 0xD8 ), 0x0F, 0x92,
                      0xC1, 0x0F, 0x90, 0xC2 },
                    [ & ]( regs_t& r ) { std::ignore = rc( r, left, 8, c ); } );

        // sal (C1 /6) is shl; cmc / clc / stc
        check( "sal eax, 5 (C1 /6)", { 0xC1, 0xF0, 0x05 }, []( regs_t& r ) {
            r[ k_rax ] = z32( z32( r[ k_rax ] ) << 5 );
        } );
        check( "add; cmc; setb cl", { 0x48, 0x01, 0xFE, 0xF5, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            const auto cf{ r[ k_rsi ] + r[ k_rdi ] < r[ k_rsi ] ? 1ULL : 0ULL };

            r[ k_rsi ] += r[ k_rdi ];

            r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | ( cf ^ 1 );
        } );
        check( "add; stc; setb cl", { 0x48, 0x01, 0xFE, 0xF9, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            r[ k_rsi ] += r[ k_rdi ];

            r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | 1;
        } );
        check( "add; clc; setb cl", { 0x48, 0x01, 0xFE, 0xF8, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            r[ k_rsi ] += r[ k_rdi ];
            r[ k_rcx ] &= ~0xFFULL;
        } );
        // sahf: CF and ZF from ah
        check( "sahf; setb cl; sete dl", { 0x9E, 0x0F, 0x92, 0xC1, 0x0F, 0x94, 0xC2 }, [ & ]( regs_t& r ) {
            const auto ah{ ( r[ k_rax ] >> 8 ) & 0xFF };
            flags_out( r, ah & 1, ( ah >> 6 ) & 1 );
        } );
    }

    /// @brief the string instructions of the model. only for these it is known whether they repeat
    static void check_strings( ) {
        const auto told{
            []( const std::string& name, const std::vector< std::uint8_t >& code, const std::optional< bool > want ) {
                const auto i{ arch::x64::decode( code ) };

                expect_true( name, i && arch::x64::repeats( *i ) == want );
            } };

        told( "movsb", { 0xA4 }, false );
        told( "rep movsb", { 0xF3, 0xA4 }, true );
        told( "rep stosq", { 0xF3, 0x48, 0xAB }, true );
        told( "movsb, fs", { 0x64, 0xA4 }, std::nullopt );
        told( "repne stosb", { 0xF2, 0xAA }, std::nullopt );
        told( "stosb, 32-bit addresses", { 0x67, 0xAA }, std::nullopt );
        told( "cmpsb", { 0xA6 }, std::nullopt );
    }

    static int run( ) {
        check_vectors( );

        check( "add eax, ebx", { 0x01, 0xD8 }, []( regs_t& r ) { r[ k_rax ] = z32( r[ k_rax ] + r[ k_rbx ] ); } );
        check( "sub rax, rbx", { 0x48, 0x29, 0xD8 }, []( regs_t& r ) { r[ k_rax ] -= r[ k_rbx ]; } );
        check( "shl eax, cl", { 0xD3, 0xE0 }, []( regs_t& r ) {
            r[ k_rax ] = z32( z32( r[ k_rax ] ) << ( r[ k_rcx ] & 31 ) );
        } );
        check( "sar eax, cl", { 0xD3, 0xF8 }, []( regs_t& r ) {
            r[ k_rax ] = z32(
                static_cast< std::uint64_t >( static_cast< std::int32_t >( r[ k_rax ] ) >> ( r[ k_rcx ] & 31 ) ) );
        } );
        check( "rol rax, cl", { 0x48, 0xD3, 0xC0 }, []( regs_t& r ) {
            r[ k_rax ] = std::rotl( r[ k_rax ], static_cast< int >( r[ k_rcx ] & 63 ) );
        } );
        check( "imul rax, rbx", { 0x48, 0x0F, 0xAF, 0xC3 }, []( regs_t& r ) { r[ k_rax ] *= r[ k_rbx ]; } );
        check( "mul rbx", { 0x48, 0xF7, 0xE3 }, []( regs_t& r ) {
            r[ k_rax ] = _umul128( r[ k_rax ], r[ k_rbx ], &r[ k_rdx ] );
        } );
        check( "neg rax", { 0x48, 0xF7, 0xD8 }, []( regs_t& r ) { r[ k_rax ] = 0 - r[ k_rax ]; } );
        check( "inc al", { 0xFE, 0xC0 }, []( regs_t& r ) {
            r[ k_rax ] = ( r[ k_rax ] & ~0xFFULL ) | ( ( r[ k_rax ] + 1 ) & 0xFF );
        } );
        check( "bswap eax", { 0x0F, 0xC8 }, []( regs_t& r ) {
            r[ k_rax ] = std::byteswap( static_cast< std::uint32_t >( r[ k_rax ] ) );
        } );
        check_wide( );
        check_double_shifts( );
        check_mutation( );
        check_strings( );

        // mutation's btc between a 32-bit add and setg: SF, ZF and OF from the add
        check(
            "add r9d, r8d; btc r11d, 10; setg cl; seto dl",
            { 0x45, 0x01, 0xC1, 0x41, 0x0F, 0xBA, 0xFB, 0x0A, 0x0F, 0x9F, 0xC1, 0x0F, 0x90, 0xC2 }, []( regs_t& r ) {
                const auto res{ z32( r[ 8 ] + r[ 9 ] ) };
                const auto of{ ( ( ( z32( r[ 8 ] ) ^ res ) & ( z32( r[ 9 ] ) ^ res ) ) >> 31 ) & 1 };
                const auto sf{ res >> 31 };
                r[ 9 ]     = res;
                r[ 11 ]    = z32( r[ 11 ] ^ ( 1ULL << 10 ) );
                r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | ( res != 0 && sf == of ? 1 : 0 );
                r[ k_rdx ] = ( r[ k_rdx ] & ~0xFFULL ) | of;
            } );

        // sign extensions of the accumulator
        const auto sx{ []( const std::uint64_t v, const unsigned from ) {
            const auto m{ from == 64 ? ~0ULL : ( 1ULL << from ) - 1 };
            const auto x{ v & m };
            return ( ( x >> ( from - 1 ) ) & 1 ) != 0 ? x | ~m : x;
        } };
        check( "cbw", { 0x66, 0x98 }, [ & ]( regs_t& r ) {
            r[ k_rax ] = ( r[ k_rax ] & ~0xFFFFULL ) | ( sx( r[ k_rax ], 8 ) & 0xFFFF );
        } );
        check( "cwde", { 0x98 }, [ & ]( regs_t& r ) { r[ k_rax ] = sx( r[ k_rax ], 16 ) & 0xFFFF'FFFFULL; } );
        check( "cdqe", { 0x48, 0x98 }, [ & ]( regs_t& r ) { r[ k_rax ] = sx( r[ k_rax ], 32 ); } );
        check( "cwd", { 0x66, 0x99 }, [ & ]( regs_t& r ) {
            r[ k_rdx ] = ( r[ k_rdx ] & ~0xFFFFULL ) | ( ( r[ k_rax ] >> 15 ) & 1 ? 0xFFFFULL : 0 );
        } );
        check( "cdq", { 0x99 }, [ & ]( regs_t& r ) { r[ k_rdx ] = ( r[ k_rax ] >> 31 ) & 1 ? 0xFFFF'FFFFULL : 0; } );
        check( "cqo", { 0x48, 0x99 }, [ & ]( regs_t& r ) { r[ k_rdx ] = ( r[ k_rax ] >> 63 ) != 0 ? ~0ULL : 0; } );

        // bswap of a 16-bit register clears it (undefined in the manual; the CPU and Unicorn do)
        check( "bswap bx", { 0x66, 0x0F, 0xCB }, []( regs_t& r ) { r[ k_rbx ] &= ~0xFFFFULL; } );
        check( "bswap ebx", { 0x0F, 0xCB }, []( regs_t& r ) {
            r[ k_rbx ] = std::byteswap( static_cast< std::uint32_t >( r[ k_rbx ] ) );
        } );

        // cmpxchg rbx, rcx; setz dl. with 32 bits, only the register that gets a new value loses its upper half. every
        // fifth trial has rbx == rax
        const auto zf_to_dl{
            []( regs_t& r, const bool z ) { r[ k_rdx ] = ( r[ k_rdx ] & ~0xFFULL ) | ( z ? 1 : 0 ); } };
        check( "cmpxchg rbx, rcx; setz dl", { 0x48, 0x0F, 0xB1, 0xCB, 0x0F, 0x94, 0xC2 }, [ & ]( regs_t& r ) {
            const auto eq{ r[ k_rax ] == r[ k_rbx ] };

            if ( eq )
                r[ k_rbx ] = r[ k_rcx ];
            else
                r[ k_rax ] = r[ k_rbx ];

            zf_to_dl( r, eq );
        } );
        check( "cmpxchg ebx, ecx; setz dl", { 0x0F, 0xB1, 0xCB, 0x0F, 0x94, 0xC2 }, [ & ]( regs_t& r ) {
            const auto eq{ static_cast< std::uint32_t >( r[ k_rax ] ) == static_cast< std::uint32_t >( r[ k_rbx ] ) };

            if ( eq )
                r[ k_rbx ] = static_cast< std::uint32_t >( r[ k_rcx ] );
            else
                r[ k_rax ] = static_cast< std::uint32_t >( r[ k_rbx ] );

            zf_to_dl( r, eq );
        } );
        check( "cmpxchg bl, cl; setz dl", { 0x0F, 0xB0, 0xCB, 0x0F, 0x94, 0xC2 }, [ & ]( regs_t& r ) {
            const auto eq{ ( r[ k_rax ] & 0xFF ) == ( r[ k_rbx ] & 0xFF ) };
            const auto old{ r[ k_rbx ] & 0xFF };

            if ( eq )
                r[ k_rbx ] = ( r[ k_rbx ] & ~0xFFULL ) | ( r[ k_rcx ] & 0xFF );
            else
                r[ k_rax ] = ( r[ k_rax ] & ~0xFFULL ) | old;

            zf_to_dl( r, eq );
        } );

        // bit scans and counts: results as the processor gives them; bsf / bsr of zero keep the whole destination
        const auto low8{ []( regs_t& r, const bool v ) { r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL ) | ( v ? 1 : 0 ); } };
        check( "bsf rax, rbx", { 0x48, 0x0F, 0xBC, 0xC3 }, []( regs_t& r ) {
            if ( r[ k_rbx ] != 0 )
                r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( r[ k_rbx ] ) );
        } );
        check( "bsf eax, ebx", { 0x0F, 0xBC, 0xC3 }, []( regs_t& r ) {
            if ( z32( r[ k_rbx ] ) != 0 )
                r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( z32( r[ k_rbx ] ) ) );
        } );
        check(
            "xor ebx, ebx; bsf rax, rbx (zero source keeps rax)", { 0x31, 0xDB, 0x48, 0x0F, 0xBC, 0xC3 },
            []( regs_t& r ) { r[ k_rbx ] = 0; } );
        check( "xor ebx, ebx; bsf eax, ebx (zero source keeps rax)", { 0x31, 0xDB, 0x0F, 0xBC, 0xC3 }, []( regs_t& r ) {
            r[ k_rbx ] = 0;
        } );
        check(
            "mov eax, eax; xor ebx, ebx; bsr eax, ebx (what was clear stays so)",
            { 0x89, 0xC0, 0x31, 0xDB, 0x0F, 0xBD, 0xC3 }, []( regs_t& r ) {
                r[ k_rbx ] = 0;
                r[ k_rax ] = z32( r[ k_rax ] );
            } );
        check(
            "xor ebx, ebx; bsr rax, rbx (zero source keeps rax)", { 0x31, 0xDB, 0x48, 0x0F, 0xBD, 0xC3 },
            []( regs_t& r ) { r[ k_rbx ] = 0; } );
        check( "bsr rax, rbx", { 0x48, 0x0F, 0xBD, 0xC3 }, []( regs_t& r ) {
            if ( r[ k_rbx ] != 0 )
                r[ k_rax ] = static_cast< std::uint64_t >( 63 - std::countl_zero( r[ k_rbx ] ) );
        } );
        check( "tzcnt rax, rbx", { 0xF3, 0x48, 0x0F, 0xBC, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( r[ k_rbx ] ) );
        } );
        check( "tzcnt eax, ebx", { 0xF3, 0x0F, 0xBC, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( static_cast< std::uint32_t >( r[ k_rbx ] ) ) );
        } );
        check( "lzcnt rax, rbx", { 0xF3, 0x48, 0x0F, 0xBD, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = static_cast< std::uint64_t >( std::countl_zero( r[ k_rbx ] ) );
        } );
        check( "lzcnt ax, bx", { 0x66, 0xF3, 0x0F, 0xBD, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = ( r[ k_rax ] & ~0xFFFFULL )
                       | static_cast< std::uint64_t >( std::countl_zero( static_cast< std::uint16_t >( r[ k_rbx ] ) ) );
        } );
        check( "popcnt rax, rbx", { 0xF3, 0x48, 0x0F, 0xB8, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = static_cast< std::uint64_t >( std::popcount( r[ k_rbx ] ) );
        } );
        check( "bsf rax, rbx; setz cl", { 0x48, 0x0F, 0xBC, 0xC3, 0x0F, 0x94, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, r[ k_rbx ] == 0 );

            if ( r[ k_rbx ] != 0 )
                r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( r[ k_rbx ] ) );
        } );
        check( "tzcnt eax, ebx; setc cl", { 0xF3, 0x0F, 0xBC, 0xC3, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, z32( r[ k_rbx ] ) == 0 );
            r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( static_cast< std::uint32_t >( r[ k_rbx ] ) ) );
        } );
        check( "tzcnt rax, rbx; setz cl", { 0xF3, 0x48, 0x0F, 0xBC, 0xC3, 0x0F, 0x94, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, ( r[ k_rbx ] & 1 ) != 0 );
            r[ k_rax ] = static_cast< std::uint64_t >( std::countr_zero( r[ k_rbx ] ) );
        } );
        check( "lzcnt rax, rbx; setc cl", { 0xF3, 0x48, 0x0F, 0xBD, 0xC3, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, r[ k_rbx ] == 0 );
            r[ k_rax ] = static_cast< std::uint64_t >( std::countl_zero( r[ k_rbx ] ) );
        } );
        check( "popcnt rax, rbx; setz cl", { 0xF3, 0x48, 0x0F, 0xB8, 0xC3, 0x0F, 0x94, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, r[ k_rbx ] == 0 );
            r[ k_rax ] = static_cast< std::uint64_t >( std::popcount( r[ k_rbx ] ) );
        } );
        check( "popcnt rax, rbx; setc cl", { 0xF3, 0x48, 0x0F, 0xB8, 0xC3, 0x0F, 0x92, 0xC1 }, [ & ]( regs_t& r ) {
            low8( r, false );
            r[ k_rax ] = static_cast< std::uint64_t >( std::popcount( r[ k_rbx ] ) );
        } );
        check( "movsx rax, bl", { 0x48, 0x0F, 0xBE, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = static_cast< std::uint64_t >(
                static_cast< std::int64_t >( static_cast< std::int8_t >( r[ k_rbx ] ) ) );
        } );
        check( "xchg rax, rbx", { 0x48, 0x87, 0xD8 }, []( regs_t& r ) { std::swap( r[ k_rax ], r[ k_rbx ] ); } );
        check( "cmp eax, ebx; setl cl", { 0x39, 0xD8, 0x0F, 0x9C, 0xC1 }, []( regs_t& r ) {
            r[ k_rcx ] = ( r[ k_rcx ] & ~0xFFULL )
                       | ( static_cast< std::int32_t >( r[ k_rax ] ) < static_cast< std::int32_t >( r[ k_rbx ] ) ? 1
                                                                                                                 : 0 );
        } );
        check( "cmp rax, rbx; cmovb rax, rbx", { 0x48, 0x39, 0xD8, 0x48, 0x0F, 0x42, 0xC3 }, []( regs_t& r ) {
            r[ k_rax ] = r[ k_rax ] < r[ k_rbx ] ? r[ k_rbx ] : r[ k_rax ];
        } );
        check( "cmp eax, ebx; adc ecx, edx", { 0x39, 0xD8, 0x11, 0xD1 }, []( regs_t& r ) {
            r[ k_rcx ] = z32( r[ k_rcx ] + r[ k_rdx ] + ( z32( r[ k_rax ] ) < z32( r[ k_rbx ] ) ? 1 : 0 ) );
        } );
        check(
            "xor edx, edx; div ebx", { 0x31, 0xD2, 0xF7, 0xF3 },
            []( regs_t& r ) {
                const auto a{ static_cast< std::uint32_t >( r[ k_rax ] ) };
                const auto b{ static_cast< std::uint32_t >( r[ k_rbx ] ) };
                r[ k_rax ] = a / b;
                r[ k_rdx ] = a % b;
            },
            []( const regs_t& r ) { return z32( r[ k_rbx ] ) != 0; } );
        check(
            "cdq; idiv ebx", { 0x99, 0xF7, 0xFB },
            []( regs_t& r ) {
                const auto a{ static_cast< std::int32_t >( r[ k_rax ] ) };
                const auto b{ static_cast< std::int32_t >( r[ k_rbx ] ) };
                r[ k_rax ] = static_cast< std::uint32_t >( a / b );
                r[ k_rdx ] = static_cast< std::uint32_t >( a % b );
            },
            []( const regs_t& r ) {
                return z32( r[ k_rbx ] ) != 0
                    && !( z32( r[ k_rax ] ) == 0x8000'0000 && z32( r[ k_rbx ] ) == 0xFFFF'FFFF );
            } );
        // by a byte: the quotient is al, the remainder ah, and edx stays
        check(
            "movzx eax, al; div bl", { 0x0F, 0xB6, 0xC0, 0xF6, 0xF3 },
            []( regs_t& r ) {
                const auto a{ r[ k_rax ] & 0xFF };
                const auto b{ r[ k_rbx ] & 0xFF };
                r[ k_rax ] = ( a % b ) << 8 | a / b;
            },
            []( const regs_t& r ) { return ( r[ k_rbx ] & 0xFF ) != 0; } );

        check_passed_halves( );
        check_read_halves( );

        // an instruction the dispatcher does not model is handed to the machine, and nothing else is touched
        {
            symbolic::c_arena                   arena{ };
            c_register_machine                  m{ arena };
            const std::array< std::uint8_t, 2 > cpuid{ 0x0F, 0xA2 };
            const auto                          dec{ arch::x64::decode( cpuid ) };
            arch::x64::execute_instruction( m, *dec );
            expect_true( "cpuid: handed to the machine as unmodelled", m.m_unmodelled == 1 && m.m_unexpected.empty( ) );
        }

        // the stack and flow instructions are the machine's
        {
            symbolic::c_arena  arena{ };
            c_register_machine m{ arena };

            for ( const std::vector< std::uint8_t >& b :
                  { std::vector< std::uint8_t >{ 0x50 }, { 0x58 }, { 0x9C }, { 0x9D }, { 0xC3 }, { 0xFF, 0xE0 } } )
                arch::x64::execute_instruction( m, *arch::x64::decode( b ) );
            const std::vector< std::string > want{ "push", "pop", "move_rsp", "pushfq", "popfq", "ret", "jmp" };
            expect_true(
                std::format(
                    "push/pop/pushfq/popfq/ret/jmp are asked of the machine ({} calls)", m.m_unexpected.size( ) ),
                m.m_unexpected == want );
        }

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
