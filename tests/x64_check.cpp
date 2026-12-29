#include <array>
#include <cstdint>
#include <format>
#include <intrin.h>
#include <optional>
#include <random>
#include <ranges>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "arch/x64/branches.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/instruction.hpp"
#include "arch/x64/operations.hpp"
#include "check.hpp"

namespace devmp::tests {

    namespace {

        std::uint64_t mask( const std::uint8_t w ) {
            return symbolic::width_mask( w );
        }

        std::int64_t sext( const std::uint64_t v, const std::uint8_t w ) {
            const auto s{ 64U - w * 8U };
            return static_cast< std::int64_t >( v << s ) >> s;
        }

        bool sign( const std::uint64_t v, const std::uint8_t w ) {
            return ( ( v >> ( w * 8U - 1U ) ) & 1U ) != 0;
        }

        bool parity( const std::uint64_t v ) {
            return ( __popcnt( static_cast< unsigned >( v & 0xFF ) ) & 1U ) == 0;
        }

        symbolic::c_value named( symbolic::c_arena& a, const char* name, const std::uint8_t width ) {
            return { a, a.symbol( name, width ) };
        }

        /// @brief the right flags of one operation with width w
        struct ref_flags_t {
            bool m_cf, m_of, m_zf, m_sf, m_pf;
        };

        /// the value of a 0/1 flag expression under @p bind
        std::optional< bool > flag(
            symbolic::c_arena&                                      a,
            const symbolic::id_t                                    e,
            const std::unordered_map< std::string, std::uint64_t >& bind ) {
            const auto v{ a.evaluate( e, bind ) };

            if ( !v )
                return std::nullopt;

            return ( *v & 1U ) != 0;
        }

        /// @brief every condition code against the reference flags
        void check_conditions(
            symbolic::c_arena&                                      a,
            const arch::x64::flags_t&                               f,
            const ref_flags_t&                                      r,
            const std::unordered_map< std::string, std::uint64_t >& bind,
            const std::string&                                      what ) {
            const std::array< std::pair< arch::x64::e_condition, bool >, 16 > want{ {
                { arch::x64::e_condition::equal, r.m_zf },
                { arch::x64::e_condition::not_equal, !r.m_zf },
                { arch::x64::e_condition::below, r.m_cf },
                { arch::x64::e_condition::above_or_equal, !r.m_cf },
                { arch::x64::e_condition::below_or_equal, r.m_cf || r.m_zf },
                { arch::x64::e_condition::above, !r.m_cf && !r.m_zf },
                { arch::x64::e_condition::sign, r.m_sf },
                { arch::x64::e_condition::no_sign, !r.m_sf },
                { arch::x64::e_condition::overflow, r.m_of },
                { arch::x64::e_condition::no_overflow, !r.m_of },
                { arch::x64::e_condition::parity, r.m_pf },
                { arch::x64::e_condition::no_parity, !r.m_pf },
                { arch::x64::e_condition::less, r.m_sf != r.m_of },
                { arch::x64::e_condition::greater_or_equal, r.m_sf == r.m_of },
                { arch::x64::e_condition::less_or_equal, r.m_zf || r.m_sf != r.m_of },
                { arch::x64::e_condition::greater, !r.m_zf && r.m_sf == r.m_of },
            } };

            for ( const auto& [ cond, value ] : want ) {
                const auto c{ arch::x64::condition( a, f, cond ) };
                expect_true(
                    std::format( "{}: condition {} = {}", what, static_cast< int >( cond ), value ),
                    c && flag( a, c->id( ), bind ) == value );
            }
        }

    } // namespace

    /// @brief with unknown flags no condition has a value, and the carry is unknown
    static void check_unknown( ) {
        symbolic::c_arena        a{ };
        const arch::x64::flags_t none{ };
        expect_true( "unknown flags: no condition", !arch::x64::condition( a, none, arch::x64::e_condition::equal ) );
        expect_true(
            "unknown flags: carry has no value", !a.evaluate( arch::x64::carry_or_unknown( a, none ).id( ), { } ) );
    }

    /// @brief register views, through the decoder: each `mov r, r` names its register operand as the GPR view it is
    static void check_registers( ) {
        const auto first_reg{ []( const std::vector< std::uint8_t >& bytes ) -> std::optional< arch::x64::gpr_view_t > {
            const auto i{ arch::x64::decode( bytes ) };
            return i && i->m_operands[ 0 ].m_kind == arch::x64::e_operand_kind::reg
                     ? i->m_operands[ 0 ].m_register.gpr( )
                     : std::nullopt;
        } };
        const auto is{
            []( const std::optional< arch::x64::gpr_view_t >& v, const int index, const int bits, const int offset ) {
                return v && v->m_index == index && v->m_bits == bits && v->m_bit_offset == offset;
            } };
        expect_true( "mov rcx, rcx: rcx", is( first_reg( { 0x48, 0x89, 0xC9 } ), 1, 64, 0 ) );
        expect_true( "mov ecx, ecx: ecx", is( first_reg( { 0x89, 0xC9 } ), 1, 32, 0 ) );
        expect_true( "mov cx, cx: cx", is( first_reg( { 0x66, 0x89, 0xC9 } ), 1, 16, 0 ) );
        expect_true( "mov cl, cl: cl", is( first_reg( { 0x88, 0xC9 } ), 1, 8, 0 ) );
        expect_true( "mov ch, ch: ch (byte 1 of rcx)", is( first_reg( { 0x88, 0xED } ), 1, 8, 8 ) );
        expect_true(
            "mov spl, spl: spl (REX turns ah's encoding into spl)", is( first_reg( { 0x40, 0x88, 0xE4 } ), 4, 8, 0 ) );
        expect_true( "mov r9d, r9d: r9d", is( first_reg( { 0x45, 0x89, 0xC9 } ), 9, 32, 0 ) );

        // a rip-relative operand: its base is a register, but not one of the sixteen GPRs
        const auto rip{ arch::x64::decode( std::vector< std::uint8_t >{ 0x48, 0x8B, 0x05, 0, 0, 0, 0 } ) };
        expect_true(
            "mov rax, [rip]: base is a register that is not a GPR",
            rip
                && rip->m_operands[ 1 ].m_kind == arch::x64::e_operand_kind::memory
                && rip->m_operands[ 1 ].m_base.is_valid( )
                && !rip->m_operands[ 1 ].m_base.gpr( )
                && rip->m_operands[ 1 ].rip_relative( ) );
        expect_true( "no register: none", !arch::x64::register_t{ }.gpr( ) );
        expect_true( "bytes that do not decode: none", !arch::x64::decode( std::vector< std::uint8_t >{ 0x48 } ) );
        expect_true( "an empty buffer: none", !arch::x64::decode( std::span< const std::uint8_t >{ } ) );
    }

    /// @brief direct branches, found at every byte and written
    static void check_branches( ) {
        // nop; call +3; jmp to itself; a call one byte short
        const std::vector< std::uint8_t > code{ 0x90, 0xE8, 3, 0, 0, 0, 0xE9, 0xFB, 0xFF, 0xFF, 0xFF, 0xE8, 0, 0, 0 };
        const auto                        found{ arch::x64::direct_branches( code, binary::c_rva{ 0x1000 } )
                                                 | std::ranges::to< std::vector >( ) };

        expect_true( "two branches", found.size( ) == 2 );

        if ( found.size( ) == 2 ) {
            expect_true(
                "the call", found[ 0 ].m_call
                                && found[ 0 ].m_at == binary::c_rva{ 0x1001 }
                                && found[ 0 ].m_target == binary::c_rva{ 0x1009 } );
            expect_true(
                "the jmp", !found[ 1 ].m_call
                               && found[ 1 ].m_at == binary::c_rva{ 0x1006 }
                               && found[ 1 ].m_target == binary::c_rva{ 0x1006 } );
        }

        expect_true(
            "none in four bytes",
            std::ranges::empty( arch::x64::direct_branches( std::span{ code }.last( 4 ), { } ) ) );

        // call -6 from the start of an image, and to the image itself
        const std::vector< std::uint8_t > low{ 0xE8, 0xFA, 0xFF, 0xFF, 0xFF, 0xE8, 0xF6, 0xFF, 0xFF, 0xFF };
        const auto before{ arch::x64::direct_branches( low, { } ) | std::ranges::to< std::vector >( ) };

        expect_true( "a call to before the image leads nowhere in one", before.size( ) == 2 && !before[ 0 ].m_target );
        expect_true( "one to its first byte does", before.size( ) == 2 && before[ 1 ].m_target == binary::c_rva{ } );

        const auto back{ arch::x64::jump( binary::c_rva{ 0x2000 }, binary::c_rva{ 0x1000 } ) };

        expect_true( "a jmp written", back == std::array< std::uint8_t, 5 >{ 0xE9, 0xFB, 0xEF, 0xFF, 0xFF } );
        expect_true( "a jmp too far", !arch::x64::jump( { }, binary::c_rva{ 0x9000'0000 } ) );
    }

    /// @brief AVX instructions that can be executed outside of their program, and the register their address comes from
    static void check_run_apart( ) {
        struct case_t {
            std::string                 m_name{ };
            std::vector< std::uint8_t > m_bytes{ };
            bool                        m_runs{ };
            bool                        m_stores{ };
        };

        const std::vector< case_t > cases{
            { "vaddps xmm1, xmm0, xmm2", { 0xC5, 0xF8, 0x58, 0xCA }, true },
            { "vaddps ymm0, ymm1, [ rcx + 8 ]", { 0xC5, 0xF4, 0x58, 0x41, 0x08 }, true },
            { "vmovups ymm0, [ rsp + 20h ]", { 0xC5, 0xFC, 0x10, 0x44, 0x24, 0x20 }, true },
            { "vmovups [ rdx ], ymm0", { 0xC5, 0xFC, 0x11, 0x02 }, true, true },
            { "vmaskmovps xmm0, xmm1, [ rdx ]", { 0xC4, 0xE2, 0x71, 0x2C, 0x02 } },
            { "vgatherdps xmm0, [ rsp + xmm0 ], xmm1", { 0xC4, 0xE2, 0x71, 0x92, 0x04, 0x04 } },
            { "vmovq rsp, xmm0", { 0xC4, 0xE1, 0xF9, 0x7E, 0xC4 } },
            { "addps xmm0, xmm1", { 0x0F, 0x58, 0xC1 } },
            { "rorx ecx, edx, 7", { 0xC4, 0xE3, 0x7B, 0xF0, 0xCA, 0x07 } },
            { "vldmxcsr [ rcx ]", { 0xC5, 0xF8, 0xAE, 0x11 } },
        };

        for ( const auto& [ name, bytes, runs, stores ] : cases ) {
            const auto out{ arch::x64::detach( bytes ) };

            expect_true( std::format( "{}: {}", name, runs ? "runs apart" : "does not" ), out.has_value( ) == runs );

            if ( out )
                expect_true( name + ": whether it stores", out->m_stores == stores );
        }
    }

    /// @brief a number in memory put into a register, and what then means another thing
    static void check_with_register( ) {
        // insertps xmm0, [ rcx ], imm: which of four numbers is a matter of a register alone
        for ( const auto& [ immediate, same ] : { std::pair{ 0x10, true }, std::pair{ 0x50, false } } )
            expect_true(
                std::format( "insertps by {:#x}", immediate ),
                arch::x64::with_register(
                    std::vector< std::uint8_t >{ 0x66, 0x0F, 0x3A, 0x21, 0x01,
                                                 static_cast< std::uint8_t >( immediate ) },
                    3 )
                        .has_value( )
                    == same );

        // vmovss with two registers takes a third
        expect_true(
            "vmovss xmm0, [ rcx ]",
            !arch::x64::with_register( std::vector< std::uint8_t >{ 0xC5, 0xFA, 0x10, 0x01 }, 3 ) );

        // vaddps by whole ymm registers
        expect_true(
            "vaddps ymm0, ymm1, [ rcx ]",
            !arch::x64::with_register( std::vector< std::uint8_t >{ 0xC5, 0xF4, 0x58, 0x01 }, 3 ) );

        const auto computes{ []( const std::vector< std::uint8_t >& bytes ) {
            const auto i{ arch::x64::decode( bytes ) };

            return i && i->m_computes;
        } };

        expect_true( "vaddps of xmm computes", computes( { 0xC5, 0xF8, 0x58, 0xCA } ) );
        expect_true( "cpuid is as it was", computes( { 0x0F, 0xA2 } ) );
        expect_true( "xgetbv is as it was", computes( { 0x0F, 0x01, 0xD0 } ) );
        expect_true( "rdtsc says another thing each time", !computes( { 0x0F, 0x31 } ) );
        expect_true( "vaddps of ymm is more than it can", !computes( { 0xC5, 0xF4, 0x58, 0xCA } ) );
    }

    static int run( ) {
        std::mt19937_64 rnd{ 0x86C0DEULL };

        for ( const auto w : { std::uint8_t{ 1 }, std::uint8_t{ 2 }, std::uint8_t{ 4 }, std::uint8_t{ 8 } } ) {
            const std::uint64_t          m{ mask( w ) };
            std::vector< std::uint64_t > values{ 0, 1, 2, m, m - 1, m >> 1, ( m >> 1 ) + 1, 0x55 & m, 0xAA & m };

            for ( int i{ }; i < 24; ++i )
                values.push_back( rnd( ) & m );

            symbolic::c_arena a{ };
            const auto        x{ named( a, "x", w ) };
            const auto        y{ named( a, "y", w ) };
            const auto        c{ named( a, "c", 1 ) };
            const auto        add_f{ arch::x64::flags_add( x, y, x + y ) };
            const auto        sub_f{ arch::x64::flags_sub( x, y, x - y ) };
            const auto        adc_f{ arch::x64::flags_add( x, y, x + y + c.as( w ), c ) };
            const auto        sbb_f{ arch::x64::flags_sub( x, y, x - y - c.as( w ), c ) };
            const auto        and_f{ arch::x64::flags_logic( x & y ) };

            for ( const std::uint64_t xv : values )
                for ( const std::uint64_t yv :
                      { values[ ( xv * 7 + 3 ) % values.size( ) ], values[ ( xv * 13 + 1 ) % values.size( ) ], xv } )
                    for ( const auto cv : { 0ULL, 1ULL } ) {
                        const std::unordered_map< std::string, std::uint64_t > bind{ { "x", xv },
                                                                                     { "y", yv },
                                                                                     { "c", cv } };
                        const auto at{ std::format( "w{} x={:#x} y={:#x} c={}", w, xv, yv, cv ) };
                        const auto check{ [ & ](
                                              const char* op, const arch::x64::flags_t& f, const std::uint64_t res,
                                              const ref_flags_t& r ) {
                            const auto what{ std::format( "{} {}", op, at ) };
                            expect_true( what + ": result", a.evaluate( f.m_res, bind ) == std::optional{ res & m } );
                            expect_true( what + ": CF", flag( a, f.m_cf, bind ) == r.m_cf );
                            expect_true( what + ": OF", flag( a, f.m_of, bind ) == r.m_of );
                            expect_true( what + ": ZF", flag( a, arch::x64::zero_flag( a, f ).id( ), bind ) == r.m_zf );
                            expect_true( what + ": SF", flag( a, arch::x64::sign_flag( a, f ).id( ), bind ) == r.m_sf );
                            expect_true(
                                what + ": PF", flag( a, arch::x64::parity_flag( a, f ).id( ), bind ) == r.m_pf );
                            check_conditions( a, f, r, bind, what );
                        } };
                        const auto refs{ [ & ]( const std::uint64_t res, const bool cf, const bool of ) {
                            return ref_flags_t{ cf, of, ( res & m ) == 0, sign( res, w ), parity( res ) };
                        } };

                        // add / adc
                        for ( const auto with_carry : { false, true } ) {
                            const auto ci{ with_carry ? cv : 0 };
                            const auto res{ ( xv + yv + ci ) & m };
                            const auto cf{ w == 8 ? ( res < xv || ( ci != 0 && res == xv ) )
                                                  : ( ( xv + yv + ci ) >> ( w * 8 ) ) != 0 };
                            const auto of{ sign( xv, w ) == sign( yv, w ) && sign( res, w ) != sign( xv, w ) };

                            if ( !with_carry && cv != 0 )
                                continue;

                            check( with_carry ? "adc" : "add", with_carry ? adc_f : add_f, res, refs( res, cf, of ) );
                        }

                        // sub / sbb
                        for ( const auto with_borrow : { false, true } ) {
                            const auto bi{ with_borrow ? cv : 0 };
                            const auto res{ ( xv - yv - bi ) & m };
                            const auto cf{ xv < yv || ( bi != 0 && xv == yv ) };
                            const auto of{ sign( xv, w ) != sign( yv, w ) && sign( res, w ) != sign( xv, w ) };

                            if ( !with_borrow && cv != 0 )
                                continue;

                            check( with_borrow ? "sbb" : "sub", with_borrow ? sbb_f : sub_f, res, refs( res, cf, of ) );
                        }

                        if ( cv == 0 )
                            check( "and", and_f, xv & yv, refs( xv & yv, false, false ) );
                    }

            // the double-width product, signed and unsigned, and the multiply flags
            for ( const auto is_signed : { false, true } ) {
                const auto p{ arch::x64::multiply_wide( x, y, w, is_signed ) };
                const auto f{ arch::x64::flags_mul( p, is_signed ) };

                for ( const auto xv : values ) {
                    const auto    yv{ values[ ( xv * 5 + 2 ) % values.size( ) ] };
                    std::uint64_t lo{ };
                    std::uint64_t hi{ };

                    if ( w == 8 ) {
                        if ( is_signed ) {
                            std::int64_t h{ };
                            lo = static_cast< std::uint64_t >(
                                _mul128( static_cast< std::int64_t >( xv ), static_cast< std::int64_t >( yv ), &h ) );
                            hi = static_cast< std::uint64_t >( h );
                        }
                        else {
                            lo = _umul128( xv, yv, &hi );
                        }
                    }
                    else {
                        const auto full{ is_signed ? static_cast< std::uint64_t >( sext( xv, w ) * sext( yv, w ) )
                                                   : xv * yv };
                        lo = full & m;
                        hi = ( full >> ( w * 8 ) ) & m;
                    }

                    const auto overflow{ is_signed ? ( hi & m ) != ( sign( lo, w ) ? m : 0 ) : ( hi & m ) != 0 };
                    const std::unordered_map< std::string, std::uint64_t > bind{ { "x", xv }, { "y", yv } };
                    const auto what{ std::format( "{}mul w{} {:#x}*{:#x}", is_signed ? "i" : "", w, xv, yv ) };
                    expect_true( what + ": low", a.evaluate( p.m_lo.id( ), bind ) == std::optional{ lo & m } );
                    expect_true( what + ": high", a.evaluate( p.m_hi.id( ), bind ) == std::optional{ hi & m } );
                    expect_true(
                        what + ": CF=OF", flag( a, f.m_cf, bind ) == overflow && flag( a, f.m_of, bind ) == overflow );
                }
            }

            // sign / zero extension to 8 bytes, rotation by every count
            for ( const auto xv : values ) {
                const std::unordered_map< std::string, std::uint64_t > bind{ { "x", xv } };
                expect_true(
                    std::format( "sign-extend w{} {:#x}", w, xv ),
                    a.evaluate( arch::x64::extend( x, w, 8, true ).id( ), bind )
                        == std::optional{ static_cast< std::uint64_t >( sext( xv, w ) ) } );
                expect_true(
                    std::format( "zero-extend w{} {:#x}", w, xv ),
                    a.evaluate( arch::x64::extend( x, w, 8, false ).id( ), bind ) == std::optional{ xv } );
                const auto bits{ w * 8U };

                for ( unsigned n{ }; n < bits; n += ( bits > 16 ? 5 : 1 ) ) {
                    const auto          cnt{ x.same_width( n ) };
                    const auto          rol{ n == 0 ? xv : ( ( xv << n ) | ( xv >> ( bits - n ) ) ) & m };
                    const std::uint64_t ror{ n == 0 ? xv : ( ( xv >> n ) | ( xv << ( bits - n ) ) ) & m };
                    expect_true(
                        std::format( "rol w{} {:#x} by {}", w, xv, n ),
                        a.evaluate( arch::x64::rotate( symbolic::e_kind::shl, x, cnt ).id( ), bind )
                            == std::optional{ rol } );
                    expect_true(
                        std::format( "ror w{} {:#x} by {}", w, xv, n ),
                        a.evaluate( arch::x64::rotate( symbolic::e_kind::shr, x, cnt ).id( ), bind )
                            == std::optional{ ror } );
                }
            }
        }

        check_unknown( );
        check_registers( );
        check_branches( );
        check_run_apart( );
        check_with_register( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
