#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <initializer_list>
#include <string>

#include "built_function.hpp"
#include "check.hpp"
#include "devirt/judge/vector_use.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "recovered_code.hpp"

namespace {

    using namespace devmp;
    using namespace devmp::tests;

    // two of the program's own functions
    constexpr auto          k_first{ k_pair };
    constexpr std::uint32_t k_next{ k_vm_code + 0x180 };

    constexpr std::uint32_t k_mask{ k_imports + 0x400 }; ///< a constant of 16 bytes

    /// xmm0 = xmm0 + xmm1, xmm1 = xmm0 - xmm1: two numbers as rustc returns them
    const bytes_t k_gives_two{
        0x0F, 0x28, 0xD0,       // movaps xmm2, xmm0
        0xF2, 0x0F, 0x58, 0xC1, // addsd xmm0, xmm1
        0xF2, 0x0F, 0x5C, 0xD1, // subsd xmm2, xmm1
        0x0F, 0x28, 0xCA,       // movaps xmm1, xmm2
        0xC3,
    };

    const bytes_t k_multiplies{ 0xF2, 0x0F, 0x59, 0xC1, 0xC3 }; ///< mulsd xmm0, xmm1; ret
    const bytes_t k_takes_root{ 0xF2, 0x0F, 0x51, 0xC0, 0xC3 }; ///< sqrtsd xmm0, xmm0; ret

    // what a caller does with the result
    const bytes_t k_reads_number{ 0xF2, 0x0F, 0x11, 0x44, 0x24, 0x20, 0xC3 }; ///< movsd [ rsp + 20h ], xmm0; ret
    const bytes_t k_reads_vector{ 0x0F, 0x11, 0x44, 0x24, 0x20, 0xC3 };       ///< movups [ rsp + 20h ], xmm0; ret
    const bytes_t k_reads_rax{ 0x8B, 0xD0, 0xC3 };                            ///< mov edx, eax; ret

    constexpr std::string_view k_takes{ "takes something in an xmm register" };

    /// @brief why there is no code for the function of @p file, empty if there is some
    /// @param first the function at k_first, @p next the one at k_next
    [[nodiscard]] std::string refused_in( bytes_t file, const bytes_t& first, const bytes_t& next ) {
        // a function that never writes rax is not kept as a call, its caller may still have something in there
        const auto writes_rax{ [ &file ]( const std::uint32_t at, const bytes_t& then ) {
            put( file, at, std::array< std::uint8_t, 2 >{ 0x33, 0xC0 } ); // xor eax, eax
            std::ranges::copy( then, file.begin( ) + at + 2 );
        } };

        writes_rax( k_first, first );
        writes_rax( k_next, next );
        std::ranges::fill_n( file.begin( ) + k_mask, 16, std::uint8_t{ 0x7F } );

        return tried_in( file ).m_why;
    }

    /// @brief the same for the function @p code, @p after behind the call of it
    [[nodiscard]] std::string refused(
        const bytes_t& code,
        const bytes_t& after,
        const bytes_t& first = k_gives_two,
        const bytes_t& next  = { 0xC3 } ) {
        return refused_in( beside_a_pair( code, after, false ), first, next );
    }

    /// @brief the same without a call of it that can be seen
    [[nodiscard]] std::string refused_alone( const bytes_t& code ) {
        return refused_in( in_protector( called( code ) ), k_gives_two, { 0xC3 } );
    }

    void expect_native( const std::string& what, const std::string& why ) {
        expect_equal( what + ": native", why, "" );
    }

    void expect_refused( const std::string& what, const std::string& why, const std::string_view reason ) {
        expect_true( std::format( "{}: refused for its reason, not \"{}\"", what, why ), why.contains( reason ) );
    }

    /// @brief sub rsp, 38h; call the function at k_first; @p then; add rsp, 38h; ret
    [[nodiscard]] bytes_t around_first( const bytes_t& then ) {
        bytes_t out{ 0x48, 0x83, 0xEC, 0x38 };

        to( out, { 0xE8 }, k_first );

        out.append_range( then );

        plain( out, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } );

        return out;
    }

    /// @brief the same with a call of slot 0 behind @p then
    [[nodiscard]] bytes_t passed_on( const std::initializer_list< std::uint8_t > then ) {
        bytes_t out{ 0x48, 0x83, 0xEC, 0x38 };

        to( out, { 0xE8 }, k_first );
        plain( out, then );
        to( out, { 0xFF, 0x15 }, k_slots );
        plain( out, { 0x48, 0x83, 0xC4, 0x38, 0xC3 } );

        return out;
    }

    /// @brief the function itself returns more than one number
    void check_given_back( ) {
        constexpr std::string_view k_reason{ "a caller reads what it leaves in xmm1" };

        // movsd [ rsp + 20h ], xmm1; ret
        expect_refused( "two numbers", refused( k_gives_two, { 0xF2, 0x0F, 0x11, 0x4C, 0x24, 0x20, 0xC3 } ), k_reason );
        expect_native( "the second one is not read", refused( k_gives_two, k_reads_number ) );

        // cvtsi2sd xmm1, eax; movsd [ rsp + 20h ], xmm1; ret
        expect_native(
            "another number replaces the second one",
            refused( k_gives_two, { 0xF2, 0x0F, 0x2A, 0xC8, 0xF2, 0x0F, 0x11, 0x4C, 0x24, 0x20, 0xC3 } ) );

        // movsd xmm3, [ rcx ]; ret, and its caller: movsd [ rsp + 20h ], xmm3; ret
        expect_refused(
            "a fourth one", refused( { 0xF2, 0x0F, 0x10, 0x19, 0xC3 }, { 0xF2, 0x0F, 0x11, 0x5C, 0x24, 0x20, 0xC3 } ),
            "a caller reads what it leaves in xmm3" );

        // sqrtsd xmm0, xmm0; ret: the caller knows that xmm1 stays
        expect_native(
            "xmm1 is read, but it is the caller's",
            refused( k_takes_root, { 0xF2, 0x0F, 0x58, 0xC1, 0x0F, 0x28, 0xF0, 0xC3 } ) );
    }

    /// @brief no caller shows what it returns
    void check_unshown( ) {
        constexpr std::string_view k_reason{ "it leaves something in xmm1" };

        expect_refused( "two numbers for somebody", refused_alone( k_gives_two ), k_reason );

        // test ecx, ecx; je over; subsd xmm1, xmm0; over: ret
        expect_refused(
            "the second one changes on one way",
            refused_alone( { 0x85, 0xC9, 0x74, 0x04, 0xF2, 0x0F, 0x5C, 0xC8, 0xC3 } ), k_reason );

        // mulsd xmm1, xmm0; addsd xmm0, xmm1; vzeroupper; ret
        expect_native(
            "it is part of the first",
            refused_alone( { 0xF2, 0x0F, 0x59, 0xC8, 0xF2, 0x0F, 0x58, 0xC1, 0xC5, 0xF8, 0x77, 0xC3 } ) );

        // mulsd xmm1, xmm0; test ecx, ecx; je over; addsd xmm0, xmm1; over: ret
        expect_native(
            "it is on one way",
            refused_alone( { 0xF2, 0x0F, 0x59, 0xC8, 0x85, 0xC9, 0x74, 0x04, 0xF2, 0x0F, 0x58, 0xC1, 0xC3 } ) );

        // movaps xmm1, xmm0; and edx, 3; again: test edx, edx; je done; addsd xmm0, xmm1; mulsd xmm1, xmm1; dec edx;
        // jmp again; done: ret
        expect_native( "a loop needs it for the next round", refused_alone( { 0x0F, 0x28, 0xC8, 0x83, 0xE2, 0x03,
                                                                              0x85, 0xD2, 0x74, 0x0C, 0xF2, 0x0F,
                                                                              0x58, 0xC1, 0xF2, 0x0F, 0x59, 0xC9,
                                                                              0xFF, 0xCA, 0xEB, 0xF0, 0xC3 } ) );

        // and edx, 3; again: test edx, edx; je done; addsd xmm0, xmm2; addsd xmm1, xmm2; dec edx; jmp again; done: ret
        expect_refused(
            "a loop adds up both", refused_alone( { 0x83, 0xE2, 0x03, 0x85, 0xD2, 0x74, 0x0C, 0xF2, 0x0F, 0x58,
                                                    0xC2, 0xF2, 0x0F, 0x58, 0xCA, 0xFF, 0xCA, 0xEB, 0xF0, 0xC3 } ),
            k_reason );

        expect_native( "it comes from another function", refused_alone( around_first( { } ) ) );

        bytes_t passes{ 0x48, 0x83, 0xEC, 0x28, 0x0F, 0x28, 0xC8 }; // sub rsp, 28h; movaps xmm1, xmm0

        to( passes, { 0xE8 }, k_next );
        plain( passes, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

        expect_native( "it is an argument of another function", refused_alone( passes ) );

        bytes_t ends_in_a_jump{ 0x0F, 0x28, 0xC8 }; // movaps xmm1, xmm0

        to( ends_in_a_jump, { 0xE9 }, k_next );

        expect_native( "or of the last one", refused_alone( ends_in_a_jump ) );
    }

    /// @brief a function that is called returns two numbers
    void check_given_by_called( ) {
        expect_native( "only the first one is used", refused( around_first( { } ), k_reads_number ) );

        // mulsd xmm0, xmm1
        expect_refused(
            "both in what it returns", refused( around_first( { 0xF2, 0x0F, 0x59, 0xC1 } ), k_reads_number ), k_takes );

        // movaps xmm0, xmm1
        expect_refused( "the second one", refused( around_first( { 0x0F, 0x28, 0xC1 } ), k_reads_number ), k_takes );

        // comisd xmm0, xmm1; seta al; movzx eax, al
        expect_refused(
            "a comparison of the two",
            refused( around_first( { 0x66, 0x0F, 0x2F, 0xC1, 0x0F, 0x97, 0xC0, 0x0F, 0xB6, 0xC0 } ), k_reads_rax ),
            k_takes );

        bytes_t kept{ };

        to( kept, { 0xF2, 0x0F, 0x11, 0x0D }, k_data ); // movsd [ data0 ], xmm1

        // the distance is counted from where that ends in the function
        put( kept, 4, k_data - ( k_text + 9 + 8 ) );

        expect_refused( "it is put into a variable", refused( around_first( kept ), k_reads_number ), k_takes );
    }

    /// @brief and that goes to the next function
    void check_passed_on( ) {
        // movaps xmm0, xmm1
        expect_refused( "in another register", refused( passed_on( { 0x0F, 0x28, 0xC1 } ), k_reads_rax ), k_takes );

        // movsd [ rsp + 20h ], xmm0; movsd [ rsp + 28h ], xmm1; lea rcx, [ rsp + 20h ]
        expect_refused(
            "by address",
            refused(
                passed_on(
                    { 0xF2, 0x0F, 0x11, 0x44, 0x24, 0x20, 0xF2, 0x0F, 0x11, 0x4C, 0x24, 0x28, 0x48, 0x8D, 0x4C, 0x24,
                      0x20 } ),
                k_reads_rax ),
            k_takes );

        bytes_t in_place{ 0x48, 0x83, 0xEC, 0x28 }; // sub rsp, 28h

        to( in_place, { 0xE8 }, k_first );
        to( in_place, { 0xE8 }, k_next );
        plain( in_place, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } ); // add rsp, 28h; ret

        expect_refused( "in place", refused( in_place, k_reads_number, k_gives_two, k_multiplies ), k_takes );
        expect_native(
            "to one that takes a single number", refused( in_place, k_reads_number, k_gives_two, k_takes_root ) );
        expect_native( "past an imported one", refused( passed_on( { } ), k_reads_rax ) );
    }

    /// @brief a function that is called takes a whole vector
    void check_passed_vectors( ) {
        // movhlps xmm1, xmm0; addsd xmm0, xmm1; ret
        const bytes_t adds_halves{ 0x0F, 0x12, 0xC8, 0xF2, 0x0F, 0x58, 0xC1, 0xC3 };

        // sub rsp, 28h; @p first; call the function at k_next; add rsp, 28h; ret
        const auto passed{ [ & ]( const std::initializer_list< std::uint8_t > first ) {
            bytes_t out{ 0x48, 0x83, 0xEC, 0x28 };

            plain( out, first );
            to( out, { 0xE8 }, k_next );
            plain( out, { 0x48, 0x83, 0xC4, 0x28, 0xC3 } );

            return refused( out, k_reads_number, k_gives_two, adds_halves );
        } };

        expect_refused( "the one it got itself", passed( { } ), k_takes );

        // movups xmm0, [ rcx ]
        expect_refused( "one from memory", passed( { 0x0F, 0x10, 0x01 } ), "it passes a vector in xmm0" );

        // movsd xmm0, [ rcx ]
        expect_native( "a single number", passed( { 0xF2, 0x0F, 0x10, 0x01 } ) );
    }

    /// @brief arguments and results that fill a register
    void check_vectors( ) {
        // mulps xmm0, xmm1; movhlps xmm1, xmm0; addps xmm0, xmm1; ret
        expect_refused(
            "vectors as arguments",
            refused( { 0x0F, 0x59, 0xC1, 0x0F, 0x12, 0xC8, 0x0F, 0x58, 0xC1, 0xC3 }, k_reads_number ), k_takes );

        // addsd xmm0, xmm4; ret
        expect_refused(
            "an argument past the fourth", refused( { 0xF2, 0x0F, 0x58, 0xC4, 0xC3 }, k_reads_number ), k_takes );

        const bytes_t adds{ 0x0F, 0x58, 0xC1, 0xC3 }; // addps xmm0, xmm1; ret

        expect_refused( "their sum", refused( adds, k_reads_vector ), "the upper half of the vector it returns" );
        expect_native( "whose lower half is read", refused( adds, k_reads_number ) );

        // movups xmm0, [ rcx ]; ret
        expect_native( "a vector from memory", refused( { 0x0F, 0x10, 0x01, 0xC3 }, k_reads_vector ) );

        // test edx, edx; je over; movups xmm0, [ rcx ]; over: ret
        expect_refused(
            "on one way, its argument on the other",
            refused( { 0x85, 0xD2, 0x74, 0x03, 0x0F, 0x10, 0x01, 0xC3 }, k_reads_vector ),
            "the upper half of the vector it returns" );

        // mov eax, ecx; ret: the caller knows that xmm0 stays
        expect_native( "none, the caller still has one there", refused( { 0x8B, 0xC1, 0xC3 }, k_reads_vector ) );
    }

    /// @brief a run seems to pass something in an xmm register on, but that may be a number of the program that equals
    ///        some junk. with all of the junk inverted it does not
    void check_by_chance( ) {
        const devirt::judge::seen_run_t nothing{ };
        const devirt::judge::seen_run_t something{ .m_by_vector = true };

        const auto depends{ [ & ]( const devirt::judge::seen_run_t& inverted ) {
            return depends_on_vectors( something, inverted, { .m_seed = 1 }, [ & ]( const emulation::junk_t& ) {
                return nothing;
            } );
        } };

        expect_true( "a number like some junk", !depends( nothing ) );
        expect_true( "junk in both runs", depends( something ) );
    }

    /// @brief the first argument is in xmm0 already, but a call takes it out of there
    void check_argument_given_back( ) {
        // sub rsp, 38h; movaps [ rsp + 20h ], xmm6; movaps xmm6, xmm0
        const bytes_t keeps{ 0x48, 0x83, 0xEC, 0x38, 0x0F, 0x29, 0x74, 0x24, 0x20, 0x0F, 0x28, 0xF0 };

        // movaps xmm0, xmm6; movaps xmm6, [ rsp + 20h ]; add rsp, 38h; ret
        const bytes_t puts_back{ 0x0F, 0x28, 0xC6, 0x0F, 0x28, 0x74, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x38, 0xC3 };

        auto over_import{ keeps };
        auto over_own{ keeps };

        to( over_import, { 0xFF, 0x15 }, k_slots );
        to( over_own, { 0xE8 }, k_next );

        over_import.append_range( puts_back );
        over_own.append_range( puts_back );

        expect_native( "over a call", refused( over_import, k_reads_number ) );
        expect_native( "over one that is known to leave it alone", refused( over_own, k_reads_number ) );

        auto on_one_way{ keeps };

        // test ecx, ecx; je over; call [ slot 0 ]; movaps xmm0, xmm6; over: movaps xmm6, [ rsp + 20h ]; add rsp, 38h;
        // ret
        plain( on_one_way, { 0x85, 0xC9, 0x74, 0x09 } );
        to( on_one_way, { 0xFF, 0x15 }, k_slots );

        on_one_way.append_range( puts_back );

        expect_native( "over a call on one way", refused( on_one_way, k_reads_number ) );

        // push rbx; sub rsp, 30h; movaps [ rsp + 20h ], xmm6; movaps xmm6, xmm0; and ecx, 3; mov ebx, ecx
        // again: test ebx, ebx; je done; @p call; dec ebx; jmp again
        // done: movaps xmm0, xmm6; movaps xmm6, [ rsp + 20h ]; add rsp, 30h; pop rbx; ret
        const auto over_loop{ [ & ]( const std::initializer_list< std::uint8_t > call, const std::uint32_t function ) {
            bytes_t out{ 0x53, 0x48, 0x83, 0xEC, 0x30, 0x0F, 0x29, 0x74, 0x24, 0x20, 0x0F,
                         0x28, 0xF0, 0x83, 0xE1, 0x03, 0x8B, 0xD9, 0x85, 0xDB, 0x74, 0x0A };

            to( out, call, function );
            plain(
                out, { 0xFF, 0xCB, 0xEB, 0xF2, 0x0F, 0x28, 0xC6, 0x0F, 0x28, 0x74, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x30,
                       0x5B, 0xC3 } );

            return refused( out, k_reads_number );
        } };

        expect_native( "over a loop of calls", over_loop( { 0xFF, 0x15 }, k_slots ) );
        expect_native( "of a function that leaves it alone", over_loop( { 0x90, 0xE8 }, k_next ) ); // nop first

        // movhps xmm0, [ rcx ]; ret
        expect_native( "with another upper half", refused( { 0x0F, 0x16, 0x01, 0xC3 }, k_reads_vector ) );
    }

    /// @brief code for single numbers that touches the rest of the register
    void check_single_numbers( ) {
        bytes_t absolute{ };

        to( absolute, { 0x0F, 0x54, 0x05 }, k_mask ); // andps xmm0, [ mask ]
        plain( absolute, { 0xC3 } );

        expect_native( "the upper half goes through a mask", refused( absolute, k_reads_number ) );

        // cvtpd2ps xmm0, xmm0; ret
        expect_native( "both halves are converted", refused( { 0x66, 0x0F, 0x5A, 0xC0, 0xC3 }, k_reads_number ) );

        // sub rsp, 38h; movaps [ rsp + 20h ], xmm0; @p first; call [ slot 0 ]; movaps xmm0, [ rsp + 20h ];
        // add rsp, 38h; ret
        const auto saved{ []( const std::initializer_list< std::uint8_t > first ) {
            bytes_t out{ 0x48, 0x83, 0xEC, 0x38, 0x0F, 0x29, 0x44, 0x24, 0x20 };

            plain( out, first );
            to( out, { 0xFF, 0x15 }, k_slots );
            plain( out, { 0x0F, 0x28, 0x44, 0x24, 0x20, 0x48, 0x83, 0xC4, 0x38, 0xC3 } );

            return out;
        } };

        expect_native( "it is saved as a whole", refused( saved( { } ), k_reads_number ) );

        // lea rcx, [ rsp + 20h ]
        expect_refused(
            "and its address is passed", refused( saved( { 0x48, 0x8D, 0x4C, 0x24, 0x20 } ), k_reads_number ),
            k_takes );

        // cvtsi2ss xmm0, eax
        expect_native(
            "a float is put into what a call has left",
            refused( around_first( { 0xF3, 0x0F, 0x2A, 0xC0 } ), k_reads_number ) );
    }

} // namespace

int main( ) {
    check_given_back( );
    check_unshown( );
    check_given_by_called( );
    check_passed_on( );
    check_passed_vectors( );
    check_vectors( );
    check_by_chance( );
    check_argument_given_back( );
    check_single_numbers( );

    return summary( );
}
