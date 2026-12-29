#include <algorithm>
#include <cstdint>
#include <format>
#include <functional>
#include <initializer_list>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "binary/pe/file.hpp"
#include "built_image.hpp"
#include "check.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/paths/explore.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::tests {

    namespace {

        struct explored_t {
            symbolic::c_arena                                m_arena{ };
            std::optional< devirt::model::function_model_t > m_model{ };
            std::vector< std::uint64_t >                     m_traced{ };

            [[nodiscard]] auto traces_of( const std::uint64_t input ) const {
                return std::ranges::count( m_traced, input );
            }
        };

        /// @brief explores the function @p code, which has one argument, beginning with @p first. each way through it
        ///        stays a path of its own
        void explore( explored_t& out, const std::string& name, const bytes_t& code, const std::uint64_t first ) {
            const auto file{ binary::pe::c_file::parse( file_of( code, 0, { 0xC3 } ) ) };
            const auto image{ emulation::c_program::load( *file ) };

            expect_true( name + ": the program loads", image.has_value( ) );

            if ( !image )
                return;

            emulation::c_emulator               emulator{ *image };
            devirt::recovery::explore_options_t options{ };

            options.m_inputs          = { "rcx" };
            options.m_merge_decisions = false;

            auto found{
                devirt::recovery::explore_function( out.m_arena, *image, emulator, k_function, { first }, options ) };

            expect_equal( name + ": explored", found ? "" : found.error( ), "" );

            if ( !found )
                return;

            for ( const auto& args : found->m_search.m_traced )
                out.m_traced.push_back( args.front( ) );

            out.m_model = std::move( found->m_model );
        }

        void check_answers(
            const explored_t&                                      e,
            const std::string&                                     name,
            const std::function< std::uint32_t( std::uint64_t ) >& expected,
            const std::initializer_list< std::uint64_t >           inputs ) {
            constexpr std::uint64_t k_max_rounds{ 1000 };

            if ( !e.m_model )
                return;

            expect_true( name + ": covers every input", e.m_model->m_complete );

            for ( const auto input : inputs ) {
                const auto got{
                    devirt::model::run_function_model( e.m_arena, *e.m_model, { { "rcx", input } }, k_max_rounds ) };

                expect_true(
                    std::format( "{}: the answer for {:#x}", name, input ),
                    got.m_status == devirt::model::loop_eval_t::e_status::ok && got.m_value == expected( input ) );
            }
        }

        /// @brief a loop over the bytes of the argument. inputs with few of them are straight paths, until a longer one
        ///        shows the loop. then they are traced again, but only as long as there is an input without an answer
        void check_order( ) {
            const bytes_t code{
                0x31, 0xC0,             // xor eax, eax
                0x0F, 0xB6, 0xD1,       // next: movzx edx, cl
                0x84, 0xD2,             // test dl, dl
                0x74, 0x1D,             // jz end
                0x80, 0xFA, 0x0A,       // cmp dl, 10
                0x72, 0x0A,             // jb small
                0x80, 0xFA, 0x14,       // cmp dl, 20
                0x72, 0x0A,             // jb middle
                0x83, 0xC0, 0x03,       // add eax, 3
                0xEB, 0x08,             // jmp go
                0x83, 0xC0, 0x01,       // small: add eax, 1
                0xEB, 0x03,             // jmp go
                0x83, 0xC0, 0x02,       // middle: add eax, 2
                0x48, 0xC1, 0xE9, 0x08, // go: shr rcx, 8
                0xEB, 0xDC,             // jmp next
                0xC3                    // end: ret
            };
            const auto points{ []( std::uint64_t input ) {
                std::uint32_t out{ };

                for ( ; ( input & 0xFF ) != 0; input >>= 8U ) {
                    const auto byte{ input & 0xFF };

                    out += 1U + ( byte < 10 ? 0U : 1U ) + ( byte < 20 ? 0U : 1U );
                }

                return out;
            } };

            explored_t e{ };

            explore( e, "order", code, 0xF );

            // both wait. there is no other answer for 0, but the loop has one for 1
            expect_true( "order: 0 is traced again", e.traces_of( 0 ) == 2 );
            expect_true( "order: 1 is not traced again", e.traces_of( 1 ) == 1 );

            check_answers( e, "order", points, { 0, 1, 0xA, 0x14, 0xFF, 0x1F0A05, 0x050014, 0x0102'0304'0506'0708 } );
        }

        /// @brief a straight path that comes to the head of the loop twice, but not as a loop: once it calls it, once
        ///        it jumps there. it stays a straight path when it is traced again
        void check_head_elsewhere( ) {
            const bytes_t code{
                0x31, 0xC0,                   // xor eax, eax
                0x85, 0xC9,                   // test ecx, ecx
                0x78, 0x0C,                   // js twice
                0x83, 0xE1, 0x07,             // and ecx, 7
                0xFF, 0xC1,                   // inc ecx
                0x01, 0xC8,                   // head: add eax, ecx
                0xFF, 0xC9,                   // dec ecx
                0x75, 0xFA,                   // jnz head
                0xC3,                         // ret
                0xB9, 0x01, 0x00, 0x00, 0x00, // twice: mov ecx, 1
                0xE8, 0xEF, 0xFF, 0xFF, 0xFF, // call head
                0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
                0xEB, 0xE8                    // jmp head
            };
            const auto sum{ []( const std::uint64_t input ) {
                const auto n{ static_cast< std::uint32_t >( input % 8 + 1 ) };

                return ( input & 0x8000'0000 ) != 0 ? 2 : n * ( n + 1 ) / 2;
            } };

            explored_t e{ };

            explore( e, "head elsewhere", code, 0x8000'0000 );
            expect_true( "head elsewhere: traced again", e.traces_of( 0x8000'0000 ) == 2 );
            check_answers( e, "head elsewhere", sum, { 0, 1, 2, 7, 8, 0x8000'0000, 0xFFFF'FFFF, 0x1'0000'0003 } );
        }

    } // namespace

    static int run( ) {
        check_order( );
        check_head_elsewhere( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
