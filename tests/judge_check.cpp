#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "built_function.hpp"
#include "check.hpp"
#include "devirt/function/calls.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/judge/touched.hpp"
#include "emulation/emulator.hpp"

namespace devmp::tests {

    namespace {

        using devirt::judge::touched_t;
        using emulation::c_emulator;
        using symbolic::e_kind;
        using symbolic::id_t;

        constexpr std::uint64_t k_buffer{ ( c_emulator::k_scratch + 0x100 ).value( ) };
        constexpr std::uint64_t k_rare{ 0xC000'0005 };
        constexpr std::uint64_t k_other_rare{ 0xA5A5'1234 };

        [[nodiscard]] std::string verdict( const made_t& made ) {
            return made.m_native ? "taken" : made.m_native.error( );
        }

        void expect_refused( const std::string& name, const made_t& made, const std::string& why ) {
            const auto got{ verdict( made ) };

            expect_equal( name, got.contains( why ) ? why : got, why );
        }

        /// @brief the analysis of @p made with one form left, over memory, that returns what @p result makes of its
        ///        arena and rcx
        void judge_form( made_t& made, const auto& result ) {
            auto& a{ made.m_analysis->m_native_arena };

            a = symbolic::c_arena{ };

            devirt::model::native_function_t form{ };

            form.m_blocks.emplace_back( ).m_branches.emplace_back( ).m_result = result( a, a.symbol( "rcx", 8 ) );

            made.m_analysis->m_native = std::move( form );

            // the model's traces are what the judge knows of the function: it stays, with a wrong answer
            for ( auto& alt : made.m_analysis->m_model->m_alts )
                alt.m_result = made.m_analysis->m_arena.constant( 0x5BAD, 8 );

            made.judge( );
        }

        /// @brief return *p; read together with memory the function does not touch
        void check_edges( ) {
            auto made{ make( "a word", { 0x8B, 0x01, 0xC3 }, { k_buffer, 0x22, 0x333, 0x444 } ) }; // mov eax, [ rcx ]

            expect_equal( "a word: native", verdict( made ), "taken" );

            if ( !made.m_analysis )
                return;

            // the other word is a number no buffer has there, so the answer is right wherever it can be read
            const auto with_word_at{ [ & ]( const std::uint64_t distance ) {
                judge_form( made, [ distance ]( symbolic::c_arena& a, const id_t rcx ) {
                    const auto word{ a.load( rcx, 4 ) };
                    const auto other{ a.load( a.binary( e_kind::add, rcx, a.constant( distance, 8 ) ), 4 ) };
                    const auto is_rare{ a.compare( e_kind::cmp_eq, other, a.constant( 0xA27D'5833, 4 ) ) };

                    return a.extract( a.select( is_rare, a.constant( 7, 4 ), word ), 8 );
                } );
            } };

            const std::string why{ "touches memory the protected function does not" };

            with_word_at( 0 );
            expect_equal( "a word: read twice", verdict( made ), "taken" );
            with_word_at( 0x800 );
            expect_refused( "a word: one after it that may not be there", made, why );
            with_word_at( ~std::uint64_t{ 0x7F } );
            expect_refused( "a word: one before it that may not be there", made, why );
        }

        void check_touched( ) {
            const auto made{ make( "a word", { 0x8B, 0x01, 0xC3 }, { k_buffer, 0x22, 0x333, 0x444 } ) };

            if ( !made.m_analysis || made.m_analysis->m_objects.empty( ) ) {
                expect_true( "touched: a pointer is known", false );
                return;
            }

            const auto& e{ *made.m_analysis };
            const auto  inputs{ devirt::function::traced_inputs( e ) };
            const auto  at{ static_cast< std::size_t >(
                c_emulator::scratch_offset( e.m_objects.front( ).m_address ) % c_emulator::k_scratch_stride ) };
            const auto  first{ std::span{ inputs }.first( 1 ) };

            expect_true( "touched: there is a trace", !inputs.empty( ) );

            if ( inputs.empty( ) )
                return;

            const auto word{ devirt::judge::touched_by( *made.m_image, k_function, e, first, 1 ) };

            expect_true(
                "touched: the word", word.size( ) == 1
                                         && word.front( ).m_returned
                                         && word.front( ).begin( ) == at
                                         && word.front( ).end( ) == at + 4 );
            expect_true( "touched: a page on each side is an edge", devirt::judge::edges_of( word ).size( ) == 2 );

            // the same pointer given to code that does not come back
            auto file{ made.m_file };

            std::ranges::copy( bytes_t{ 0x8B, 0x01, 0xEB, 0xFE }, file.begin( ) + k_text + 0x100 ); // mov, jmp $

            const auto image{ emulation::c_program::load( file ) };
            const auto unfinished{ devirt::judge::touched_by( *image, binary::c_rva{ k_text + 0x100 }, e, first, 1 ) };

            expect_true(
                "touched: a run that goes on counts with what it touched",
                unfinished.size( ) == 1 && !unfinished.front( ).m_returned && unfinished.front( ).end( ) == at + 4 );
            expect_true( "touched: but gives no edge", devirt::judge::edges_of( unfinished ).empty( ) );

            // what each of two calls touches, and what both do
            const auto one{ [ part = word.front( ).m_part ](
                                const std::size_t input, const std::initializer_list< std::size_t > bytes ) {
                touched_t out{ .m_input = input, .m_part = part, .m_returned = true };

                for ( const auto b : bytes )
                    out.m_bytes.set( b );

                return out;
            } };
            const auto always{ [ & ]( const std::vector< touched_t >& touched ) {
                const auto extent{ devirt::judge::always_touched( e, touched ).front( ) };
                return std::pair{ extent.m_begin, extent.m_end };
            } };

            using extent_t = std::pair< std::int64_t, std::int64_t >;

            expect_true( "always: one call", always( { one( 0, { at - 8, at + 9 } ) } ) == extent_t{ -8, 10 } );
            expect_true(
                "always: what both calls touch",
                always( { one( 0, { at - 8, at, at + 4, at + 9 } ), one( 1, { at, at + 4, at + 20 } ) } )
                    == extent_t{ 0, 5 } );
            expect_true(
                "always: nothing in common", always( { one( 0, { at } ), one( 1, { at + 4 } ) } ) == extent_t{ 0, 0 } );
        }

        /// @brief @p made judged by its model with another answer where @p where, made from its arena, holds
        void damage( made_t& made, const auto& where ) {
            auto& e{ *made.m_analysis };

            e.m_native = std::unexpected( std::string{ "left out" } );

            const auto whole{ e.m_model->m_alts };

            for ( auto& alt : e.m_model->m_alts )
                alt.m_result = e.m_arena.select( where( e.m_arena ), e.m_arena.constant( 0x5BAD, 8 ), alt.m_result );

            made.judge( );

            e.m_model->m_alts = whole;
        }

        [[nodiscard]] id_t is( symbolic::c_arena& a, const std::string& name, const std::uint64_t value ) {
            const auto whole{ a.symbol( name, name.starts_with( 'r' ) ? 8 : 4 ) };
            return a.compare( e_kind::cmp_eq, a.extract( whole, 4 ), a.constant( value, 4 ) );
        }

        /// @brief the name of the one variable @p made uses
        [[nodiscard]] std::string variable_of( const made_t& made ) {
            const auto globals{ devirt::function::globals_of( *made.m_analysis ) };

            expect_true( "one variable", globals.size( ) == 1 );

            return globals.empty( ) ? "" : globals.front( ).m_name;
        }

        using values_t = std::vector< std::pair< std::string, std::uint64_t > >;

        /// @brief the traces @p made is judged by: these calls alone, each input by its name and any other zero
        void only_traces( made_t& made, const std::vector< values_t >& calls ) {
            auto&       e{ *made.m_analysis };
            const auto& registers{ e.m_options.m_inputs };
            const auto& cells{ e.m_options.m_memory_inputs };

            std::vector< std::string > names{ registers.begin( ), registers.end( ) };

            for ( const auto& c : cells )
                names.push_back( c.m_name );

            e.m_search.m_merged.clear( );
            e.m_search.m_traced.clear( );

            for ( const auto& call : calls ) {
                auto& values{ e.m_search.m_traced.emplace_back( names.size( ) ) };

                for ( const auto& [ name, value ] : call ) {
                    const auto at{ std::ranges::find( names, name ) };

                    if ( at != names.end( ) )
                        values[ static_cast< std::size_t >( at - names.begin( ) ) ] = value;
                    else
                        expect_true( name + ": an input", false );
                }
            }
        }

        /// @brief if ( ecx == k_rare ) return 1; return edx; and the same of a variable: a model wrong one further on
        ///        than the comparison is
        void check_neighbours( ) {
            const bytes_t of_register{ 0x81, 0xF9, 0x05, 0x00, 0x00, 0xC0, // cmp ecx, k_rare
                                       0x75, 0x06,                         // jne other
                                       0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, // mov eax, 1; ret
                                       0x8B, 0xC2, 0xC3 };                 // other: mov eax, edx; ret
            bytes_t       of_variable{ };

            to( of_variable, { 0x8B, 0x05 }, k_data );                    // mov eax, [ variable ]
            plain( of_variable, { 0x3D, 0x05, 0x00, 0x00, 0xC0 } );       // cmp eax, k_rare
            plain( of_variable, { 0x75, 0x06 } );                         // jne other
            plain( of_variable, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 1; ret
            plain( of_variable, { 0x8B, 0xC2, 0xC3 } );                   // other: mov eax, edx; ret

            for ( const auto& [ name, code, in_register ] :
                  { std::tuple{ "a register", of_register, true }, std::tuple{ "a variable", of_variable, false } } ) {
                for ( const auto by : { 1, -1 } ) {
                    auto made{ make( name, code ) };

                    if ( !made.m_analysis || !made.m_analysis->m_model ) {
                        expect_true( std::format( "beside {}: modelled", name ), false );
                        return;
                    }

                    const auto symbol{ in_register ? "rcx" : variable_of( made ) };

                    damage( made, [ & ]( symbolic::c_arena& a ) { return a.constant( 0, 1 ); } );
                    expect_equal( std::format( "beside {}: the model as it is", name ), verdict( made ), "taken" );

                    damage( made, [ & ]( symbolic::c_arena& a ) {
                        return is( a, symbol, k_rare + static_cast< std::uint64_t >( by ) );
                    } );
                    expect_refused(
                        std::format( "beside {}: wrong {} further on", name, by ), made, "the protected function" );
                }
            }
        }

        /// @brief every call of a trace is judged with each of its numbers one more and one less
        void check_beside_each( ) {
            bytes_t code{ };

            to( code, { 0x8B, 0x05 }, k_data );  // mov eax, [ variable ]
            plain( code, { 0x03, 0xC1, 0xC3 } ); // add eax, ecx; ret

            const auto made{ make( "a sum", code ) };

            if ( !made.m_analysis )
                return;

            const auto& e{ *made.m_analysis };
            const auto  globals{ devirt::function::globals_of( e ) };
            const auto  judged{ devirt::judge::judged_inputs( *made.m_image, k_function, e, globals ) };
            const auto  has{ [ & ]( const devirt::function::input_t& like ) {
                return std::ranges::any_of( judged, [ & ]( const devirt::function::input_t& in ) {
                    return in.usual( ) && in.m_arguments == like.m_arguments && in.m_globals == like.m_globals;
                } );
            } };
            const auto  traced{ devirt::function::traced_inputs( e ) };

            expect_true( "a sum: traced, one variable", !traced.empty( ) && globals.size( ) == 1 );

            for ( const auto& in : traced )
                for ( const auto by : { std::uint64_t{ 1 }, ~std::uint64_t{ } } ) {
                    auto number{ in };
                    auto variable{ in };

                    number.m_arguments[ 0 ] += by;
                    variable.m_globals[ 0 ] = static_cast< std::uint32_t >( variable.m_globals[ 0 ] + by );

                    expect_true( "a sum: a number beside", has( number ) );
                    expect_true( "a sum: a variable beside", has( variable ) );
                }
        }

        /// @brief if ( a == k_rare ) return 1; if ( b == k_other_rare ) return 2; return r8d. no trace has both values,
        ///        so a wrong model can only be found by the judge
        void check_crossed( ) {
            const auto code_of{ []( const bytes_t& first, const bytes_t& second ) {
                bytes_t out{ first };

                plain( out, { 0x3D, 0x05, 0x00, 0x00, 0xC0 } );       // cmp eax, k_rare
                plain( out, { 0x75, 0x06 } );                         // jne next
                plain( out, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 1; ret

                out.append_range( second ); // next:

                plain( out, { 0x3D, 0x34, 0x12, 0xA5, 0xA5 } );       // cmp eax, k_other_rare
                plain( out, { 0x75, 0x06 } );                         // jne other
                plain( out, { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 2; ret
                plain( out, { 0x41, 0x8B, 0xC0, 0xC3 } );             // other: mov eax, r8d; ret

                return out;
            } };

            bytes_t variable{ };

            to( variable, { 0x8B, 0x05 }, k_data ); // mov eax, [ variable ]

            const auto registers{ code_of( { 0x8B, 0xC1 }, { 0x8B, 0xC2 } ) }; // mov eax, ecx; mov eax, edx
            const auto with_variable{ code_of( variable, { 0x8B, 0xC2 } ) };
            const auto with_buffer{ code_of( { 0x8B, 0x01 }, { 0x8B, 0xC2 } ) }; // mov eax, [ rcx ]

            for ( const auto& [ name, code, first ] :
                  { std::tuple{ "registers", registers, 0x111ULL }, std::tuple{ "a variable", with_variable, 0x111ULL },
                    std::tuple{ "a buffer", with_buffer, k_buffer } } ) {
                auto made{ make( name, code, { first, 0x22, 0x333, 0x444 } ) };

                if ( !made.m_analysis || !made.m_analysis->m_model ) {
                    expect_true( std::format( "crossed, {}: modelled", name ), false );
                    return;
                }

                const auto& cells{ made.m_analysis->m_options.m_memory_inputs };
                const auto  symbol{ cells.empty( ) ? "rcx" : cells.front( ).m_name };

                damage( made, [ & ]( symbolic::c_arena& a ) { return a.constant( 0, 1 ); } );
                expect_equal( std::format( "crossed, {}: the model as it is", name ), verdict( made ), "taken" );

                only_traces(
                    made, { { { symbol, k_rare }, { "rdx", 1 }, { "r8", 0x333 } },
                            { { symbol, 1 }, { "rdx", k_other_rare }, { "r8", 0x333 } } } );

                damage( made, [ & ]( symbolic::c_arena& a ) {
                    return symbolic::both( a, is( a, symbol, k_rare ), is( a, "rdx", k_other_rare ) );
                } );
                expect_refused(
                    std::format( "crossed, {}: wrong where both are", name ), made, "the protected function" );

                damage( made, [ & ]( symbolic::c_arena& a ) {
                    return symbolic::both(
                        a, symbolic::both( a, is( a, symbol, k_rare ), is( a, "rdx", k_other_rare ) ),
                        symbolic::negation( a, is( a, "r8", 0x333 ) ) );
                } );
                expect_refused(
                    std::format( "crossed, {}: and what no trace changed is another", name ), made,
                    "the protected function" );
            }
        }

        /// @brief the word @p made reads through its pointer or in a variable, its name
        [[nodiscard]] std::string cell_of( const made_t& made ) {
            const auto& cells{ made.m_analysis->m_options.m_memory_inputs };

            expect_true( "one word is read", cells.size( ) == 1 );

            return cells.empty( ) ? "" : cells.front( ).m_name;
        }

        /// @brief if ( ecx == k_rare && edx == k_other_rare ) return 1; if ( word == k_third_rare ) return 2; return
        ///        r9d: a model wrong where all three are, in a variable or in what r8 points to
        void check_crossed_memory( ) {
            constexpr std::uint64_t k_third_rare{ 0x9669'4321 };

            const auto code_of{ []( const bytes_t& word ) {
                bytes_t rest{ word };

                plain( rest, { 0x3D, 0x21, 0x43, 0x69, 0x96 } );       // cmp eax, k_third_rare
                plain( rest, { 0x75, 0x06 } );                         // jne other
                plain( rest, { 0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 2; ret
                plain( rest, { 0x41, 0x8B, 0xC1, 0xC3 } );             // other: mov eax, r9d; ret

                bytes_t out{ };

                plain( out, { 0x81, 0xF9, 0x05, 0x00, 0x00, 0xC0 } ); // cmp ecx, k_rare
                plain( out, { 0x75, 0x0E } );                         // jne next
                plain( out, { 0x81, 0xFA, 0x34, 0x12, 0xA5, 0xA5 } ); // cmp edx, k_other_rare
                plain( out, { 0x75, 0x06 } );                         // jne next
                plain( out, { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 } ); // mov eax, 1; ret

                out.append_range( rest ); // next:

                return out;
            } };

            constexpr std::uint32_t k_before{ 22 };                     // bytes in front of the word's read
            bytes_t                 variable{ 0x8B, 0x05, 0, 0, 0, 0 }; // mov eax, [ variable ]

            put( variable, 2, k_data - ( k_text + k_before + 6 ) );

            for ( const auto& [ name, word, third ] :
                  { std::tuple{ "a variable", variable, 0x333ULL },
                    std::tuple{ "a buffer", bytes_t{ 0x41, 0x8B, 0x00 }, k_buffer } } ) { // mov eax, [ r8 ]
                auto made{ make( name, code_of( word ), { 0x111, 0x22, third, 0x444 } ) };

                if ( !made.m_analysis || !made.m_analysis->m_model ) {
                    expect_true( std::format( "crossed with {}: modelled", name ), false );
                    return;
                }

                const auto cell{ cell_of( made ) };

                damage( made, []( symbolic::c_arena& a ) { return a.constant( 0, 1 ); } );
                expect_equal( std::format( "crossed with {}: the model as it is", name ), verdict( made ), "taken" );

                only_traces(
                    made, { { { "rcx", k_rare }, { "rdx", k_other_rare }, { cell, 1 } },
                            { { "rcx", 1 }, { "rdx", 1 }, { cell, k_third_rare } } } );

                damage( made, [ & ]( symbolic::c_arena& a ) {
                    return symbolic::both(
                        a, symbolic::both( a, is( a, "rcx", k_rare ), is( a, "rdx", k_other_rare ) ),
                        is( a, cell, k_third_rare ) );
                } );
                expect_refused(
                    std::format( "crossed with {}: wrong where all three are", name ), made, "the protected function" );
            }
        }

        /// @brief *p = edx; return the variable: it is judged on calls with p at that variable too
        void check_variable( ) {
            bytes_t code{ 0x89, 0x11 }; // mov [ rcx ], edx

            to( code, { 0x8B, 0x05 }, k_data ); // mov eax, [ variable ]
            plain( code, { 0xC3 } );            // ret

            const auto made{ make( "a write, then a variable", code, { k_buffer, 0x22, 0x333, 0x444 } ) };

            expect_equal( "a pointer at a variable: native", verdict( made ), "taken" );

            if ( !made.m_analysis )
                return;

            const auto& e{ *made.m_analysis };
            const auto  globals{ devirt::function::globals_of( e ) };
            const auto  inputs{ devirt::judge::judged_inputs( *made.m_image, k_function, e, globals ) };
            const auto  at_variable{ std::ranges::count_if( inputs, [ & ]( const devirt::function::input_t& in ) {
                return in.into_variables( )
                    && devirt::function::call_with( e, in ).m_arguments[ 0 ] == ( k_base + k_data ).value( );
            } ) };

            expect_true( "a pointer at a variable: some calls have it", at_variable >= 8 );
        }

        /// @brief if ( ( ecx & 0xFFF ) > 0xF00 ) return 1; return *p: right in the middle of a page only
        void check_place( ) {
            auto made{ make(
                "a place", { 0x8B, 0xC1,                           // mov eax, ecx
                             0x25, 0xFF, 0x0F, 0x00, 0x00,         // and eax, 0FFFh
                             0x3D, 0x00, 0x0F, 0x00, 0x00,         // cmp eax, 0F00h
                             0x77, 0x03,                           // ja end
                             0x8B, 0x01, 0xC3,                     // mov eax, [ rcx ]; ret
                             0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }, // end: mov eax, 1; ret
                { k_buffer, 0x22, 0x333, 0x444 } ) };

            expect_true( "near the page's end: refused", !made.m_native );

            if ( !made.m_analysis )
                return;

            judge_form( made, []( symbolic::c_arena& a, const id_t rcx ) { return a.extract( a.load( rcx, 4 ), 8 ); } );
            expect_refused( "near the page's end: a form right elsewhere", made, "its answer depends on where" );
        }

    } // namespace

    static int run( ) {
        check_edges( );
        check_touched( );
        check_neighbours( );
        check_beside_each( );
        check_crossed( );
        check_crossed_memory( );
        check_variable( );
        check_place( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
