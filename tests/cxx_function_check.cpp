#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <functional>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "binary/pe/cxx_function.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"
#include "binary/pe/object.hpp"
#include "built_function.hpp"
#include "check.hpp"
#include "cxx_tables.hpp"

namespace devmp::tests {

    namespace {

        using binary::c_rva;
        using binary::destructor_t;
        using binary::unwinding_t;
        using binary::pe::c_cxx_function;

        using enum destructor_t::e_given;

        constexpr std::uint32_t k_first{ k_text + 0x100 }; ///< destructors
        constexpr std::uint32_t k_second{ k_text + 0x200 };
        constexpr std::uint32_t k_third{ k_text + 0x300 };

        /// the data of the handler, with the address of the tables
        constexpr std::uint32_t k_handler_data{ k_table + 0x300 };
        constexpr std::uint32_t k_tables{ k_handler_data + 4 };
        constexpr std::uint32_t k_function_size{ 0x5000 };

        [[nodiscard]] std::optional< c_cxx_function > read( const bytes_t& file, const std::uint32_t begin = k_text ) {
            const auto parsed{ binary::pe::c_file::parse( file ) };

            expect_true( "the file is one", parsed.has_value( ) );

            if ( !parsed )
                return std::nullopt;

            return c_cxx_function::read(
                binary::pe::c_image::map( *parsed ),
                { .m_function = { c_rva{ begin }, c_rva{ begin + k_function_size } },
                  .m_code     = c_rva{ k_other_function },
                  .m_data     = c_rva{ k_handler_data } } );
        }

        [[nodiscard]] bytes_t with_tables( ) {
            auto out{ program( { 0xC3 } ) };

            put( out, k_handler_data, k_tables );

            return out;
        }

        /// @brief four states, one in another, the last with nothing to destroy
        [[nodiscard]] cxx_tables_t nested( ) {
            return { .m_states = { { k_no_state, k_first }, { 0, k_second }, { 1, k_third }, { 2, 0 } },
                     .m_places = { { k_text, k_no_state },
                                   { k_text + 0x10, 0 },
                                   { k_text + 0x90, 3 },
                                   { k_text + 0x94, 1 },
                                   { k_text + 0x4094, k_no_state } } };
        }

        [[nodiscard]] std::optional< c_cxx_function > read( const cxx_tables_t& tables ) {
            auto file{ with_tables( ) };

            put_tables( file, k_tables, tables );

            return read( file );
        }

        using destructors_t = std::vector< destructor_t >;

        [[nodiscard]] destructors_t destroyed_by( const std::vector< unwinding_t >& steps ) {
            return steps | std::views::transform( &unwinding_t::m_destructor ) | std::ranges::to< destructors_t >( );
        }

        /// @brief what is destroyed at the first and the last byte of every part, of the tables nested( )
        void expect_nested(
            const std::string&    name,
            const c_cxx_function& of,
            const destructor_t&   first,
            const destructor_t&   second,
            const destructor_t&   third ) {
            const std::vector< std::pair< std::uint32_t, destructors_t > > wanted{
                { 0, { } },
                { 0x0F, { } },
                { 0x10, { first } },
                { 0x8F, { first } },
                { 0x90, { third, second, first } },
                { 0x93, { third, second, first } },
                { 0x94, { second, first } },
                { 0x4093, { second, first } },
                { 0x4094, { } },
            };

            for ( const auto& [ distance, destroyed ] : wanted )
                expect_true(
                    std::format( "{}: at {:#x}", name, distance ),
                    destroyed_by( of.steps_after( c_rva{ k_text + distance } ) ) == destroyed );
        }

        void check_third( ) {
            const auto cxx{ read( nested( ) ) };

            expect_true( "third: read", cxx && cxx->version( ) == c_cxx_function::e_version::third );

            if ( !cxx )
                return;

            expect_nested( "third", *cxx, { c_rva{ k_first } }, { c_rva{ k_second } }, { c_rva{ k_third } } );
            expect_true( "it stops none", !cxx->catches( ) && cxx->is_supported( ) );
            expect_true( "for what is thrown alone", !cxx->is_asynchronous( ) );

            const auto changed{ []( const std::function< void( cxx_tables_t& ) >& how ) {
                auto tables{ nested( ) };

                how( tables );

                return read( tables );
            } };

            const auto any{ changed( []( auto& t ) { t.m_flags = 0; } ) };
            const auto without_flags{ changed( []( auto& t ) { t.m_magic = 0x1993'0521; } ) };

            expect_true( "for any", any && any->is_asynchronous( ) );
            expect_true( "a throw passes", any && !any->is_noexcept( ) );

            const auto ending{ changed( []( auto& t ) { t.m_flags = 5; } ) };

            expect_true( "a throw ends the program", ending && ending->is_noexcept( ) && ending->is_supported( ) );
            expect_true( "without that flag: for any", without_flags && without_flags->is_asynchronous( ) );

            const auto limited{ changed( []( auto& t ) { t.m_allowed = k_tables; } ) };

            expect_true( "types that may come out", limited && !limited->is_supported( ) );

            const std::vector< std::pair< std::string, std::optional< c_cxx_function > > > unsound{
                { "another magic number", changed( []( auto& t ) { t.m_magic = 0x1993'0523; } ) },
                { "a state in itself", changed( []( auto& t ) { t.m_states[ 1 ].first = 1; } ) },
                { "a state in a later one", changed( []( auto& t ) { t.m_states[ 1 ].first = 2; } ) },
                { "a state below none", changed( []( auto& t ) { t.m_states[ 0 ].first = k_no_state - 1; } ) },
                { "a destructor that is no code", changed( []( auto& t ) { t.m_states[ 0 ].second = k_data; } ) },
                { "places out of order", changed( []( auto& t ) { t.m_places[ 2 ].first = k_text; } ) },
                { "a state there is not", changed( []( auto& t ) { t.m_places[ 2 ].second = 4; } ) },
            };

            for ( const auto& [ name, one ] : unsound )
                expect_true( name, !one );
        }

        constexpr std::uint8_t k_plain{ 0x28 }; ///< the first byte: with states, for what is thrown alone

        /// @brief the tables nested( ) as the fourth version has them, with every kind of destructor
        [[nodiscard]] bytes_t packed( const std::uint8_t header ) {
            constexpr std::uint32_t k_states{ k_tables + 0x20 };
            constexpr std::uint32_t k_places{ k_tables + 0x60 };

            auto file{ with_tables( ) };

            put( file, k_tables, header );
            put( file, k_tables + 1, k_states );
            put( file, k_tables + 5, k_places );

            const auto code{ []( const std::uint32_t rva ) {
                bytes_t out( sizeof( rva ) );

                put( out, 0, rva );

                return out;
            } };

            bytes_t states{ 0x08, 0x0A }; // four of them; before the first there is none, an object

            states.append_range( code( k_first ) );
            states.append_range( bytes_t{ 0x40, 0x34 } ); // it is at 20h; 6 bytes back, a pointer
            states.append_range( code( k_second ) );
            states.append_range( bytes_t{ 0x21, 0x03, 0x3E } ); // it is at 0C8h; 7 bytes back, given the frame
            states.append_range( code( k_third ) );
            states.append_range( bytes_t{ 0x28 } ); // 5 bytes back, nothing

            std::ranges::copy( states, file.begin( ) + k_states );
            std::ranges::copy(
                bytes_t{ 0x0A, 0x00, 0x00, 0x20, 0x02, 0x01, 0x02, 0x08, 0x08, 0x04, 0x03, 0x00, 0x02, 0x00 },
                file.begin( ) + k_places );

            return file;
        }

        void check_fourth( ) {
            const auto cxx{ read( packed( k_plain ) ) };

            expect_true( "fourth: read", cxx && cxx->version( ) == c_cxx_function::e_version::fourth );

            if ( !cxx )
                return;

            expect_nested(
                "fourth", *cxx, { c_rva{ k_first }, object, 0x20 }, { c_rva{ k_second }, pointer, 0xC8 },
                { c_rva{ k_third } } );
            expect_true( "fourth: it stops none", !cxx->catches( ) && cxx->is_supported( ) );
            expect_true( "fourth: for what is thrown alone", !cxx->is_asynchronous( ) );

            const auto any{ read( packed( 0x08 ) ) };

            expect_true( "fourth: for any", any && any->is_asynchronous( ) );

            const auto of_a_catch{ read( packed( k_plain | 0x01 ) ) };
            const auto ending{ read( packed( k_plain | 0x40 ) ) };

            expect_true(
                "fourth: of a catch", of_a_catch && of_a_catch->describes_handler( ) && !cxx->describes_handler( ) );
            expect_true( "fourth: a throw passes", !cxx->is_noexcept( ) );
            expect_true(
                "fourth: a throw ends the program", ending && ending->is_noexcept( ) && ending->is_supported( ) );

            // without the table of states, that of places comes first
            auto nothing{ packed( 0x60 ) };

            put( nothing, k_tables + 1, k_tables + 0x60 );
            std::ranges::copy( bytes_t{ 0x02, 0x00, 0x00 }, nothing.begin( ) + k_tables + 0x60 );

            const auto with_nothing{ read( nothing ) };

            expect_true(
                "fourth: with nothing to destroy",
                with_nothing
                    && with_nothing->is_noexcept( )
                    && with_nothing->steps_after( c_rva{ k_text + 0x20 } ).empty( ) );

            expect_true( "an unknown bit", !read( packed( k_plain | 0x80 ) ) );
            expect_true( "nothing to destroy", !read( packed( 0x20 ) ) );

            // the table of places is one of those of the function's parts
            constexpr std::uint32_t k_parts{ k_tables + 0x80 };

            auto in_parts{ packed( k_plain | 0x02 ) };

            put( in_parts, k_parts, std::uint8_t{ 0x04 } );
            put( in_parts, k_parts + 1, k_text + 0x8000 );
            put( in_parts, k_parts + 5, k_tables );
            put( in_parts, k_parts + 9, k_text );
            put( in_parts, k_parts + 13, k_tables + 0x60 );
            put( in_parts, k_tables + 5, k_parts );

            // a place behind the end, as of a function a protector made shorter; and nothing but one
            const auto placed{ [ & ]( const bytes_t& places ) {
                auto file{ packed( k_plain ) };

                put( file, k_tables + 5, k_tables + 0x80 );
                std::ranges::copy( places, file.begin( ) + k_tables + 0x80 );

                return read( file );
            } };

            const auto shorter{ placed( { 0x04, 0x00, 0x02, 0x03, 0x00, 0x03, 0x00 } ) };

            expect_true(
                "fourth: a place behind the end", shorter && !shorter->steps_after( c_rva{ k_text + 0x20 } ).empty( ) );
            expect_true( "fourth: no other place", !placed( { 0x02, 0x03, 0x00, 0x03, 0x02 } ) );

            const auto part{ read( in_parts ) };

            expect_true( "of one of its parts", part && part->steps_after( c_rva{ k_text + 0x94 } ).size( ) == 2 );

            const auto elsewhere{ read( in_parts, k_text + 0x100 ) };

            expect_true(
                "of a part without any", elsewhere && elsewhere->steps_after( c_rva{ k_text + 0x194 } ).empty( ) );
        }

        constexpr std::uint32_t k_placed{ k_table + 0x400 }; ///< where the block is in the image

        /// @brief a block with one function of @p size bytes that has @p tables
        [[nodiscard]] binary::pe::object::block_t block_with( const cxx_tables_t& tables, const std::uint32_t size ) {
            constexpr std::uint32_t k_unwind{ 0x10 };
            constexpr std::uint32_t k_handler{ k_unwind + 8 };
            constexpr std::uint32_t k_info{ k_handler + 8 };

            binary::pe::object::block_t out{ .m_bytes = bytes_t( 0x200 ), .m_unwind = { { 0, size, k_unwind } } };

            // sub rsp, 28h in the first four bytes
            std::ranges::copy( bytes_t{ 0x19, 4, 1, 0, 4, 0x42, 0, 0 }, out.m_bytes.begin( ) + k_unwind );
            put( out.m_bytes, k_handler + 4, k_info );

            out.m_bytes.resize( put_tables( out.m_bytes, k_info, tables ) );
            out.m_rva_references = { { "handler", k_handler }, { "", k_handler + 4 } };

            return out;
        }

        /// @brief the tables of the code of @p b as they are at k_placed in a file, in the third or the fourth version
        [[nodiscard]] std::optional< c_cxx_function > read_placed(
            const binary::pe::object::block_t& b,
            const cxx_tables_t&                tables,
            const std::uint32_t                size,
            const c_cxx_function::e_version    version ) {
            auto bytes{ b.m_bytes };

            for ( const auto& [ name, at ] : b.m_rva_references )
                if ( name.empty( ) )
                    put( bytes, at, binary::read< std::uint32_t >( bytes, at ).value_or( 0 ) + k_placed );

            // the third version contains addresses of the file
            if ( version == c_cxx_function::e_version::third ) {
                constexpr std::uint32_t k_info{ 0x20 };
                constexpr std::uint32_t k_flags{ k_info + 36 };

                auto moved{ tables };

                moved.m_flags = binary::read< std::uint32_t >( bytes, k_flags ).value_or( 0 );

                for ( auto& [ next, code ] : moved.m_states )
                    code += code != 0 ? k_placed : 0;

                for ( auto& [ at, state ] : moved.m_places )
                    at += k_placed;

                put_tables( bytes, k_info, moved, k_placed );
            }

            auto file{ program( { 0xC3 } ) };

            std::ranges::copy( bytes, file.begin( ) + k_placed );

            const auto parsed{ binary::pe::c_file::parse( file ) };

            return parsed ? c_cxx_function::read(
                                binary::pe::c_image::map( *parsed ),
                                { .m_function = { c_rva{ k_placed }, c_rva{ k_placed + size } },
                                  .m_code     = c_rva{ k_other_function },
                                  .m_data     = c_rva{ k_placed + 0x1C } } )
                          : std::nullopt;
        }

        /// @brief both versions give the same result for all distances
        void check_both( ) {
            const auto block{ []( const std::uint32_t code ) { return code - k_placed; } };

            const cxx_tables_t tables{ .m_states = { { k_no_state, block( k_first ) },
                                                     { 0, block( k_second ) },
                                                     { k_no_state, 0 },
                                                     { 1, block( k_third ) } },
                                       .m_places = { { 0, k_no_state },
                                                     { 0x7F, 0 },
                                                     { 0xFF, 3 },
                                                     { 0x40FE, 1 },
                                                     { 0x80FE, 2 },
                                                     { 0x2080FD, k_no_state },
                                                     { 0x4080FD, 3 },
                                                     { 0x1040'80FD, 0 },
                                                     { 0x3040'80FD, 1 } } };

            constexpr std::uint32_t k_size{ 0x4000'0000 };

            const auto by_third{ [ & ]( const binary::pe::object::block_t& b ) {
                return read_placed( b, tables, k_size, c_cxx_function::e_version::third );
            } };
            const auto by_fourth{ [ & ]( const binary::pe::object::block_t& b ) {
                return read_placed( b, tables, k_size, c_cxx_function::e_version::fourth );
            } };

            auto told{ block_with( tables, k_size ) };

            const auto before{ told };

            expect_true( "it is converted", binary::pe::convert_to_fourth_version( told ) );

            const auto third{ by_third( before ) };
            const auto fourth{ by_fourth( told ) };

            expect_true( "as it was", third && third->version( ) == c_cxx_function::e_version::third );
            expect_true( "as converted", fourth && fourth->version( ) == c_cxx_function::e_version::fourth );

            if ( !third || !fourth )
                return;

            for ( const auto& [ place, state ] : tables.m_places )
                for ( const auto at : { place, place + 1 } )
                    expect_true(
                        std::format( "the same at {:#x}", at ),
                        third->steps_after( c_rva{ k_placed + at } ) == fourth->steps_after( c_rva{ k_placed + at } ) );

            expect_true( "for the same", third->is_asynchronous( ) == fourth->is_asynchronous( ) );

            auto for_any{ tables };

            for_any.m_flags = 0;

            auto of_any{ block_with( for_any, k_size ) };

            expect_true( "for any: converted", binary::pe::convert_to_fourth_version( of_any ) );

            const auto any{ by_fourth( of_any ) };

            expect_true( "for any there too", any && any->is_asynchronous( ) );

            auto ending{ before };

            expect_true( "a throw is to end the program", binary::pe::make_noexcept( ending ) );

            const auto third_ending{ by_third( ending ) };

            expect_true( "that is converted", binary::pe::convert_to_fourth_version( ending ) );

            const auto fourth_ending{ by_fourth( ending ) };

            expect_true( "it does", third_ending && third_ending->is_noexcept( ) );
            expect_true( "there too", fourth_ending && fourth_ending->is_noexcept( ) );
            expect_true( "for the same as before", fourth_ending && !fourth_ending->is_asynchronous( ) );
            expect_true( "it did not", !third->is_noexcept( ) && !fourth->is_noexcept( ) );

            auto without{ before };

            without.m_rva_references.clear( );

            expect_true( "a block without tables", !binary::pe::convert_to_fourth_version( without ) );
            expect_true( "nor there", !binary::pe::make_noexcept( without ) );
        }

        constexpr std::uint32_t k_a_type{ k_data };
        constexpr std::uint32_t k_catch_size{ 0x40 };

        /// @brief two try blocks, one in the other: what of the inner one destroys something, what is caught there goes
        ///        out through the outer one. the code of the handlers is behind the function
        [[nodiscard]] cxx_tables_t trying( const std::uint32_t begin, const std::uint32_t handlers ) {
            return { .m_states = { { k_no_state, 0 }, { 0, 0 }, { 1, k_first }, { 0, 0 }, { k_no_state, 0 } },
                     .m_places = { { begin, k_no_state },
                                   { begin + 0x10, 0 },
                                   { begin + 0x20, 1 },
                                   { begin + 0x30, 2 },
                                   { begin + 0x40, k_no_state },
                                   { handlers, 3 },
                                   { handlers + k_catch_size, 4 } },
                     .m_tries  = { { 1, 2, 3, { { 8, k_a_type, 0x38, handlers }, { 0, k_a_type + 8, 0, handlers } } },
                                   { 0, 3, 4, { { 0x40, 0, 0, handlers + k_catch_size } } } } };
        }

        /// @brief the steps of @p steps in short: "d" a destructor, "2" a try block with so many handlers; and after
        ///        each how many handlers it is inside of
        [[nodiscard]] std::string in_short( const std::vector< unwinding_t >& steps ) {
            std::string out{ };

            for ( const auto& s : steps )
                out += ( s.m_catches.empty( ) ? "d" : std::to_string( s.m_catches.size( ) ) )
                     + std::format( "/{} ", s.m_depth );

            return out;
        }

        void check_tries( ) {
            constexpr std::uint32_t k_handlers{ k_second };

            const auto tables{ trying( k_text, k_handlers ) };
            const auto cxx{ read( tables ) };

            expect_true( "it catches", cxx && cxx->catches( ) && cxx->is_supported( ) && !cxx->describes_handler( ) );

            if ( !cxx )
                return;

            const auto after{
                [ &cxx ]( const std::uint32_t at ) { return in_short( cxx->steps_after( c_rva{ at } ) ); } };

            expect_equal( "in none", after( k_text ), "" );
            expect_equal( "in the outer one", after( k_text + 0x10 ), "1/0 " );
            expect_equal( "in the inner one", after( k_text + 0x20 ), "2/0 1/0 " );
            expect_equal( "with something to destroy", after( k_text + 0x30 ), "d/0 2/0 1/0 " );
            expect_equal( "in a handler of the inner one", after( k_handlers ), "1/0 " );
            expect_equal( "in one of the outer one", after( k_handlers + k_catch_size ), "" );
            expect_equal( "out of a handler of the inner one", in_short( cxx->steps_out_of( 0 ) ), "1/0 " );
            expect_equal( "out of one of the outer one", in_short( cxx->steps_out_of( 1 ) ), "" );
            expect_true( "one there is not", cxx->steps_out_of( 2 ).empty( ) );

            expect_true( "outside of the handlers", cxx->depth_at( c_rva{ k_text + 0x30 } ) == 0 );
            expect_true( "inside of one", cxx->depth_at( c_rva{ k_handlers } ) == 1 );

            const auto steps{ cxx->steps_after( c_rva{ k_text + 0x20 } ) };

            if ( steps.size( ) == 2 && steps[ 0 ].m_catches.size( ) == 2 ) {
                const binary::catch_t by{ c_rva{ k_handlers }, c_rva{ k_a_type }, 8, 0x38 };

                expect_true( "how it is caught", steps[ 0 ].m_catches[ 0 ] == by );
                expect_true(
                    "by which block", steps[ 0 ].m_try == binary::try_t{ c_rva{ k_tables }, { }, 0 }
                                          && steps[ 1 ].m_try == binary::try_t{ c_rva{ k_tables }, { }, 1 } );
            }

            const auto has_try_code{ [ &cxx ]( const std::uint32_t begin, const std::uint32_t end ) {
                return cxx->has_try_code( { c_rva{ begin }, c_rva{ end } } );
            } };

            expect_true( "the function tries", has_try_code( k_text, k_handlers ) );
            expect_true( "a handler does not", !has_try_code( k_handlers, k_handlers + k_catch_size ) );
            expect_true( "nor code before it", !has_try_code( k_text, k_text + 0x10 ) );

            expect_true(
                "its data names a handler",
                cxx->has_handler_code( { c_rva{ k_handlers }, c_rva{ k_handlers + k_catch_size } } ) );
            expect_true( "the function does not", !cxx->has_handler_code( { c_rva{ k_text }, c_rva{ k_handlers } } ) );
            expect_true(
                "nor code behind them all", !cxx->has_handler_code( { c_rva{ k_tables }, c_rva{ k_tables + 16 } } ) );

            const auto changed{ [ &tables ]( const std::function< void( cxx_tables_t& ) >& how ) {
                auto other{ tables };

                how( other );

                return read( other );
            } };

            const auto processors{ changed( []( auto& t ) { t.m_flags = 0; } ) };

            expect_true(
                "one that catches the processor's too",
                processors && processors->is_asynchronous( ) && processors->is_supported( ) );

            const std::vector< std::pair< std::string, std::optional< c_cxx_function > > > unsound{
                { "a block that ends before it begins", changed( []( auto& t ) { t.m_tries[ 0 ].m_low = 3; } ) },
                { "one without states of a handler", changed( []( auto& t ) { t.m_tries[ 0 ].m_last = 2; } ) },
                { "one past the last state", changed( []( auto& t ) { t.m_tries[ 1 ].m_last = 5; } ) },
                { "one below the first", changed( []( auto& t ) { t.m_tries[ 1 ].m_low = k_no_state; } ) },
                { "a handler that is no code",
                  changed( []( auto& t ) { t.m_tries[ 0 ].m_catches[ 0 ].m_code = k_data; } ) },
                { "a type that is nowhere",
                  changed( []( auto& t ) { t.m_tries[ 0 ].m_catches[ 0 ].m_type = 0x7FFF'0000; } ) },
                { "an unknown way to catch", changed( []( auto& t ) { t.m_tries[ 0 ].m_catches[ 0 ].m_how = 0x80; } ) },
            };

            for ( const auto& [ name, one ] : unsound )
                expect_true( name, !one );
        }

        /// @brief the same by the fourth version, whose handlers may return the number of a place, not its address
        void check_packed_tries( ) {
            constexpr std::uint32_t k_begin{ k_text + 0x100 };
            constexpr binary::try_t k_inner{ c_rva{ k_tables }, c_rva{ k_begin }, 0 };
            constexpr std::uint32_t k_before{ k_text + 0x20 }; ///< the function's first byte
            constexpr std::uint32_t k_after{ k_begin + 0x40 };
            constexpr std::uint32_t k_far{ k_vm_code + 0x10 };

            // the places of the two handlers of the inner block
            const auto with{ []( const caught_t& first, const caught_t& second = { } ) {
                auto tables{ trying( k_begin, k_second ) };
                auto file{ with_tables( ) };

                tables.m_places.pop_back( ); // a handler is listed by itself
                tables.m_places.pop_back( );

                for ( auto& catches{ tables.m_tries.front( ).m_catches };
                      const auto& [ by, places ] : std::views::zip( catches, std::array{ first, second } ) ) {
                    by.m_places   = places.m_places;
                    by.m_in_image = places.m_in_image;
                }

                put_packed_tables( file, k_tables, tables, k_begin );

                return file;
            } };

            const auto told{ with( { .m_places = { k_after } }, { .m_places = { k_before, k_far } } ) };
            const auto cxx{ read( told, k_begin ) };

            expect_true( "packed: it catches", cxx && cxx->catches( ) && cxx->is_supported( ) );

            const auto steps{ cxx ? cxx->steps_after( c_rva{ k_begin + 0x20 } ) : std::vector< unwinding_t >{ } };

            expect_equal( "packed: in both", in_short( steps ), "2/0 1/0 " );

            if ( steps.size( ) != 2 || steps[ 0 ].m_catches.size( ) != 2 )
                return;

            const auto goes_on{ []( const binary::catch_t& by, const std::uint64_t returned ) {
                const auto at{ by.goes_on_at( returned, k_base ) };

                return at ? at->value( ) - k_base.value( ) : 0;
            } };

            const auto& one{ steps[ 0 ].m_catches[ 0 ] };
            const auto& two{ steps[ 0 ].m_catches[ 1 ] };
            const auto& none{ steps[ 1 ].m_catches[ 0 ] };

            expect_true( "how it is caught, packed", one.m_type == c_rva{ k_a_type } && one.m_how == 8 );
            expect_true( "one place", goes_on( one, 0 ) == k_after && goes_on( one, 1 ) == 0 );
            expect_true(
                "two places, one before the function",
                goes_on( two, 0 ) == k_before && goes_on( two, 1 ) == k_far && goes_on( two, 2 ) == 0 );
            expect_true( "an address is no number of a place", goes_on( one, k_base.value( ) + k_after ) == 0 );
            expect_true( "none given: the address itself", goes_on( none, k_base.value( ) + k_far ) == k_far );
            expect_true( "by which block of which function", steps[ 0 ].m_try == k_inner );

            const auto parsed{ binary::pe::c_file::parse( told ) };
            const auto alone{ parsed ? c_cxx_function::read_table( binary::pe::c_image::map( *parsed ), k_inner )
                                     : std::nullopt };

            expect_true(
                "the table by itself gives the same", alone && alone->steps_out_of( 0 ) == std::vector{ steps[ 1 ] } );

            const auto in_image{ read( with( { .m_places = { k_after, k_far }, .m_in_image = true } ), k_begin ) };
            const auto there{ in_image ? in_image->steps_after( c_rva{ k_begin + 0x20 } )
                                       : std::vector< unwinding_t >{ } };

            expect_true(
                "places counted from the image's first byte",
                there.size( ) == 2 && goes_on( there[ 0 ].m_catches[ 0 ], 1 ) == k_far );

            expect_true( "a place that is no code", !read( with( { .m_places = { k_data } } ), k_begin ) );
            expect_true( "three places", !read( with( { .m_places = { k_after, k_after, k_after } } ), k_begin ) );
        }

        /// @brief the tables of new code are read correctly, and are written in the fourth version
        void check_tries_of_a_block( ) {
            constexpr std::uint32_t k_size{ 0x80 };

            // the code of its handlers and destructors is not in the block
            constexpr std::uint32_t k_handlers{ k_second - k_placed };

            auto tables{ trying( 0, k_handlers ) };

            // the number of each handler, and where the compiler has put its catch object
            for ( std::uint32_t k{ }; auto& t : tables.m_tries )
                for ( auto& by : t.m_catches )
                    by = { k++, 0, 0x30, by.m_code };

            tables.m_states[ 2 ].second = k_first - k_placed;

            auto block{ block_with( tables, k_size ) };

            const auto of_handlers{ static_cast< std::uint32_t >( block.m_bytes.size( ) ) };

            // sub rsp, 28h in the first four bytes, then the handler
            block.m_bytes.append_range( bytes_t{ 0x19, 4, 1, 0, 4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } );
            block.m_unwind.push_back( { k_handlers, k_handlers + 2 * k_catch_size, of_handlers } );
            block.m_rva_references.emplace_back( "handler", of_handlers + 8 );

            const std::vector< binary::catch_t > catches{
                { .m_type = c_rva{ k_a_type }, .m_how = 8, .m_object = 0x18 },
                { .m_type = c_rva{ k_a_type + 8 } },
                { .m_how = binary::catch_t::k_any_thrown },
            };

            auto few{ block };

            expect_true(
                "a handler that is not described",
                !binary::pe::fill_in_catches( few, std::span{ catches }.first( 2 ) ) );
            expect_true( "how they catch is filled in", binary::pe::fill_in_catches( block, catches ) );
            expect_true( "the tables are converted", binary::pe::convert_to_fourth_version( block ) );

            const auto cxx{ read_placed( block, tables, k_size, c_cxx_function::e_version::fourth ) };

            expect_true( "the new code catches", cxx && cxx->catches( ) && cxx->is_supported( ) );

            if ( !cxx )
                return;

            for ( const auto& [ at, want ] : { std::pair{ 0x10U, "1/0 " }, std::pair{ 0x20U, "2/0 1/0 " },
                                               std::pair{ 0x30U, "d/0 2/0 1/0 " }, std::pair{ 0x40U, "" } } )
                expect_equal(
                    std::format( "the new code at {:#x}", at ), in_short( cxx->steps_after( c_rva{ k_placed + at } ) ),
                    want );

            const auto steps{ cxx->steps_after( c_rva{ k_placed + 0x20 } ) };

            if ( steps.size( ) == 2 && steps[ 0 ].m_catches.size( ) == 2 && steps[ 1 ].m_catches.size( ) == 1 ) {
                const c_rva first{ k_second };

                expect_true(
                    "with an object",
                    steps[ 0 ].m_catches[ 0 ] == binary::catch_t{ first, c_rva{ k_a_type }, 8, 0x30 + 0x18 } );
                expect_true(
                    "without", steps[ 0 ].m_catches[ 1 ] == binary::catch_t{ first, c_rva{ k_a_type + 8 }, 0, 0 } );
                expect_true(
                    "anything",
                    steps[ 1 ].m_catches[ 0 ] == binary::catch_t{ first + k_catch_size, c_rva{ }, 0x40, 0 } );
            }

            // the fourth version would need a table of its own for a handler with something to destroy
            tables.m_places.back( ).second = 2;

            auto destroying{ block_with( tables, k_size ) };

            expect_true( "a handler that destroys", !binary::pe::convert_to_fourth_version( destroying ) );
        }

    } // namespace

    static int run( ) {
        check_third( );
        check_fourth( );
        check_both( );
        check_tries( );
        check_packed_tries( );
        check_tries_of_a_block( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
