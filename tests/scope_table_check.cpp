#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/object.hpp"
#include "binary/pe/scope_table.hpp"
#include "binary/unwinding.hpp"
#include "built_image.hpp"
#include "check.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    namespace {

        using binary::c_rva;
        using binary::pe::c_scope_table;
        using binary::pe::e_scopes;

        /// where a block begins and ends. for C then its __finally or filter, and where the function goes on; for
        /// Delphi what is done, and by what code. for Free Pascal what is done comes first
        using scope_t = std::array< std::uint32_t, 4 >;

        constexpr std::uint32_t k_body{ 0x40 };
        constexpr std::uint32_t k_handler_data{ k_pdata + 0x100 };
        constexpr std::uint32_t k_inner{ k_other };        ///< a __finally
        constexpr std::uint32_t k_outer{ k_other + 0x10 }; ///< another, or a filter
        constexpr std::uint32_t k_always{ 1 };

        /// what steps_after says about a place in no block
        const std::optional k_in_no_block{ std::vector< binary::unwinding_t >{ } };

        // for Delphi
        constexpr std::uint32_t k_finally{ 0 };
        constexpr std::uint32_t k_safecall{ 1 };
        constexpr std::uint32_t k_any{ 2 };
        constexpr std::uint32_t k_classes{ k_pdata + 0x200 }; ///< a table of them

        // for Free Pascal: a __finally and a table as for Delphi
        constexpr std::uint32_t k_pascal_any{ 1 };
        constexpr std::uint32_t k_pascal_safecall{ 2 };
        constexpr std::uint32_t k_any_class{ 0xFFFF'FFFF };

        [[nodiscard]] std::optional< c_scope_table > read(
            const std::uint32_t                 count,
            const std::vector< scope_t >&       scopes,
            const e_scopes                      whose   = e_scopes::c,
            const std::vector< std::uint32_t >& classes = { } ) {
            auto file{ file_of( bytes_t( k_body, 0x90 ), k_body, bytes_t( 0x20, 0x90 ) ) };

            put( file, k_handler_data, count );

            for ( std::uint32_t at{ k_handler_data + 4 }; const auto& s : scopes ) {
                put( file, at, s );

                at += sizeof( s );
            }

            for ( std::uint32_t at{ k_classes }; const auto word : classes ) {
                put( file, at, word );

                at += sizeof( word );
            }

            const auto image{ emulation::c_program::load( file ) };

            if ( !image )
                return std::nullopt;

            return c_scope_table::read(
                image->pe( ),
                { .m_function = { .m_begin = k_function, .m_end = k_function + k_body },
                  .m_code     = c_rva{ k_other },
                  .m_data     = c_rva{ k_handler_data } },
                whose );
        }

        [[nodiscard]] std::optional< c_scope_table > read( const std::vector< scope_t >& scopes ) {
            return read( static_cast< std::uint32_t >( scopes.size( ) ), scopes );
        }

        [[nodiscard]] std::optional< c_scope_table > read_for_delphi(
            const std::vector< scope_t >& scopes, const std::vector< std::uint32_t >& classes = { } ) {
            return read( static_cast< std::uint32_t >( scopes.size( ) ), scopes, e_scopes::delphi, classes );
        }

        [[nodiscard]] std::optional< c_scope_table > read_for_free_pascal(
            const std::vector< scope_t >& scopes, const std::vector< std::uint32_t >& classes = { } ) {
            return read( static_cast< std::uint32_t >( scopes.size( ) ), scopes, e_scopes::free_pascal, classes );
        }

        [[nodiscard]] binary::unwinding_t ending( const std::uint32_t code ) {
            return {
                .m_destructor = { .m_code = c_rva{ code }, .m_given = binary::destructor_t::e_given::one_and_frame } };
        }

        void check_read( ) {
            // one block in another, and a third beside them with the first one's __finally
            const auto told{ read(
                { { k_text + 0x10, k_text + 0x18, k_inner, 0 },
                  { k_text + 0x8, k_text + 0x20, k_outer, 0 },
                  { k_text + 0x28, k_text + k_body, k_inner, 0 } } ) };

            expect_true( "a table is read", told.has_value( ) );

            if ( !told )
                return;

            const auto after{ [ & ]( const std::uint32_t at ) { return told->steps_after( c_rva{ k_text + at } ); } };
            const std::vector both{ ending( k_inner ), ending( k_outer ) };

            expect_true( "nothing is caught", !told->catches( ) );
            expect_true(
                "each __finally once", told->finally_blocks( ) == std::vector{ c_rva{ k_inner }, c_rva{ k_outer } } );
            expect_true( "in no block", after( 0x7 ) == k_in_no_block && after( 0x20 ) == k_in_no_block );
            expect_true( "in the outer one", after( 0x8 ) == std::vector{ ending( k_outer ) } );
            expect_true( "in both, the inner one first", after( 0x10 ) == both && after( 0x17 ) == both );
            expect_true( "behind the inner one", after( 0x18 ) == std::vector{ ending( k_outer ) } );
            expect_true( "in the last", after( k_body - 1 ) == std::vector{ ending( k_inner ) } );
        }

        /// @brief the step of block @p index that goes on at @p at if @p filter agrees, or always if there is no filter
        [[nodiscard]] binary::unwinding_t catching(
            const std::uint32_t index, const std::uint32_t at, const std::uint32_t filter ) {
            return { .m_try     = { .m_table = c_rva{ k_handler_data }, .m_index = index },
                     .m_catches = { { .m_code = c_rva{ at }, .m_in_function = true, .m_filter = c_rva{ filter } } } };
        }

        void check_catching( ) {
            // a protector goes on elsewhere, in code of its own
            for ( const auto goes_on : { k_text + 0x30, k_other + 0x40 } )
                for ( const auto& [ name, filter, asked ] :
                      { std::tuple{ "with a filter", k_outer, k_outer }, std::tuple{ "of anything", k_always, 0U } } ) {
                    const auto told{ read( { { k_text + 0x8, k_text + 0x20, filter, goes_on } } ) };

                    expect_true( name, told && told->catches( ) );
                    expect_true( name, told && told->finally_blocks( ).empty( ) );
                    expect_true(
                        name, told
                                  && told->steps_after( c_rva{ k_text + 0x10 } )
                                         == std::vector{ catching( 0, goes_on, asked ) } );
                    expect_true( name, told && told->steps_after( c_rva{ k_text + 0x20 } ) == k_in_no_block );
                }

            // one with a filter, a __finally, one of anything, and a __finally nothing gets to
            const auto nested{ read(
                { { k_text + 0x10, k_text + 0x18, k_outer, k_text + 0x30 },
                  { k_text + 0x10, k_text + 0x20, k_inner, 0 },
                  { k_text + 0x8, k_text + 0x20, k_always, k_text + 0x38 },
                  { k_text + 0x8, k_text + 0x28, k_inner, 0 } } ) };

            const std::vector all{ catching( 0, k_text + 0x30, k_outer ), ending( k_inner ),
                                   catching( 2, k_text + 0x38, 0 ) };

            expect_true( "up to the one of anything", nested && nested->steps_after( c_rva{ k_text + 0x10 } ) == all );
        }

        void check_refused( ) {
            const scope_t sound{ k_text + 0x8, k_text + 0x20, k_inner, 0 };

            expect_true( "a sound one", read( { sound } ).has_value( ) );
            expect_true( "no block", !read( 0, { sound } ) );

            // the room behind the table is 0
            expect_true( "more blocks than there are", !read( 2, { sound } ) );
            expect_true( "too many", !read( 0x1001, { sound } ) );

            for ( const auto& [ name, scope ] :
                  { std::pair{ "one that ends first", scope_t{ k_text + 0x9, k_text + 0x8, k_inner, 0 } },
                    std::pair{ "one that begins outside", scope_t{ k_text - 1, k_text + 0x8, k_inner, 0 } },
                    std::pair{ "one that ends outside", scope_t{ k_text + 0x8, k_text + k_body + 1, k_inner, 0 } },
                    std::pair{ "one that goes on where no code is",
                               scope_t{ k_text + 0x8, k_text + 0x20, k_outer, k_pdata } },
                    std::pair{ "a __finally that is no code", scope_t{ k_text + 0x8, k_text + 0x20, k_pdata, 0 } },
                    std::pair{ "a filter that is none",
                               scope_t{ k_text + 0x8, k_text + 0x20, k_pdata, k_text + 0x30 } },
                    std::pair{ "a __finally of no address", scope_t{ k_text + 0x8, k_text + 0x20, k_always, 0 } } } )
                expect_true( name, !read( { sound, scope } ) );

            // a compiler leaves those behind, with whatever in them
            const auto with_empty{ read( { { k_text + 0x10, k_text + 0x10, k_pdata, 0 }, sound } ) };

            expect_true(
                "an empty one is nothing",
                with_empty && with_empty->finally_blocks( ) == std::vector{ c_rva{ k_inner } } );
        }

        /// @brief the step of block @p index for objects of @p type, 0: for all: the function goes on at @p at with it
        [[nodiscard]] binary::unwinding_t caught_by_class(
            const std::uint32_t index, const std::uint32_t type, const std::uint32_t at ) {
            return { .m_try     = { .m_table = c_rva{ k_handler_data }, .m_index = index },
                     .m_catches = { { .m_code         = c_rva{ at },
                                      .m_type         = c_rva{ type },
                                      .m_in_function  = true,
                                      .m_gives_object = true } } };
        }

        void check_delphi( ) {
            constexpr std::uint32_t k_slot{ k_pdata + 0x300 }; ///< where the address of a class is
            constexpr std::uint32_t k_goes_on{ k_text + 0x30 };
            constexpr std::uint32_t k_goes_on_too{ k_other + 0x40 };
            constexpr c_rva         k_inside{ k_text + 0x10 };

            const auto block{ []( const std::uint32_t what, const std::uint32_t code ) {
                return scope_t{ k_text + 0x8, k_text + 0x20, what, code };
            } };

            const auto ended{ read_for_delphi( { block( k_finally, k_inner ) } ) };

            expect_true( "a __finally of Delphi's", ended && !ended->catches( ) );
            expect_true(
                "is given the frame",
                ended
                    && ended->steps_after( k_inside )
                           == std::vector{ binary::unwinding_t{
                               .m_destructor = { .m_code  = c_rva{ k_inner },
                                                 .m_given = binary::destructor_t::e_given::frame } } } );

            const auto any{ read_for_delphi( { block( k_any, k_goes_on ), block( k_finally, k_inner ) } ) };

            expect_true( "one that catches anything", any && any->catches( ) );
            expect_true(
                "and nothing gets past it",
                any && any->steps_after( k_inside ) == std::vector{ caught_by_class( 0, 0, k_goes_on ) } );

            const std::vector< std::uint32_t > one_and_any{ 2, k_slot, k_goes_on, 0, k_goes_on_too };
            const std::vector< std::uint32_t > one_alone{ 1, k_slot, k_goes_on };

            // each class is a step of its own
            const auto classes{
                read_for_delphi( { block( k_classes, 0 ), block( k_finally, k_inner ) }, one_and_any ) };

            expect_true(
                "a class, then anything", classes
                                              && classes->steps_after( k_inside )
                                                     == std::vector{ caught_by_class( 0, k_slot, k_goes_on ),
                                                                     caught_by_class( 0, 0, k_goes_on_too ) } );

            const auto passed{ read_for_delphi( { block( k_classes, 0 ), block( k_any, k_goes_on_too ) }, one_alone ) };

            expect_true(
                "what is of no such class goes on to the next block",
                passed
                    && passed->steps_after( k_inside )
                           == std::vector{ caught_by_class( 0, k_slot, k_goes_on ),
                                           caught_by_class( 1, 0, k_goes_on_too ) } );

            expect_true( "a safecall is refused", !read_for_delphi( { block( k_safecall, k_goes_on ) } ) );
            expect_true( "a __finally that is no code", !read_for_delphi( { block( k_finally, k_pdata ) } ) );
            expect_true( "it goes on where no code is", !read_for_delphi( { block( k_any, k_pdata ) } ) );

            for ( const auto& [ name, words ] :
                  { std::pair{ "no classes", std::vector< std::uint32_t >{ 0, k_slot, k_goes_on } },
                    std::pair{ "too many", std::vector< std::uint32_t >{ 0x1001, k_slot, k_goes_on } },
                    std::pair{ "a class outside the image", std::vector< std::uint32_t >{ 1, 0x7FFF'0000, k_goes_on } },
                    std::pair{ "a handler that is no code", std::vector< std::uint32_t >{ 1, k_slot, k_pdata } },
                    std::pair{ "one more than there is", std::vector< std::uint32_t >{ 2, k_slot, k_goes_on } } } )
                expect_true( name, !read_for_delphi( { block( k_classes, 0 ) }, words ) );
        }

        /// @brief an exception out of the code that handles another one
        [[nodiscard]] std::vector< binary::unwinding_t > destroys_what_was_caught( ) {
            return { { .m_destructor = { .m_given = binary::destructor_t::e_given::caught } } };
        }

        void check_free_pascal( ) {
            constexpr std::uint32_t k_begin{ k_text + 0x8 };
            constexpr std::uint32_t k_end{ k_text + 0x20 };
            constexpr std::uint32_t k_handled{ k_text + 0x30 };
            constexpr std::uint32_t k_class{ k_pdata + 0x300 };
            constexpr std::uint32_t k_goes_on{ k_text + 0x28 };

            const auto block{ []( const std::uint32_t what, const std::uint32_t code ) {
                return scope_t{ what, k_begin, k_end, code };
            } };

            const auto destroyed{ destroys_what_was_caught( ) };

            const auto ended{ read_for_free_pascal( { block( k_finally, k_inner ) } ) };

            expect_true( "a __finally of Free Pascal's", ended && !ended->catches( ) && ended->handling( ).empty( ) );
            expect_true(
                "is given rbp",
                ended
                    && ended->steps_after( c_rva{ k_begin } )
                           == std::vector{ binary::unwinding_t{
                               .m_destructor = { .m_code  = c_rva{ k_inner },
                                                 .m_given = binary::destructor_t::e_given::frame_register } } } );

            const auto any{ read_for_free_pascal( { block( k_pascal_any, k_handled ) } ) };

            expect_true( "Free Pascal's of anything", any && any->catches( ) && any->finally_blocks( ).empty( ) );

            if ( any ) {
                const auto after{ [ &any ]( const std::uint32_t at ) { return any->steps_after( c_rva{ at } ); } };
                const auto handling{ any->handling( ) };

                expect_true(
                    "it goes on at its end", after( k_begin ) == std::vector{ caught_by_class( 0, 0, k_end ) } );
                expect_true(
                    "what comes from there destroys what was caught",
                    after( k_end ) == destroyed && after( k_handled - 1 ) == destroyed );
                expect_true( "what comes from behind it does not", after( k_handled ) == k_in_no_block );
                expect_true(
                    "where that is", handling.size( ) == 1
                                         && handling.front( ).m_begin == c_rva{ k_end }
                                         && handling.front( ).m_end == c_rva{ k_handled } );
            }

            const auto classes{ read_for_free_pascal(
                { block( k_classes, k_handled ) }, { 2, k_class, k_goes_on, k_any_class, k_goes_on + 1 } ) };

            // the handler of the last one is enough to know its data
            expect_true(
                "Free Pascal's: a class, then anything",
                classes
                    && classes->steps_after( c_rva{ k_begin } )
                           == std::vector{ caught_by_class( 0, k_class, k_goes_on ),
                                           caught_by_class( 0, k_any_class, k_goes_on + 1 ) } );
            expect_true(
                "the end of the block does not give where they go on", classes && classes->handling( ).empty( ) );

            const auto empty{ read_for_free_pascal( { { k_pascal_any, k_begin, k_begin, k_end } } ) };

            expect_true(
                "an empty one gives what is behind it", empty
                                                            && empty->steps_after( c_rva{ k_begin } ) == destroyed
                                                            && empty->steps_after( c_rva{ k_end } ) == k_in_no_block );

            expect_true(
                "Free Pascal's safecall is refused",
                !read_for_free_pascal( { block( k_pascal_safecall, k_handled ) } ) );
            expect_true(
                "Free Pascal's __finally that is no code", !read_for_free_pascal( { block( k_finally, k_pdata ) } ) );
        }

        /// @brief Free Pascal's handler ends the blocks around the place, up to one that has the place in it where the
        ///        function goes on
        void check_ended_by_free_pascal( ) {
            constexpr c_rva         k_inside{ k_text + 0x10 };
            constexpr std::uint32_t k_goes_on{ k_text + 0x18 };
            constexpr std::uint32_t k_moved{ k_other + 0x40 };

            constexpr scope_t k_catches{ k_pascal_any, k_text + 0x10, k_goes_on, k_text + 0x1C };

            const auto around{
                []( const std::uint32_t end ) { return scope_t{ k_finally, k_text + 0x8, end, k_outer }; } };

            const std::vector caught{ caught_by_class( 0, 0, k_goes_on ) };

            const auto holds{ read_for_free_pascal( { k_catches, around( k_goes_on + 1 ) } ) };
            auto       ends{ read_for_free_pascal( { k_catches, around( k_goes_on ) } ) };
            const auto inner{ read_for_free_pascal( { around( k_goes_on + 1 ), k_catches } ) };
            const auto both{ read_for_free_pascal( { around( k_goes_on ), k_catches } ) };

            expect_true( "one around it that stays", holds && holds->steps_after( k_inside ) == caught );
            expect_true( "one around it that would be ended too", ends && !ends->steps_after( k_inside ) );
            expect_true( "one inside of it that would not be", inner && !inner->steps_after( k_inside ) );
            expect_true(
                "one inside of it that is", both && both->steps_after( k_inside ).value_or( { } ).size( ) == 2 );

            expect_true(
                "in none of the blocks", ends && ends->steps_after( c_rva{ k_goes_on + 4 } ) == k_in_no_block );

            if ( !ends )
                return;

            expect_true(
                "what handles it is behind it",
                ends->steps_after( c_rva{ k_goes_on } ) == destroys_what_was_caught( ) );

            // the protector's code of the place is in no block at all, and what it has behind the block is another's
            ends->move_handling( { .m_begin = c_rva{ k_goes_on }, .m_end = c_rva{ k_goes_on } }, c_rva{ k_moved } );

            expect_true( "another block is not led", !ends->steps_after( k_inside ) );

            ends->move_handling(
                { .m_begin = c_rva{ k_goes_on }, .m_end = c_rva{ k_catches.back( ) } }, c_rva{ k_moved } );

            expect_true(
                "one that goes on elsewhere",
                ends->steps_after( k_inside ) == std::vector{ caught_by_class( 0, 0, k_moved ) } );
            expect_true(
                "nothing behind it handles it then", ends->steps_after( c_rva{ k_goes_on } ) == k_in_no_block );
        }

        void check_catches_in( ) {
            const auto told{ read_for_free_pascal(
                { { k_pascal_any, k_text + 0x10, k_text + 0x18, k_text + 0x1C },
                  { k_finally, k_text + 0x28, k_text + 0x30, k_inner } } ) };

            const auto in{ [ & ]( const std::uint32_t begin, const std::uint32_t end ) {
                return told && told->catches_in( c_rva{ k_text + begin }, c_rva{ k_text + end } );
            } };

            expect_true( "one that begins there", in( 0xF, 0x11 ) );
            expect_true( "one that goes on there", in( 0x17, 0x19 ) );
            expect_true( "both only at the ends", told && !in( 0x10, 0x18 ) );
            expect_true( "a __finally catches nothing", told && !in( 0x19, 0x38 ) );
        }

        /// @brief a table for the handler for C in a block, as LLVM writes it: a field is a reference where it has a
        ///        name
        class c_described_block {
        public:
            explicit c_described_block( const std::uint32_t count ) {
                word( 0x0009 ); // the unwind data, with a handler and no codes
                reference( "a handler", 0 );
                word( count );

                m_block.m_unwind.push_back( { .m_begin = 0, .m_end = 0x40, .m_data = 0 } );
            }

            void entry(
                const std::uint32_t begin,
                const std::uint32_t end,
                const std::string&  what,
                const std::uint32_t code ) {
                reference( "", begin );
                reference( "", end );

                if ( what.empty( ) )
                    word( 1 );
                else
                    reference( what, 0 );

                if ( code == 0 )
                    word( 0 );
                else
                    reference( "", code );
            }

            [[nodiscard]] binary::pe::object::block_t& block( ) noexcept { return m_block; }

            [[nodiscard]] std::uint32_t value_at( const std::size_t at ) const {
                return binary::read< std::uint32_t >( m_block.m_bytes, at ).value_or( 0xBAD );
            }

            /// @brief what the references at @p at are to
            [[nodiscard]] std::vector< std::string > names_at( const std::size_t at ) const {
                std::vector< std::string > out{ };

                for ( const auto& [ name, place ] : m_block.m_rva_references )
                    if ( place == at )
                        out.push_back( name );

                return out;
            }

        private:
            void word( const std::uint32_t value ) {
                const auto at{ m_block.m_bytes.size( ) };

                m_block.m_bytes.resize( at + sizeof( value ) );

                put( m_block.m_bytes, at, value );
            }

            void reference( const std::string& name, const std::uint32_t added ) {
                m_block.m_rva_references.emplace_back( name, m_block.m_bytes.size( ) );

                word( added );
            }

            binary::pe::object::block_t m_block{ };
        };

        void check_delphi_table( ) {
            // where the first entry of the table is, and in one of them the code
            constexpr std::size_t k_first{ 0xC };
            constexpr std::size_t k_entry{ 0x10 };
            constexpr std::size_t k_what{ 0x8 };
            constexpr std::size_t k_code{ 0xC };

            c_described_block told{ 3 };

            told.entry( 0x4, 0x8, "ending", 0 );
            told.entry( 0x4, 0xC, "", 0x20 );
            told.entry( 0x4, 0x10, "a class", 0x30 );

            const auto end{ told.block( ).m_bytes.size( ) };

            expect_true( "a table is rewritten", binary::pe::convert_to_delphi( told.block( ) ) );

            const auto word{ [ &told ]( const std::size_t at ) { return told.value_at( at ); } };
            const auto names{ [ &told ]( const std::size_t at ) { return told.names_at( at ); } };
            const auto entry{ []( const std::size_t k ) { return k_first + k * k_entry; } };

            expect_true( "a __finally", word( entry( 0 ) + k_what ) == k_finally );
            expect_true(
                "its code is where the function would go on",
                names( entry( 0 ) + k_what ).empty( )
                    && names( entry( 0 ) + k_code ) == std::vector< std::string >{ "ending" } );

            expect_true( "of anything", word( entry( 1 ) + k_what ) == k_any );
            expect_true( "goes on where it did", word( entry( 1 ) + k_code ) == 0x20U );

            expect_true(
                "of a class: a table behind the others",
                word( entry( 2 ) + k_what ) == static_cast< std::uint32_t >( end ) );
            expect_true( "by a reference", names( entry( 2 ) + k_what ) == std::vector< std::string >{ "" } );
            expect_true( "of one class", word( end ) == 1U );
            expect_true( "that one", names( end + 4 ) == std::vector< std::string >{ "a class" } );
            expect_true( "goes on there", word( end + 8 ) == 0x30U );
            expect_true( "by a reference too", names( end + 8 ) == std::vector< std::string >{ "" } );

            c_described_block none{ 0 };

            expect_true( "no table", !binary::pe::convert_to_delphi( none.block( ) ) );

            c_described_block cut{ 2 };

            cut.entry( 0x4, 0x8, "ending", 0 );

            expect_true( "one that is cut off", !binary::pe::convert_to_delphi( cut.block( ) ) );

            c_described_block nothing{ 1 };

            nothing.entry( 0x4, 0x8, "", 0 );

            expect_true( "an entry of nothing", !binary::pe::convert_to_delphi( nothing.block( ) ) );
        }

        /// @brief two pieces of the code: one in a block of anything, in a __finally, in one of a class, and one that
        ///        destroys what was caught, where the exception goes on out of the function
        void check_free_pascal_table( ) {
            static constexpr const char* k_done_with{ "done with" };

            using binary::pe::jump_t;

            // where each jump is: behind it, and where it goes
            using jumps_t = std::map< std::size_t, jump_t >;

            const jumps_t jumps{ { 0x8, { 0xA, 0x40 } }, { 0xA, { 0xC, 0x20 } }, { 0xC, { 0xE, 0x30 } } };

            const auto tell{ []( c_described_block& told, const jumps_t& by ) {
                const auto jump_at{ [ &by ]( std::span< const std::uint8_t >, const std::size_t at ) {
                    const auto found{ by.find( at ) };

                    return found != by.end( ) ? std::optional{ found->second } : std::nullopt;
                } };

                return binary::pe::convert_to_free_pascal( told.block( ), jump_at, k_done_with );
            } };

            const auto made{ [] {
                c_described_block out{ 4 };

                out.entry( 0x4, 0x8, "", 0x20 );
                out.entry( 0x4, 0x8, "ending", 0 );
                out.entry( 0x4, 0x8, "a class", 0x30 );
                out.entry( 0x10, 0x14, k_done_with, 0x14 );

                return out;
            } };

            auto       told{ made( ) };
            const auto end{ static_cast< std::uint32_t >( told.block( ).m_bytes.size( ) ) };

            expect_true( "a table is rewritten for Free Pascal", tell( told, jumps ) );

            const auto entry{ [ &told ]( const std::size_t k ) {
                constexpr std::size_t k_first{ 0xC };

                scope_t out{ };

                for ( std::size_t field{ }; field < out.size( ); ++field )
                    out[ field ] = told.value_at(
                        k_first + ( k * sizeof( scope_t ) ) + ( field * sizeof( std::uint32_t ) ) );

                return out;
            } };

            expect_true( "it goes on at the jump there", entry( 0 ) == scope_t{ k_pascal_any, 0x4, 0xA, 0xC } );
            expect_true( "it ends before the next jump", entry( 1 ) == scope_t{ k_finally, 0x4, 0xC, 0 } );
            expect_true( "by its function", told.names_at( 0x28 ) == std::vector< std::string >{ "ending" } );
            expect_true( "of a class: at the last jump", entry( 2 ) == scope_t{ end, 0x4, 0xC, 0xE } );
            expect_true(
                "a table of that class", told.value_at( end ) == 1U
                                             && told.names_at( end + 4 ) == std::vector< std::string >{ "a class" }
                                             && told.value_at( end + 8 ) == 0xCU );
            expect_true(
                "a piece that handles something is behind a block of nothing",
                entry( 3 ) == scope_t{ k_pascal_any, 0x10, 0x10, 0x14 } );

            auto elsewhere{ jumps };
            auto passed_by{ jumps };

            elsewhere.at( 0xA ).m_to = 0x24;
            passed_by.erase( 0x8 );

            for ( const auto& [ name, wrong ] : { std::pair{ "a jump to another place", elsewhere },
                                                  std::pair{ "no jump past the others", passed_by } } ) {
                auto refused{ made( ) };

                expect_true( name, !tell( refused, wrong ) );
            }

            c_described_block nothing{ 1 };

            nothing.entry( 0x4, 0x8, "", 0 );

            expect_true( "an entry of nothing for Free Pascal", !tell( nothing, jumps ) );
        }

    } // namespace

    static int run( ) {
        check_read( );
        check_catching( );
        check_refused( );
        check_delphi( );
        check_free_pascal( );
        check_ended_by_free_pascal( );
        check_catches_in( );
        check_delphi_table( );
        check_free_pascal_table( );

        return summary( );
    }

} // namespace devmp::tests

int main( ) {
    return devmp::tests::run( );
}
