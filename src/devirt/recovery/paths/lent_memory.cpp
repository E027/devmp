#include "lent_memory.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <ranges>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using emulation::c_emulator;

        using arch::k_word;

        /// where a lent pointer points in its page. not the beginning: code may go back from a member to its object
        constexpr std::uint64_t k_into_page{ 0x400 };

        [[nodiscard]] constexpr std::uint64_t page_of( const std::uint64_t address ) noexcept {
            return address / c_emulator::k_scratch_size;
        }

        /// @brief how far @p address is from @p value. Unicorn cuts the address of an access to 52 bits
        [[nodiscard]] std::int64_t distance( const binary::c_address address, const std::uint64_t value ) {
            constexpr unsigned k_cut{ 12 };

            return static_cast< std::int64_t >( ( address.value( ) - value ) << k_cut ) >> k_cut;
        }

        /// @brief the input that led @p run to @p address, where it failed. found by trying: when the input is moved,
        ///        the failing address moves by as much
        [[nodiscard]] std::optional< std::string > pointer_behind(
            const symbolic::c_arena&    arena,
            const emulation::c_program& image,
            const recorded_run_t&       run,
            const binary::c_address     address,
            const run_again_t&          again ) {
            constexpr std::int64_t  k_before{ -0x1000 };
            constexpr std::int64_t  k_after{ 0x10000 };
            constexpr std::uint64_t k_moved{
                0x12'1234'0000 }; // past 32 bits: a value cut to those on its way is no pointer
            constexpr std::size_t k_tries{ 40 };

            std::vector< std::pair< std::uint64_t, std::string > > near{ };

            for ( const auto& [ name, value ] : run.m_values ) {
                const auto from{ distance( address, value ) };

                if ( width_of_input( name ) == k_word
                     && !name.starts_with( 'f' )
                     && !xmm_argument_of( name )
                     && !run.m_given.m_pointers.contains( name )
                     && from > k_before
                     && from < k_after )
                    near.emplace_back( from < 0 ? -from * 16 : from, name );
            }

            std::ranges::sort( near );

            for ( const auto& name : near | std::views::take( k_tries ) | std::views::values ) {
                auto other{ run.m_given };

                place( arena, image, run, name, run.m_values.at( name ) + k_moved, other );

                const auto moved{ again( other ).m_fault };

                if ( unmapped( moved ) && distance( moved.m_address, address.value( ) + k_moved ) == 0 )
                    return name;
            }

            return std::nullopt;
        }

        /// @brief whether @p address lies right behind a page that was lent for a pointer
        [[nodiscard]] bool is_past_lent( const binary::c_address address ) noexcept {
            return c_emulator::in_scratch( address )
                && c_emulator::scratch_offset( address ) % c_emulator::k_scratch_stride >= c_emulator::k_scratch_size;
        }

        [[nodiscard]] std::size_t page_with( const std::uint64_t pointer ) {
            return c_emulator::scratch_offset( binary::c_address{ pointer } ) / c_emulator::k_scratch_stride;
        }

        /// @brief the first of @p pages free pages in a row, @p wanted if it fits there. none if there is no such row
        [[nodiscard]] std::optional< std::size_t > free_pages(
            const c_emulator::joined_pages_t& taken, const std::size_t wanted, const std::size_t pages ) {
            const auto is_free{ [ & ]( const std::size_t begin ) {
                return begin + pages <= taken.size( )
                    && std::ranges::none_of( std::views::iota( begin, begin + pages ), [ & ]( const std::size_t k ) {
                           return taken[ k ];
                       } );
            } };

            if ( is_free( wanted ) )
                return wanted;

            const auto all{ std::views::iota( std::size_t{ }, taken.size( ) ) };
            const auto found{ std::ranges::find_if( all, is_free ) };

            return found != all.end( ) ? std::optional{ *found } : std::nullopt;
        }

        /// @brief gives the lent object that ends before @p address one more page. if the next page is taken, the
        ///        object moves and its pointers in @p given follow. an error if there is no room
        [[nodiscard]] std::expected< void, std::string > widen(
            const symbolic::c_arena&    arena,
            const emulation::c_program& image,
            const recorded_run_t&       run,
            const binary::c_address     address,
            scenario_t&                 given ) {
            const auto  last{ page_with( address.value( ) ) };
            std::size_t first{ last };

            while ( first != 0 && given.m_joined[ first - 1 ] )
                --first;

            const auto is_in_object{ [ & ]( const std::size_t page ) { return page >= first && page <= last; } };

            // where others are
            c_emulator::joined_pages_t taken{ given.m_joined << 1U };

            for ( const auto pointer : given.m_pointers | std::views::values )
                if ( c_emulator::in_scratch( binary::c_address{ pointer } ) )
                    taken.set( page_with( pointer ) );

            for ( auto page{ first }; page <= last; ++page )
                taken.reset( page );

            const auto pages{ last - first + 2 };
            const auto place_for_all{ free_pages( taken, first, pages ) };

            if ( !place_for_all )
                return std::unexpected( std::string{ k_no_more_memory } );

            const auto to{ *place_for_all };

            const auto by{ ( to - first ) * c_emulator::k_scratch_stride }; // modulo 2^64

            if ( by != 0 )
                for ( auto& [ name, pointer ] : given.m_pointers )
                    if ( c_emulator::in_scratch( binary::c_address{ pointer } )
                         && is_in_object( page_with( pointer ) ) ) {
                        pointer += by;

                        place( arena, image, run, name, run.m_values.at( name ) + by, given );
                    }

            const auto at_page{ []( std::vector< std::uint8_t >& bytes, const std::size_t page ) {
                return bytes.begin( ) + static_cast< std::ptrdiff_t >( page * c_emulator::k_scratch_stride );
            } };

            given.m_scratch.resize( c_emulator::k_max_scratch );

            auto       bytes{ given.m_scratch };
            const auto length{ ( pages - 1 ) * c_emulator::k_scratch_stride
                               - ( c_emulator::k_scratch_stride - c_emulator::k_scratch_size ) };

            std::copy_n( at_page( bytes, first ), length, at_page( given.m_scratch, to ) );

            for ( auto& answer : given.m_answers )
                for ( auto& [ place, written ] : answer.m_writes )
                    if ( c_emulator::in_scratch( place.m_address )
                         && is_in_object( page_with( place.m_address.value( ) ) ) )
                        place.m_address = place.m_address + by;

            for ( auto page{ first }; page < last; ++page )
                given.m_joined.reset( page );

            for ( auto page{ to }; page + 1 < to + pages; ++page )
                given.m_joined.set( page );

            return { };
        }

        /// @brief the inputs of @p run that @p address is made of, without known pointers. only whole words that are
        ///        added up, or, with @p anywhere, all of them
        [[nodiscard]] std::vector< std::string > inputs_in(
            const symbolic::c_arena& arena,
            const symbolic::id_t     address,
            const recorded_run_t&    run,
            const bool               anywhere ) {
            std::vector< std::string > out{ };
            symbolic::c_walk           left{ address };

            while ( const auto e{ left.next( ) } ) {
                const auto& n{ arena.at( *e ) };

                if ( n.m_kind == symbolic::e_kind::add )
                    left.add_range( std::array{ n.m_b, n.m_a } );
                else if ( anywhere && n.m_kind != symbolic::e_kind::symbol )
                    left.add_range( symbolic::operands( n ) );
                else if ( const auto width{ n.m_kind == symbolic::e_kind::symbol ? width_of_input( n.m_symbol )
                                                                                 : std::nullopt };
                          width
                          && ( anywhere || *width == k_word )
                          && !answer_of_xmm0( n.m_symbol )
                          && !xmm_argument_of( n.m_symbol )
                          && !run.m_given.m_pointers.contains( n.m_symbol ) )
                    out.push_back( n.m_symbol );
            }

            return out;
        }

        /// @brief the inputs added up in @p address that memory was lent for, by that memory: in the order of lending
        [[nodiscard]] std::map< std::uint64_t, std::string > lent_in(
            const symbolic::c_arena& arena, const symbolic::id_t address, const scenario_t& given ) {
            std::map< std::uint64_t, std::string > lent{ };
            symbolic::c_walk                       left{ address };

            while ( const auto e{ left.next( ) } ) {
                const auto& n{ arena.at( *e ) };

                if ( n.m_kind == symbolic::e_kind::add )
                    left.add_range( std::array{ n.m_b, n.m_a } );
                else if ( const auto pointer{ n.m_kind == symbolic::e_kind::symbol ? given.m_pointers.find( n.m_symbol )
                                                                                   : given.m_pointers.end( ) };
                          pointer != given.m_pointers.end( )
                          && c_emulator::in_scratch( binary::c_address{ pointer->second } ) )
                    lent.emplace( pointer->second, pointer->first );
            }

            return lent;
        }

        /// @brief the input of @p run with other indices, so that @p address stays in the memory lent for its only
        ///        pointer. none if there are no such indices, or if the solver cannot tell
        [[nodiscard]] std::optional< scenario_t > pointers_inside(
            symbolic::c_arena&          arena,
            c_call_conditions&          conditions,
            const emulation::c_program& image,
            const recorded_run_t&       run,
            const symbolic::id_t        address ) {
            constexpr std::uint64_t k_room{ c_emulator::k_scratch_size - k_into_page - std::uint64_t{ 2 } * k_word };

            const auto lent{ lent_in( arena, address, run.m_given ) };

            if ( lent.size( ) != 1 )
                return std::nullopt;

            // pointers are fixed, which makes the question an easy one
            symbolic::replacements_t                             pointers{ };
            std::unordered_map< symbolic::id_t, symbolic::id_t > memo{ };

            for ( const auto& [ name, at ] : run.m_given.m_pointers )
                pointers.emplace( name, arena.constant( at, k_word ) );

            const auto into{ arena.binary(
                symbolic::e_kind::sub, arena.substitute( address, pointers, memo ),
                arena.constant( lent.begin( )->first, k_word ) ) };
            const auto is_inside{ arena.compare( symbolic::e_kind::cmp_ult, into, arena.constant( k_room, k_word ) ) };
            const auto found{ conditions.solve( { is_inside }, run.m_values ) };

            if ( !found || !*found )
                return std::nullopt;

            return with_values( arena, image, run, **found );
        }

    } // namespace

    std::expected< void, std::string > lend(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const std::string&          name,
        const bool                  to_code,
        scenario_t&                 given ) {
        const auto one{ [ & ]( const std::size_t k ) {
            return to_code ? emulation::lent_function( k ).value( )
                           : c_emulator::k_scratch.value( ) + k * c_emulator::k_scratch_stride + k_into_page;
        } };
        const auto is_taken{ [ & ]( const std::size_t k ) {
            return std::ranges::contains( given.m_pointers | std::views::values, one( k ) )
                || ( !to_code && k != 0 && given.m_joined[ k - 1 ] );
        } };
        const auto all{ std::views::iota(
            0UZ,
            to_code ? std::size_t{ emulation::k_max_lent_functions } : std::size_t{ c_emulator::k_scratch_pages } ) };
        const auto free{ std::ranges::find_if_not( all, is_taken ) };

        if ( free == all.end( ) )
            return std::unexpected( std::string{ k_no_more_memory } );

        const auto at{ one( *free ) };

        place( arena, image, run, name, at, given );

        given.m_pointers.insert_or_assign( name, at );

        return { };
    }

    std::expected< scenario_t, std::string > follow(
        symbolic::c_arena&          arena,
        c_call_conditions&          conditions,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const emulation::fault_t&   fault,
        const symbolic::id_t        address,
        const run_again_t&          again ) {
        auto       out{ run.m_given };
        const auto to_code{ fault.m_kind == emulation::e_fault::unmapped_fetch };
        const auto done{ [ &out ]( ) { return std::move( out ); } };

        if ( !unmapped( fault ) )
            return std::unexpected( std::string{ } );

        if ( is_past_lent( fault.m_address ) )
            return widen( arena, image, run, fault.m_address, out ).transform( done );

        // of several only one is a pointer, and lending memory for the last one did not help
        if ( const auto lent{ lent_in( arena, address, out ) }; !to_code && lent.size( ) > 1 ) {
            const auto& index{ lent.rbegin( )->second };

            out.m_pointers.erase( index );

            place( arena, image, run, index, 1, out ); // a loop goes on by it

            return out;
        }

        const auto words{ to_code ? std::vector< std::string >{ } : inputs_in( arena, address, run, false ) };

        if ( words.size( ) == 1 )
            return lend( arena, image, run, words.front( ), to_code, out ).transform( done );

        if ( const auto pointer{ pointer_behind( arena, image, run, fault.m_address, again ) } )
            return lend( arena, image, run, *pointer, to_code, out ).transform( done );

        // of several, the one a called function returned is the pointer: lengths come from memory more often
        const auto called{
            std::ranges::find_if( words, []( const std::string& name ) { return name.starts_with( "call" ); } ) };
        const auto pointer{ called != words.end( ) || words.empty( ) ? called : words.begin( ) };
        auto       is_other{ false };

        // the others are indices, into this memory or into a table of the program
        for ( const auto& name : to_code ? words : inputs_in( arena, address, run, true ) )
            if ( pointer == words.end( ) || name != *pointer ) {
                is_other = is_other || run.m_values.at( name ) != 0;
                place( arena, image, run, name, 0, out );
            }

        if ( pointer != words.end( ) )
            return lend( arena, image, run, *pointer, to_code, out ).transform( done );

        if ( is_other )
            return out;

        if ( auto inside{ to_code ? std::nullopt : pointers_inside( arena, conditions, image, run, address ) } )
            return *std::move( inside );

        return std::unexpected( std::string{ } );
    }

    std::optional< scenario_t > without_pointers(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const symbolic::id_t        address ) {
        const auto words{ inputs_in( arena, address, run, false ) };

        if ( words.empty( ) )
            return std::nullopt;

        auto out{ run.m_given };

        for ( const auto& name : words )
            place( arena, image, run, name, 0, out );

        return out;
    }

    void keep_followed( scenario_t& given, const recorded_run_t& run ) {
        std::erase_if( given.m_pointers, [ & ]( const auto& pointer ) {
            const auto& [ name, value ]{ pointer };
            const auto here{ run.m_values.find( name ) };

            if ( here == run.m_values.end( ) )
                return true;

            return is_lent_code( value ) ? here->second != value : page_of( here->second ) != page_of( value );
        } );
    }

} // namespace devmp::devirt::recovery
