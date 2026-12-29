#include "calls.hpp"

#include <algorithm>
#include <random>
#include <ranges>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "emulation/call_spec.hpp"

namespace devmp::devirt::function {

    namespace {

        using emulation::c_emulator;

        /// @brief replaces every word of @p page that @p moved changes. a pointer may begin at any byte, so after a
        ///        word that stays the same the next byte is tried
        void for_each_pointer( const std::span< std::uint8_t > page, const auto& moved ) {
            for ( std::size_t at{ }; const auto value{ binary::read< std::uint64_t >( page, at ) }; ) {
                const auto now{ moved( *value ) };

                at += now != *value && binary::write( page, at, now ) ? sizeof( now ) : 1;
            }
        }

        /// how far e_points::moved shifts an object in its page
        constexpr std::uint64_t k_moved{ 0x5C0 };

        /// @brief the value of the pointer to @p o for the choice @p points, with the page at @p base. @p first is the
        ///        first object
        [[nodiscard]] std::uint64_t pointer_to(
            const object_t& o, const e_points points, const object_t& first, const binary::c_address base ) {
            constexpr std::uint64_t k_nowhere{ 0x6B6B'0000'0000 };
            constexpr std::uint64_t k_beside{ 4 };

            const auto at{ [ base ]( const object_t& one ) {
                return ( base + c_emulator::scratch_offset( one.m_address ) ).value( );
            } };

            switch ( o.m_null ? e_points::null : points ) {
                case e_points::page:     break;
                case e_points::null:     return 0;
                case e_points::nowhere:  return k_nowhere;
                case e_points::first:    return at( first );
                case e_points::beside:   return at( first ) + k_beside;
                case e_points::moved:    return at( o ) + k_moved;
                case e_points::variable: break; // done by call_with
            }

            return at( o );
        }

    } // namespace

    std::vector< emulation::image_patch_t > patches_of( const data_t& data ) {
        std::vector< emulation::image_patch_t > out{ };

        out.reserve( data.size( ) );

        for ( const auto& [ address, value ] : data )
            out.push_back( { address, { &value, 1 } } );

        return out;
    }

    arguments_t arguments_of( const arch::register_arguments_t< std::uint64_t >& registers, const std::uint64_t seed ) {
        arguments_t     out{ };
        std::mt19937_64 random{ seed };

        for ( auto& a : std::ranges::subrange( std::ranges::copy( registers, out.begin( ) ).out, out.end( ) ) ) {
            const auto x{ random( ) };

            switch ( x % 3 ) {
                case 0:  a = x >> 60U; break;
                case 1:  a = x >> 32U; break;
                default: a = x ^ ( x << 7U ); break;
            }
        }

        return out;
    }

    bool on_stack( const model::memory_input_t& m ) noexcept {
        return c_emulator::is_stack_argument( m.m_address );
    }

    std::size_t argument_index( const model::memory_input_t& m ) noexcept {
        return c_emulator::stack_argument( m.m_address );
    }

    std::vector< model::memory_input_t > globals_of( const analysis_t& e ) {
        return e.m_options.m_memory_inputs
             | std::views::filter(
                   []( const auto& m ) { return !c_emulator::in_scratch( m.m_address ) && !on_stack( m ); } )
             | std::ranges::to< std::vector >( );
    }

    data_t variables_of(
        const emulation::c_program&                    image,
        const std::span< const model::memory_input_t > globals,
        const std::span< const std::uint64_t >         values ) {
        data_t out{ };

        for ( const auto& [ g, value ] : std::views::zip( globals, values ) )
            for ( std::uint8_t b{ }; b < g.m_size; ++b ) {
                const auto now{ static_cast< std::uint8_t >( value >> ( 8 * b ) ) };

                if ( image.read_number( g.m_address + b, 1 ) != now )
                    out.emplace_back( g.m_address + b, now );
            }

        std::ranges::sort( out );

        return out;
    }

    std::size_t first_pointer( const analysis_t& e ) {
        return static_cast< std::size_t >(
            std::ranges::find( e.m_objects, false, &object_t::m_null ) - e.m_objects.begin( ) );
    }

    bool input_t::overlaps( ) const {
        return std::ranges::contains( m_points, e_points::first )
            || std::ranges::contains( m_points, e_points::beside );
    }

    bool input_t::into_variables( ) const {
        return std::ranges::contains( m_points, e_points::variable );
    }

    std::vector< input_t > traced_inputs( const analysis_t& e ) {
        std::vector< input_t > out{ };

        if ( !e.m_model )
            return out;

        const auto& registers{ e.m_options.m_inputs };
        const auto& cells{ e.m_options.m_memory_inputs };

        auto all{ e.m_search.m_traced };

        all.append_range( e.m_search.m_merged );

        for ( const auto& values : all ) {
            if ( values.size( ) != registers.size( ) + cells.size( ) )
                continue;

            arch::register_arguments_t< std::uint64_t > first{ };

            std::ranges::copy_n( e.m_arguments.begin( ), first.size( ), first.begin( ) );

            const auto junk{ out.size( ) + 1 };
            input_t    in{ arguments_of( first, junk ), e.m_scratch, { }, junk };

            for ( const auto& [ name, value ] : std::views::zip( registers, values ) )
                if ( const auto a{ arch::k_win64.argument_in( name ) } )
                    in.m_arguments[ *a ] = value;

            for ( const auto& [ cell, value ] :
                  std::views::zip( cells, values | std::views::drop( registers.size( ) ) ) )
                if ( c_emulator::in_scratch( cell.m_address ) )
                    put_at( in.m_page, cell.m_address, value, cell.m_size );
                else if ( !on_stack( cell ) )
                    in.m_globals.push_back( value & symbolic::width_mask( cell.m_size ) );
                else if ( argument_index( cell ) < in.m_arguments.size( ) )
                    in.m_arguments[ argument_index( cell ) ] = value;

            out.push_back( std::move( in ) );
        }

        return out;
    }

    placed_t call_with(
        const analysis_t& e, const input_t& input, const binary::c_address base, const std::uint64_t image_moved ) {
        constexpr auto k_page{ c_emulator::k_scratch_size };
        placed_t       out{ input.m_arguments, moved_to( input.m_page, base ) };
        const auto     first{ first_pointer( e ) };

        for ( auto& a : out.m_arguments )
            a = moved_to( a, base );

        for ( std::size_t k{ }; k < e.m_objects.size( ); ++k ) {
            const auto& o{ e.m_objects[ k ] };
            const auto  points{ input.usual( ) ? e_points::page : input.m_points[ k ] };
            const auto  value{
                points == e_points::variable
                    ? ( globals_of( e )[ input.m_variable ].m_address + image_moved ).value( )
                    : pointer_to( o, points, first < e.m_objects.size( ) ? e.m_objects[ first ] : o, base ) };

            if ( o.m_cell )
                put_at( out.m_page, *o.m_cell, value );
            else if ( o.m_argument < out.m_arguments.size( ) )
                out.m_arguments[ o.m_argument ] = value;
        }

        // the pointers are set, now the objects have to move to where they point
        for ( std::size_t k{ }; k < input.m_points.size( ); ++k )
            if ( input.m_points[ k ] == e_points::moved ) {
                const auto begin{ c_emulator::scratch_offset( e.m_objects[ k ].m_address ) / k_page * k_page };
                const auto object{ std::span{ out.m_page }.subspan( begin, k_page ) };

                std::ranges::rotate( object, object.end( ) - k_moved );
            }

        return out;
    }

    std::uint64_t moved_to( const std::uint64_t value, const binary::c_address there ) noexcept {
        const binary::c_address at{ value };

        return c_emulator::in_scratch( at ) ? ( there + c_emulator::scratch_offset( at ) ).value( ) : value;
    }

    std::vector< std::uint8_t > moved_to( std::vector< std::uint8_t > page, const binary::c_address there ) {
        for_each_pointer( page, [ there ]( const std::uint64_t value ) { return moved_to( value, there ); } );

        return page;
    }

    std::uint64_t in_emulator( const std::uint64_t value, const binary::c_address here ) noexcept {
        const binary::c_address at{ value };

        if ( at - here < c_emulator::k_max_scratch )
            return ( c_emulator::k_scratch + ( at - here ) ).value( );

        return c_emulator::in_scratch( at ) ? ~value : value;
    }

    void in_emulator( std::vector< std::uint8_t >& page, const binary::c_address here ) {
        for_each_pointer( page, [ here ]( const std::uint64_t value ) { return in_emulator( value, here ); } );
    }

} // namespace devmp::devirt::function
