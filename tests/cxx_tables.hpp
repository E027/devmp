#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <ranges>
#include <utility>
#include <vector>

#include "built_image.hpp"

namespace devmp::tests {

    inline constexpr std::uint32_t k_no_state{ 0xFFFF'FFFF };

    /// @brief a handler, as the third version of the tables has it
    struct caught_t {
        std::uint32_t m_how{ };
        std::uint32_t m_type{ };
        std::uint32_t m_object{ };
        std::uint32_t m_code{ };
        std::uint32_t m_frame{ };

        std::vector< std::uint32_t > m_places{ };   ///< where the function goes on, only in the fourth version
        bool                         m_in_image{ }; ///< they are not counted from its first byte
    };

    /// @brief a try block: its states, m_low to m_high, and those of its handlers, up to m_last
    struct tried_block_t {
        std::uint32_t           m_low{ };
        std::uint32_t           m_high{ };
        std::uint32_t           m_last{ };
        std::vector< caught_t > m_catches{ };
    };

    struct cxx_tables_t {
        std::vector< std::pair< std::uint32_t, std::uint32_t > > m_states{ }; ///< the next one, and the destructor
        std::vector< std::pair< std::uint32_t, std::uint32_t > > m_places{ }; ///< from where on, which state
        std::vector< tried_block_t >                             m_tries{ };  ///< an inner one first
        std::uint32_t                                            m_allowed{ };
        std::uint32_t                                            m_flags{ 1 };
        std::uint32_t                                            m_magic{ 0x1993'0522 };
    };

    /// @brief @p tables at @p at of @p out, which is where @p base is counted from
    /// @return where they end
    inline std::size_t put_tables(
        bytes_t& out, const std::size_t at, const cxx_tables_t& tables, const std::uint32_t base = 0 ) {
        constexpr std::size_t k_info{ 40 };

        const auto states{ at + k_info };
        const auto places{ states + tables.m_states.size( ) * sizeof( tables.m_states.front( ) ) };
        const auto tries{ places + tables.m_places.size( ) * sizeof( tables.m_places.front( ) ) };
        const auto rva{
            [ base ]( const std::size_t offset ) { return base + static_cast< std::uint32_t >( offset ); } };

        std::uint32_t field{ };

        for ( const auto value : { tables.m_magic, static_cast< std::uint32_t >( tables.m_states.size( ) ),
                                   rva( states ), static_cast< std::uint32_t >( tables.m_tries.size( ) ), rva( tries ),
                                   static_cast< std::uint32_t >( tables.m_places.size( ) ), rva( places ),
                                   std::uint32_t{ 0xFFFF'FFFE }, tables.m_allowed, tables.m_flags } )
            put( out, at + sizeof( value ) * field++, value );

        auto end{ states };

        for ( const auto* const table : { &tables.m_states, &tables.m_places } )
            for ( const auto& [ first, second ] : *table ) {
                put( out, end, first );
                put( out, end + sizeof( first ), second );

                end += sizeof( first ) + sizeof( second );
            }

        constexpr std::size_t k_tried{ 20 };

        const auto put_all{ [ &out ]( std::size_t to, const std::initializer_list< std::uint32_t > values ) {
            for ( const auto value : values ) {
                put( out, to, value );

                to += sizeof( value );
            }

            return to;
        } };

        auto catches{ tries + tables.m_tries.size( ) * k_tried };

        for ( const auto& t : tables.m_tries ) {
            end = put_all(
                end,
                { t.m_low, t.m_high, t.m_last, static_cast< std::uint32_t >( t.m_catches.size( ) ), rva( catches ) } );

            for ( const auto& by : t.m_catches )
                catches = put_all( catches, { by.m_how, by.m_type, by.m_object, by.m_code, by.m_frame } );
        }

        return catches;
    }

    /// @brief a number of the fourth version: as many low bits of the first byte are set as bytes follow it
    [[nodiscard]] inline bytes_t packed_number( const std::uint32_t value ) {
        constexpr std::uint32_t k_bits_of_byte{ 7 };
        constexpr std::uint32_t k_longest{ 4 };

        bytes_t out( 1 + sizeof( value ) );

        for ( std::uint32_t more{ }; more < k_longest; ++more )
            if ( value >> ( k_bits_of_byte * ( more + 1 ) ) == 0 ) {
                put( out, 0, ( value << ( more + 1 ) ) | ( ( 1U << more ) - 1U ) );

                out.resize( more + 1 );

                return out;
            }

        out.front( ) = ( 1U << k_longest ) - 1U;

        put( out, 1, value );

        return out;
    }

    /// @brief the first byte of @p by in the fourth version. it says which fields follow, and in which form
    [[nodiscard]] inline std::uint8_t packed_head( const auto& by ) {
        constexpr std::size_t k_all_told{ 0x07 };
        constexpr std::size_t k_in_image{ 0x08 };

        return static_cast< std::uint8_t >(
            k_all_told | ( by.m_in_image ? k_in_image : 0 ) | ( by.m_places.size( ) << 4U ) );
    }

    /// @brief the first byte of the tables in the fourth version, for @p flags of the third. they have states and try
    ///        blocks
    [[nodiscard]] inline std::uint8_t packed_flags( const std::uint32_t flags ) {
        constexpr std::uint32_t k_has_both{ 0x18 };

        const auto thrown_alone{ ( flags & 1U ) != 0 ? 0x20U : 0U };
        const auto nothing_out{ ( flags & 4U ) != 0 ? 0x40U : 0U };

        return static_cast< std::uint8_t >( k_has_both | thrown_alone | nothing_out );
    }

    /// @brief @p tables as the fourth version has them, at @p at of @p out, of the function that begins at @p begin
    /// @return where they end
    inline std::size_t put_packed_tables(
        bytes_t& out, const std::size_t at, const cxx_tables_t& tables, const std::uint32_t begin ) {
        constexpr std::size_t k_header{ 1 + 3 * sizeof( std::uint32_t ) };

        auto end{ at + k_header };

        const auto add{ [ &out, &end ]( const bytes_t& bytes ) {
            std::ranges::copy( bytes, out.begin( ) + static_cast< std::ptrdiff_t >( end ) );

            end += bytes.size( );
        } };

        const auto number{
            [ &add ]( const std::size_t value ) { add( packed_number( static_cast< std::uint32_t >( value ) ) ); } };

        const auto whole{ [ &add ]( const std::size_t value ) {
            bytes_t bytes( sizeof( std::uint32_t ) );

            put( bytes, 0, static_cast< std::uint32_t >( value ) );
            add( bytes );
        } };

        const auto states{ end };

        number( tables.m_states.size( ) );

        std::vector< std::size_t > begins{ };
        const auto                 first{ end };

        for ( const auto& [ next, code ] : tables.m_states ) {
            constexpr std::size_t k_given_the_frame{ 3 };

            const auto its{ end };
            const auto back{ next < begins.size( ) ? its - begins[ next ] : its - first + 1 };

            number( ( back << 2U ) | ( code != 0 ? k_given_the_frame : 0 ) );

            if ( code != 0 )
                whole( code );

            begins.push_back( its );
        }

        const auto places{ end };

        number( tables.m_places.size( ) );

        for ( auto before{ begin }; const auto& [ place, state ] : tables.m_places ) {
            number( place - before );
            number( state + 1U );

            before = place;
        }

        std::vector< std::size_t > handlers{ };

        for ( const auto& t : tables.m_tries ) {
            handlers.push_back( end );

            number( t.m_catches.size( ) );

            for ( const auto& by : t.m_catches ) {
                add( { packed_head( by ) } );
                number( by.m_how );
                whole( by.m_type );
                number( by.m_object );
                whole( by.m_code );

                for ( const auto place : by.m_places )
                    if ( by.m_in_image )
                        whole( place );
                    else
                        number( place - begin );
            }
        }

        const auto tries{ end };

        number( tables.m_tries.size( ) );

        for ( const auto& [ t, its ] : std::views::zip( tables.m_tries, handlers ) ) {
            for ( const auto state : { t.m_low, t.m_high, t.m_last } )
                number( state );

            whole( its );
        }

        put( out, at, packed_flags( tables.m_flags ) );

        for ( std::size_t field{ at + 1 }; const auto table : { states, tries, places } ) {
            put( out, field, static_cast< std::uint32_t >( table ) );

            field += sizeof( std::uint32_t );
        }

        return end;
    }

} // namespace devmp::tests
