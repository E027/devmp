#include "heads.hpp"

#include <format>
#include <tuple>

namespace devmp::devirt::replay {

    std::size_t c_heads::part( const std::size_t head, const state_place_t& place ) {
        auto& h{ m_heads[ head ] };
        const auto [ it, added ]{ h.m_index.emplace( place, h.m_parts.size( ) ) };

        if ( added )
            h.m_parts.push_back( { .m_place = place } );

        // an earlier visit did not have it
        if ( added && h.m_met )
            change( );

        return it->second;
    }

    bool c_heads::stays(
        const std::size_t head, const std::size_t part, const symbolic::id_t value, const bool fixed ) {
        auto& h{ m_heads[ head ] };
        auto& p{ h.m_parts[ part ] };

        if ( !h.m_met && fixed )
            p.m_fixed = value;

        if ( p.m_fixed == symbolic::k_none )
            return false;

        if ( fixed && p.m_fixed == value )
            return true;

        p.m_fixed = symbolic::k_none;

        change( );

        return false;
    }

    void c_heads::cover(
        const std::size_t head, const binary::c_address address, const std::uint8_t size, const std::uint8_t held ) {
        struct bytes_t {
            binary::c_address m_at{ };
            std::uint8_t      m_size{ };
            std::uint8_t      m_held{ };
        };

        auto&                  h{ m_heads[ head ] };
        std::vector< bytes_t > look{ { address, size, held } };

        while ( !look.empty( ) ) {
            const auto [ at, wide, all ]{ look.back( ) };

            look.pop_back( );

            const auto whole{ static_cast< std::uint8_t >( ( 1U << wide ) - 1 ) };
            const auto mine{ static_cast< std::uint8_t >( all & whole ) };

            if ( mine == 0 )
                continue;

            const state_place_t place{ .m_kind = state_place_t::e_kind::memory, .m_address = at, .m_size = wide };
            const auto          known{ h.m_index.find( place ) };
            const auto          here{ known != h.m_index.end( ) && !h.m_parts[ known->second ].m_split };
            auto                in_parts{ false };

            // a split part only counts through the smaller ones
            for ( auto p{ h.m_index.lower_bound(
                      { .m_kind = state_place_t::e_kind::memory, .m_address = at, .m_size = 0 } ) };
                  p != h.m_index.end( )
                  && p->first.m_kind == state_place_t::e_kind::memory
                  && p->first.m_address < at + wide;
                  ++p )
                in_parts = in_parts || ( p->first != place && !h.m_parts[ p->second ].m_split );

            if ( mine == whole && ( here || !in_parts ) ) {
                std::ignore = part( head, place );
                continue;
            }

            if ( here ) {
                h.m_parts[ known->second ].m_split = true;

                change( );
            }

            // the lower half first
            const auto half{ static_cast< std::uint8_t >( wide / 2 ) };

            look.push_back( { at + half, half, static_cast< std::uint8_t >( mine >> half ) } );
            look.push_back( { at, half, mine } );
        }
    }

    bool c_heads::is_touched( const std::size_t head, const std::size_t part, const bool touched ) {
        auto& h{ m_heads[ head ] };
        auto& p{ h.m_parts[ part ] };

        if ( touched && !p.m_touched && h.m_met )
            change( );

        return p.m_touched = p.m_touched || touched;
    }

    void c_heads::note_real( const std::size_t head, const std::size_t part, const bool real ) {
        auto& p{ m_heads[ head ].m_parts[ part ] };

        if ( !real ) {
            p.m_left_over = p.m_left_over || !p.m_real;
            return;
        }

        if ( !p.m_real && p.m_left_over )
            change( );

        p.m_real = true;
    }

    std::string state_name(
        const std::size_t visit, const std::size_t head, const std::size_t part, const std::uint8_t size ) {
        return std::format( "v{}h{}s{}_{}", visit, head, part, size );
    }

} // namespace devmp::devirt::replay
