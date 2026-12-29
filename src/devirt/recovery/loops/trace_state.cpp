#include "trace_state.hpp"

#include <algorithm>
#include <format>
#include <iterator>
#include <limits>
#include <ranges>
#include <unordered_set>
#include <utility>

#include "arch/registers.hpp"

namespace devmp::devirt::recovery {

    using model::state_var_t;
    using symbolic::k_none;

    std::string register_label( const std::uint8_t reg ) {
        if ( reg < model::k_xmm_base )
            return arch::k_gpr_names[ reg ];

        const auto half{ reg - model::k_xmm_base };

        return std::format( "xmm{}{}", half / 2, half % 2 == 0 ? "lo" : "hi" );
    }

    std::string cell_label( const cell_t& cell, const binary::c_address rsp ) {
        constexpr std::int64_t k_near{ 0x10000 };

        const auto offset{ static_cast< std::int64_t >( cell.m_address - rsp ) };
        const auto width{ cell.m_size != 8 ? std::format( ":{}", cell.m_size * 8 ) : std::string{ } };

        if ( offset <= -k_near || offset >= k_near )
            return std::format( "[{:#x}]{}", cell.m_address, width );

        return std::format( "[rsp{}{:#x}]{}", offset < 0 ? '-' : '+', offset < 0 ? -offset : offset, width );
    }

    std::string component_label( const state_var_t& s, const binary::c_address rsp ) {
        return s.m_is_register ? register_label( s.m_register ) : cell_label( s.cell( ), rsp );
    }

    c_memory_history::c_memory_history(
        const std::span< const emulation::access_t > accesses, const std::span< const cell_t > cells ) {
        for ( const auto& cell : cells )
            for ( const auto at : binary::bytes_of( cell ) )
                m_bytes.try_emplace( at );

        for ( const auto& a : accesses ) {
            if ( !a.has_value( ) )
                continue;

            for ( const auto at : binary::bytes_at( a.m_address, a.m_size ) ) {
                const auto found{ m_bytes.find( at ) };

                if ( found == m_bytes.end( ) )
                    continue;

                auto& byte{ found->second };

                if ( a.m_write )
                    byte.m_writes.push_back( { a.m_step, a.byte_at( at ) } );
                else if ( byte.m_writes.empty( ) && !byte.m_first )
                    byte.m_first = a.byte_at( at );
            }
        }
    }

    std::optional< std::uint8_t > c_memory_history::byte_at(
        const binary::c_address address, const std::size_t step ) const {
        const auto found{ m_bytes.find( address ) };

        if ( found == m_bytes.end( ) )
            return std::nullopt;

        const auto& [ first, writes ]{ found->second };
        const auto later{ std::ranges::lower_bound( writes, step, { }, &write_t::m_step ) };

        return later != writes.begin( ) ? std::optional{ std::prev( later )->m_value } : first;
    }

    std::optional< std::uint64_t > c_memory_history::value_at( const cell_t& cell, const std::size_t step ) const {
        std::uint64_t out{ };

        for ( std::uint8_t i{ }; i < cell.m_size; ++i ) {
            const auto byte{ byte_at( cell.m_address + i, step ) };

            if ( !byte )
                return std::nullopt;

            out |= std::uint64_t{ *byte } << ( i * 8U );
        }

        return out;
    }

    void add_read_first(
        const std::span< const emulation::access_t > accesses,
        const std::size_t                            first,
        const std::size_t                            last,
        std::vector< cell_t >&                       out ) {
        std::unordered_set< binary::c_address > written{ };

        for ( auto a{ std::ranges::lower_bound( accesses, first, { }, &emulation::access_t::m_step ) };
              a != accesses.end( ) && a->m_step < last; ++a ) {
            const auto bytes{ binary::bytes_at( a->m_address, a->m_size ) };

            if ( a->m_write )
                written.insert_range( bytes );
            else if ( a->has_value( )
                      && !std::ranges::all_of( bytes, [ & ]( const auto at ) { return written.contains( at ); } ) )
                out.push_back( { a->m_address, a->m_size } );
        }
    }

    std::vector< cell_t > joined_cells( std::vector< cell_t > reads ) {
        std::ranges::sort( reads );

        std::vector< cell_t > out{ };

        for ( auto next{ reads.begin( ) }; next != reads.end( ); ) {
            const auto begin{ next->m_address };
            auto       end{ begin + next->m_size };

            for ( ++next; next != reads.end( ) && next->m_address < end; ++next )
                end = std::max( end, next->m_address + next->m_size );

            const auto size{ static_cast< std::uint64_t >( end - begin ) };

            if ( size == 1 || size == 2 || size == 4 || size == 8 )
                out.push_back( { begin, static_cast< std::uint8_t >( size ) } );
            else
                for ( const auto at : binary::bytes_at( begin, size ) )
                    out.push_back( { at, 1 } );
        }

        return out;
    }

    symbolic::id_t value_after(
        symbolic::c_arena&                   arena,
        const replay::pinned_result_t&       result,
        const state_var_t&                   s,
        const std::optional< std::uint64_t > recorded ) {
        if ( s.is_xmm( ) )
            return result.m_xmm[ s.m_register - model::k_xmm_base ];

        if ( s.m_is_register )
            return result.m_gpr[ s.m_register ];

        const auto stored{ result.m_cells.load( arena, s.m_address, s.m_size, recorded ) };

        return stored == k_none && recorded ? arena.constant( *recorded, s.m_size ) : stored;
    }

    std::optional< arch::x64::byte_cell_t > state_byte(
        symbolic::c_arena& arena, const std::span< const state_var_t > vars, const binary::c_address address ) {
        const auto s{ std::ranges::find_if( vars, [ address ]( const state_var_t& v ) {
            return !v.m_is_register && v.cell( ).has( address );
        } ) };

        if ( s == vars.end( ) )
            return std::nullopt;

        return arch::x64::byte_cell_t{ s->m_constant ? arena.constant( s->m_value, s->m_size )
                                                     : arena.symbol( s->m_name, s->m_size ),
                                       static_cast< std::uint8_t >( address - s->m_address ) };
    }

    std::optional< arch::x64::byte_cell_t > overlay_byte(
        const symbolic::c_arena& arena, const overlay_t& overlay, const binary::c_address address ) {
        constexpr std::uint8_t k_max_width{ 8 };

        for ( std::uint8_t back{ }; back < k_max_width && back <= address.value( ); ++back )
            if ( const auto found{ overlay.find( address - back ) };
                 found != overlay.end( ) && back < arena.at( found->second ).m_width )
                return arch::x64::byte_cell_t{ found->second, back };

        return std::nullopt;
    }

    std::vector< std::uint64_t > final_values(
        const emulation::call_result_t& run,
        const std::span< const cell_t > outputs,
        const symbolic::bindings_t&     bind,
        const overlay_t* const          overlay,
        const symbolic::c_arena&        arena ) {
        const c_memory_history history{ run.m_accesses, outputs };

        const auto given{ [ & ]( const binary::c_address at ) -> std::optional< std::uint8_t > {
            const auto byte{ overlay != nullptr ? overlay_byte( arena, *overlay, at ) : std::nullopt };

            if ( !byte || arena.at( byte->m_source ).m_kind != symbolic::e_kind::symbol )
                return std::nullopt;

            const auto value{ bind.find( arena.at( byte->m_source ).m_symbol ) };

            if ( value == bind.end( ) )
                return std::nullopt;

            return static_cast< std::uint8_t >( value->second >> ( byte->m_byte * 8U ) );
        } };

        std::vector< std::uint64_t > out{ };

        for ( const auto& cell : outputs ) {
            std::uint64_t value{ };

            for ( std::uint8_t i{ }; i < cell.m_size; ++i ) {
                const auto at{ cell.m_address + i };
                const auto byte{ history.byte_at( at, std::numeric_limits< std::size_t >::max( ) ).or_else( [ & ] {
                    return given( at );
                } ) };

                value |= std::uint64_t{ byte.value_or( 0 ) } << ( i * 8U );
            }

            out.push_back( value );
        }

        return out;
    }

} // namespace devmp::devirt::recovery
