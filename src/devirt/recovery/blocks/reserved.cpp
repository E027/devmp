#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using emulation::c_emulator;
        using model::effect_t;
        using symbolic::c_value;
        using symbolic::id_t;
        using symbolic::k_none;

        using arch::k_word;

    } // namespace

    bool c_static_machine::leaves_all( const binary::c_address function, const std::uint64_t rax ) {
        constexpr std::size_t   k_max_steps{ 1000 };
        constexpr std::uint64_t k_page{ 0x1000 };

        c_static_machine        machine{ m_arena, m_image, nullptr, { } };
        std::vector< effect_t > effects{ };

        auto first{ machine.entered( function ) };

        first.m_gpr[ arch::k_rax ] = m_arena.constant( rax, k_word );

        machine.m_stack_limit = c_emulator::k_entry_rsp.align_down( k_page );
        machine.resume( first, effects );

        for ( std::size_t n{ }; n < k_max_steps && machine.error( ).empty( ) && !machine.returned( ); ++n ) {
            const auto* const dec{ machine.fetch( ) };

            if ( dec == nullptr || machine.undecided( *dec ) )
                return false;

            machine.step( *dec );
        }

        const auto after{ c_emulator::k_entry_rsp + k_word };

        first.m_gpr[ arch::k_rsp ] = m_arena.constant( after.value( ), k_word );

        const auto& written{ machine.m_now.m_stack.cells( ) };

        return machine.error( ).empty( )
            && machine.returned( )
            && effects.empty( )
            && ( rax < k_page || ( !written.empty( ) && written.begin( )->first + rax <= after + k_page ) )
            && std::ranges::all_of(
                   std::views::iota( 0UZ, arch::k_gpr_count ),
                   [ & ]( const std::size_t r ) { return machine.m_gpr[ r ] == first.m_gpr[ r ]; } )
            && machine.m_xmm == first.m_xmm;
    }

    bool c_static_machine::is_stack_probe( const binary::c_address function ) {
        // less than a page, one page, and more than one
        constexpr std::array< std::uint64_t, 4 > k_sizes{ 0x20, 0x1000, 0x1230, 0x5670 };

        const auto [ at, is_new ]{ m_probes.try_emplace( function, false ) };

        if ( is_new )
            at->second = std::ranges::all_of( k_sizes, [ & ]( const std::uint64_t size ) {
                return leaves_all( function, size );
            } );

        return at->second;
    }

    bool c_static_machine::reserve( const id_t target ) {
        const auto function{ number( target ) };
        const auto size{ unless_garbage( m_gpr[ arch::k_rax ] ) };

        if ( !function || size == k_none || number( size ) )
            return false;

        const auto* const s{ section_at( *function, 1 ) };

        if ( s == nullptr || !s->m_code || s->m_protector || !is_stack_probe( binary::c_address{ *function } ) )
            return false;

        const auto back{ number( load_stack( rsp( ), k_word ) ) };

        if ( !back || !vmprotect::is_return_address( m_image, binary::c_address{ *back } ) )
            return false;

        const auto from{ rsp( ) + k_word };

        if ( from + model::k_reserved_reach < c_emulator::k_entry_rsp ) {
            fail( "it takes memory from its stack twice" );
            return true;
        }

        m_now.m_reserve = { size, from };

        m_placed.clear( );

        m_effects->push_back(
            { .m_kind = effect_t::e_kind::reserve, .m_address = size, .m_at = from - model::k_reserved_below } );

        m_flags = any_flags( );
        m_next  = binary::c_address{ *back };

        move_rsp( k_word );

        return true;
    }

    bool c_static_machine::is_in_no_memory( const binary::c_address at ) const noexcept {
        return m_now.m_reserve.m_from != binary::c_address{ }
            && at < m_now.m_reserve.m_from
            && at + model::k_reserved_reach >= m_now.m_reserve.m_from;
    }

    std::optional< std::uint64_t > c_static_machine::always( const id_t e ) const {
        if ( const auto known{ number( e ) } )
            return known;

        // most expressions are not constant, and a few values already show that
        std::set< std::string > names{ };

        m_arena.collect_symbols( e, names );

        constexpr std::array< std::uint64_t, 3 > k_tried{ 0, 0x1234'5678'9ABC'DEF1, ~std::uint64_t{ 0x40 } };

        std::optional< std::uint64_t > first{ };

        for ( const auto tried : k_tried ) {
            std::unordered_map< std::string, std::uint64_t > values{ };

            for ( auto v{ tried }; const auto& name : names )
                values.emplace( name, std::exchange( v, std::rotl( v, 9 ) ) );

            const auto now{ m_arena.evaluate( e, values ) };

            if ( !now || ( first && now != first ) )
                return std::nullopt;

            first = now;
        }

        const auto all{ values_of( e, 1 ) };

        return all && all->size( ) == 1 ? std::optional{ all->front( ) } : std::nullopt;
    }

    id_t c_static_machine::placed( const id_t value ) {
        if ( m_now.m_reserve.m_size == k_none || m_arena.at( value ).m_width != k_word || number( value ) )
            return value;

        const auto [ at, is_new ]{ m_placed.try_emplace( value, value ) };

        if ( is_new ) {
            const auto sum{
                m_demanded.whole( ( c_value{ m_arena, value } + c_value{ m_arena, m_now.m_reserve.m_size } ).id( ) ) };

            if ( const auto from{ always( sum ) }; from && c_emulator::in_stack( binary::c_address{ *from } ) )
                at->second = m_arena.constant( *from - model::k_reserved_below, k_word );
        }

        return at->second;
    }

} // namespace devmp::devirt::recovery::blocks
