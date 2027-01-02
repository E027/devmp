#include "parts.hpp"

#include <algorithm>
#include <array>
#include <iterator>
#include <ranges>
#include <string>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/model/effects.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::recovery::blocks {

    using emulation::c_emulator;
    using symbolic::e_kind;
    using symbolic::id_t;
    using symbolic::k_none;

    namespace {

        [[nodiscard]] bool overlap( const location_t& a, const location_t& b ) {
            if ( a.m_where != b.m_where )
                return false;

            return a.m_where == location_t::e_where::stack ? a.m_at < b.m_at + b.m_size && b.m_at < a.m_at + a.m_size
                                                           : a.m_at == b.m_at;
        }

    } // namespace

    std::array< location_t, 2 > halves_of( const location_t& l ) {
        const auto half{ static_cast< std::uint8_t >( l.m_size / 2 ) };

        return { location_t{ l.m_where, l.m_at, half }, location_t{ l.m_where, l.m_at + half, half } };
    }

    std::optional< std::uint64_t > c_parts::number( const id_t e ) const {
        return m_arena.constant_of( e );
    }

    std::optional< std::uint64_t > c_parts::number_at( const state_t& state, const location_t& l ) {
        return m_arena.constant_of( value_at( state, l ) );
    }

    bool c_parts::is_fixed( const id_t e ) const {
        constexpr std::size_t k_max_seen{ 16 };

        std::vector< id_t > look{ e };

        for ( std::size_t seen{ }; !look.empty( ); ++seen ) {
            if ( seen == k_max_seen )
                return false;

            const auto& n{ m_arena.at( look.back( ) ) };

            look.pop_back( );

            if ( n.m_kind == e_kind::constant )
                continue;
            if ( n.m_kind == e_kind::unknown || ( n.m_kind == e_kind::symbol && !is_of_entry( n.m_symbol ) ) )
                return false;

            for ( const auto o : symbolic::operands( n ) )
                if ( o != k_none )
                    look.push_back( o );
        }

        return true;
    }

    bool c_parts::is_garbage_value( const id_t e ) const {
        const auto& n{ m_arena.at( e ) };

        return n.m_kind == e_kind::symbol && is_garbage( n.m_symbol );
    }

    id_t c_parts::value_at( const state_t& state, const location_t& l ) {
        const auto out{ held_at( state, l ) };

        return out == k_none || is_garbage_value( out ) ? k_none : out;
    }

    id_t c_parts::held_at( const state_t& state, const location_t& l ) {
        const auto at{ static_cast< std::size_t >( l.m_at ) };
        auto       out{ k_none };

        switch ( l.m_where ) {
            case location_t::e_where::gpr:   out = state.m_gpr[ at ]; break;
            case location_t::e_where::xmm:   out = state.m_xmm[ at ]; break;
            case location_t::e_where::upper: out = state.m_upper[ at ]; break;
            case location_t::e_where::x87:   out = state.m_x87[ at ]; break;
            case location_t::e_where::flag:  out = m_machine.flags_in( state ).*k_flags[ at ]; break;
            case location_t::e_where::stack:
                out = read_stack( m_arena, state.m_stack, binary::c_address{ l.m_at }, l.m_size );
                break;
        }

        return out != k_none ? m_demanded.whole( out ) : k_none;
    }

    id_t c_parts::held_or_garbage( const state_t& state, const location_t& l ) {
        const auto out{ held_at( state, l ) };

        return out != k_none ? out : m_machine.garbage( l.m_size );
    }

    std::vector< part_t > c_parts::parts_of( const state_t& state ) {
        std::vector< part_t > out{ };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            add_part( out, { location_t::e_where::gpr, r, k_word }, state );

        for ( std::size_t x{ }; x < state.m_xmm.size( ); ++x )
            add_part( out, { location_t::e_where::xmm, x, k_word }, state );

        for ( std::size_t x{ }; x < state.m_upper.size( ); ++x )
            add_part( out, { location_t::e_where::upper, x, k_word }, state );

        for ( std::size_t x{ }; x < state.m_x87.size( ); ++x )
            add_part( out, { location_t::e_where::x87, x, k_word }, state );

        for ( std::size_t f{ }; f < k_flags.size( ); ++f )
            add_part( out, { location_t::e_where::flag, f, 1 }, state );

        const auto&             cells{ state.m_stack.cells( ) };
        const binary::c_address top{ m_arena.at( state.m_gpr[ arch::k_rsp ] ).m_value };

        for ( auto c{ cells.lower_bound( top ) }; c != cells.end( ); ) {
            const auto word{ c->first.align_down( k_word ) };

            add_word( out, word, state );

            c = cells.lower_bound( word + k_word );
        }

        return out;
    }

    id_t c_parts::above( const id_t v, const std::uint8_t bytes ) {
        return m_arena.binary( e_kind::shr, v, m_arena.constant( std::uint64_t{ 8 } * bytes, k_word ) );
    }

    std::uint8_t c_parts::bytes_in( const id_t v, const state_t& state ) {
        if ( v == k_none )
            return k_word;

        const auto width{ m_arena.at( v ).m_width };
        const auto is_symbol{ m_arena.at( v ).m_kind == e_kind::symbol };
        const auto may_be_set{ m_bits.of( v ).maybe_ones( ) };

        for ( std::uint8_t bytes{ 1 }; bytes < width; bytes *= 2 ) {
            if ( may_be_set >> ( 8U * bytes ) == 0 )
                return bytes;

            if ( !is_symbol )
                continue;

            // this may be known from an earlier join
            const auto known{ state.m_known.find( above( v, bytes ) ) };

            if ( known != state.m_known.end( ) && known->second == 0 )
                return bytes;
        }

        return width;
    }

    void c_parts::add_part( std::vector< part_t >& out, const location_t& l, const state_t& state ) {
        const auto v{ value_at( state, l ) };

        if ( v == k_none )
            return;

        part_t part{ .m_location = l,
                     .m_value    = is_fixed( v ) ? v : k_none,
                     .m_foreign  = is_foreign( v, state ),
                     .m_saved    = m_machine.is_saved( v, state.m_saved ),
                     .m_taken    = is_taken( v, state ),
                     .m_bytes    = bytes_in( v, state ) };

        std::ignore = point( part, v, state );

        out.push_back( part );
    }

    void c_parts::add_word( std::vector< part_t >& out, const binary::c_address word, const state_t& state ) {
        const auto&               cells{ state.m_stack.cells( ) };
        std::vector< location_t > left{ { location_t::e_where::stack, word.value( ), k_word } };

        while ( !left.empty( ) ) {
            const auto              l{ left.back( ) };
            const binary::c_address at{ l.m_at };
            const auto held{ std::distance( cells.lower_bound( at ), cells.lower_bound( at + l.m_size ) ) };

            left.pop_back( );

            if ( held == l.m_size && !m_halved.contains( l ) && is_one( l, state ) ) {
                add_part( out, l, state );
            }
            else if ( held != 0 && l.m_size > 1 ) {
                left.append_range( halves_of( l ) );
            }
        }
    }

    bool c_parts::is_one( const location_t& l, const state_t& state ) {
        const auto&             cells{ state.m_stack.cells( ) };
        const binary::c_address at{ l.m_at };
        const auto              from{ cells.lower_bound( at ) };
        const auto              to{ cells.lower_bound( at + l.m_size ) };

        if ( std::all_of( from, to, [ one = from->second.m_source ]( const auto& c ) {
                 return c.second.m_source == one;
             } ) )
            return true;

        const auto v{ value_at( state, l ) };

        return v != k_none && !number( v ) && is_fixed( v );
    }

    bool c_parts::is_in_memory( const block_t& block, const location_t& l ) {
        const binary::c_address at{ l.m_at };

        return l.m_where == location_t::e_where::stack
            && block.m_place.m_shared.has( at )
            && !is_kept_for( block.m_place.m_handling, at );
    }

    bool c_parts::is_held_in_part( const state_t& state, const location_t& l ) {
        const auto&             cells{ state.m_stack.cells( ) };
        const binary::c_address at{ l.m_at };

        return l.m_where == location_t::e_where::stack && cells.lower_bound( at ) != cells.lower_bound( at + l.m_size );
    }

    bool c_parts::point( part_t& p, const id_t v, const state_t& state ) {
        constexpr std::size_t k_max_lowered{ 4 };

        if ( p.m_location.m_size != k_word )
            return false;

        const auto to{ m_machine.lowest_place( v, state ) };

        if ( !to )
            return false;

        const auto was{ p.m_points_to };
        const auto in_arguments{ to->m_in_arguments || ( was && was->m_in_arguments ) };

        if ( was && was->m_at <= to->m_at ) {
            p.m_points_to->m_in_arguments = in_arguments;

            return in_arguments != was->m_in_arguments;
        }

        const auto is_counted_down{ was && ++p.m_lowered > k_max_lowered };
        const auto frame{ m_machine.frame_in( state ) };

        // a pointer that goes down in the frame does not leave it
        if ( !is_counted_down )
            p.m_points_to = *to;
        else if ( frame != binary::c_address{ } && to->m_at >= frame )
            p.m_points_to = { .m_at = frame, .m_in_frame = true };
        else
            p.m_points_to = lowest_place_t{ };

        p.m_points_to->m_in_arguments = in_arguments;

        return true;
    }

    bool c_parts::is_foreign( const id_t v, const state_t& state ) const {
        return !is_garbage_value( v ) && m_machine.is_foreign( v, state.m_foreign );
    }

    bool c_parts::is_taken( const id_t v, const state_t& state ) {
        const auto size{ state.m_reserve.m_size };

        return v != k_none && size != k_none && v == m_demanded.whole( size );
    }

    bool c_parts::know_less( part_t& p, const id_t v, const state_t& state ) {
        const auto bytes{ std::max( p.m_bytes, bytes_in( v, state ) ) };

        auto out{ std::exchange( p.m_bytes, bytes ) != bytes };

        if ( v == k_none )
            return out;

        out = point( p, v, state ) || out;

        if ( p.m_foreign && !is_garbage_value( v ) && !is_foreign( v, state ) ) {
            p.m_foreign = false;

            out = true;
        }

        if ( p.m_saved && !m_machine.is_saved( v, state.m_saved ) ) {
            p.m_saved = false;

            out = true;
        }

        return out;
    }

    std::optional< e_news > c_parts::absorb_part( block_t& block, const std::size_t k, const state_t& state ) {
        if ( block.m_parts[ k ].m_dropped )
            return std::nullopt;

        const auto l{ block.m_parts[ k ].m_location };
        const auto v{ held_at( state, l ) };

        if ( v == k_none && ( is_in_memory( block, l ) || is_held_in_part( state, l ) ) ) {
            block.m_parts[ k ].m_dropped = true;

            if ( !is_in_memory( block, l ) )
                for ( const auto& half : halves_of( l ) )
                    block.m_parts.push_back( { .m_location = half } );

            return e_news::values;
        }

        auto& p{ block.m_parts[ k ] };

        const auto is_less{ know_less( p, v, state ) };
        const auto is_size_lost{ p.m_taken && !is_taken( v, state ) };

        if ( is_size_lost )
            p.m_taken = false;

        // it is a variable too if one path has a value and another one has garbage. the code that reads it was not
        // reached from there
        if ( p.m_value != k_none && p.m_value != v ) {
            p.m_value = k_none;

            return e_news::values;
        }

        // nothing else is looked at as long as the value is known
        return is_size_lost || ( is_less && p.m_value == k_none ) ? std::optional{ e_news::facts } : std::nullopt;
    }

    std::optional< e_news > c_parts::absorb( block_t& block, const state_t& state ) {
        std::optional< e_news > out{ };

        if ( auto& pointers{ block.m_stack_pointers }; !pointers )
            pointers = state.m_stack_pointers;
        else if ( pointers->meet( state.m_stack_pointers ) )
            out = e_news::facts;

        // halves of a word are appended and come up later in this loop
        for ( std::size_t k{ }; k < block.m_parts.size( ); ++k )
            out = std::max( out, absorb_part( block, k, state ) );

        return add_parts( block, state ) ? e_news::values : out;
    }

    bool c_parts::add_parts( block_t& block, const state_t& state ) {
        const auto size{ block.m_parts.size( ) };

        // the shared part is in memory, on the other paths as well
        auto left{ parts_of( state )
                   | std::views::filter( [ & ]( const part_t& p ) { return !is_in_memory( block, p.m_location ); } )
                   | std::ranges::to< std::vector >( ) };

        while ( !left.empty( ) ) {
            auto p{ left.back( ) };

            left.pop_back( );

            const auto& l{ p.m_location };
            const auto  known{ std::ranges::find_if( block.m_parts, [ &l ]( const part_t& other ) {
                return !other.m_dropped && overlap( other.m_location, l );
            } ) };

            if ( known == block.m_parts.end( ) ) {
                p.m_value = k_none;
                p.m_bytes = k_word;
                p.m_taken = false;

                block.m_parts.push_back( p );
            }
            else if ( known->m_location.m_size < l.m_size ) {
                for ( const auto& half : halves_of( l ) )
                    left.push_back( { .m_location = half } );
            }
        }

        return block.m_parts.size( ) != size;
    }

    state_t c_parts::entry_of( const block_t& block, const state_t& like ) {
        const auto& at{ block.m_place };

        state_t s{ };

        s.m_rip            = at.m_rip;
        s.m_bytecode       = at.m_bytecode;
        s.m_calls          = at.m_calls;
        s.m_shared         = at.m_shared;
        s.m_reserve.m_from = at.m_taken_from;
        s.m_handling       = at.m_handling;
        s.m_stack_pointers = block.m_stack_pointers.value_or( like.m_stack_pointers );

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            s.m_gpr[ r ] = m_machine.garbage( k_word );

        for ( auto& half : s.m_xmm )
            half = m_machine.garbage( k_word );

        s.m_gpr[ arch::k_rsp ] = like.m_gpr[ arch::k_rsp ];
        s.m_flags              = m_machine.any_flags( );

        for ( std::size_t k{ }; k < block.m_parts.size( ); ++k )
            if ( !block.m_parts[ k ].m_dropped )
                put_part( s, k, block.m_parts[ k ] );

        return s;
    }

    void c_parts::put_part( state_t& s, const std::size_t k, const part_t& p ) {
        const auto& l{ p.m_location };
        auto        v{ p.m_value };

        if ( p.is_variable( ) ) {
            const auto name{ model::state_symbol( k, l.m_size ) };

            v = m_arena.symbol( name, l.m_size );

            if ( p.m_points_to )
                s.m_pointers.emplace( name, *p.m_points_to );

            if ( p.m_foreign )
                s.m_foreign.insert( name );

            if ( p.m_saved )
                s.m_saved.insert( name );

            if ( p.m_bytes < l.m_size )
                s.m_known.emplace( above( v, p.m_bytes ), 0 );
        }

        if ( p.m_taken )
            s.m_reserve.m_size = v;

        const auto at{ static_cast< std::size_t >( l.m_at ) };

        switch ( l.m_where ) {
            case location_t::e_where::gpr:   s.m_gpr[ at ] = v; break;
            case location_t::e_where::xmm:   s.m_xmm[ at ] = v; break;
            case location_t::e_where::upper: s.m_upper[ at ] = v; break;
            case location_t::e_where::x87:   s.m_x87[ at ] = v; break;
            case location_t::e_where::flag:  s.m_flags.*k_flags[ at ] = v; break;
            case location_t::e_where::stack: s.m_stack.store( binary::c_address{ l.m_at }, v, l.m_size ); break;
        }
    }

    std::optional< std::size_t > c_parts::not_restored( const state_t& state ) {
        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
            const auto must{ r == arch::k_rsp
                                 ? m_arena.constant( ( c_emulator::k_entry_rsp + k_word ).value( ), k_word )
                                 : m_arena.symbol( entry_name( r ), k_word ) };

            if ( !arch::k_win64.volatiles( ).has_gpr( r ) && m_demanded.whole( state.m_gpr[ r ] ) != must )
                return r;
        }

        return std::nullopt;
    }

} // namespace devmp::devirt::recovery::blocks
