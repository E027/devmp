#include "merge_trace.hpp"

#include <algorithm>
#include <compare>
#include <format>
#include <ranges>
#include <set>
#include <span>
#include <utility>

#include "arch/registers.hpp"
#include "devirt/recovery/loops/positions.hpp"
#include "devirt/replay/walk.hpp"

namespace devmp::devirt::recovery {

    namespace {

        /// @brief what two traces must have in common to count as together
        struct window_t {
            std::size_t                       m_rounds{ }; ///< how often the decision was passed before it
            std::span< const passed_point_t > m_points{ };

            [[nodiscard]] bool operator<( const window_t& other ) const {
                if ( m_rounds != other.m_rounds )
                    return m_rounds < other.m_rounds;

                return std::ranges::lexicographical_compare(
                    m_points, other.m_points, { }, &passed_point_t::m_point, &passed_point_t::m_point );
            }
        };

        /// @brief calls @p visit for every window of @p t from point @p from on, until it returns true
        void for_each_window(
            const after_decision_t&                 t,
            const std::size_t                       from,
            const std::optional< machine_point_t >& decision,
            const std::size_t                       size,
            const auto&                             visit ) {
            const std::span points{ t.m_trace->m_points };
            std::size_t     rounds{ };

            for ( auto i{ t.m_next }; i + size <= points.size( ); ++i ) {
                if ( i >= from && visit( i, window_t{ rounds, points.subspan( i, size ) } ) )
                    return;

                if ( decision && points[ i ].m_point == *decision )
                    ++rounds;
            }
        }

        /// @brief the steps at the points @p i and @p j, or the ends of both traces if one of them is beyond its end
        [[nodiscard]] meeting_t steps_at(
            const merge_trace_t& a, const std::size_t i, const merge_trace_t& b, const std::size_t j ) {
            const meeting_t ends{ .m_first = a.m_end, .m_second = b.m_end };

            if ( i >= a.m_points.size( ) || j >= b.m_points.size( ) )
                return ends;

            const meeting_t at{ .m_first = a.m_points[ i ].m_step, .m_second = b.m_points[ j ].m_step };

            return at.m_first > ends.m_first || at.m_second > ends.m_second ? ends : at;
        }

    } // namespace

    std::optional< std::size_t > merge_trace_t::point_at( const std::size_t step ) const {
        const auto next{ std::ranges::upper_bound( m_points, step, { }, &passed_point_t::m_step ) };

        if ( next == m_points.begin( ) )
            return std::nullopt;

        return static_cast< std::size_t >( next - m_points.begin( ) ) - 1;
    }

    std::size_t merge_trace_t::count( const machine_point_t& point ) const {
        const auto it{ m_counts.find( point ) };
        return it == m_counts.end( ) ? 0 : it->second;
    }

    std::size_t merge_trace_t::count_between(
        const machine_point_t& point, const std::size_t from, const std::size_t to ) const {
        return static_cast< std::size_t >( std::ranges::count_if( m_points, [ & ]( const passed_point_t& p ) {
            return p.m_step > from && p.m_step < to && p.m_point == point;
        } ) );
    }

    std::uint64_t merge_trace_t::input_at( const merge_input_t& in, const std::size_t step ) const {
        auto out{ m_inputs.at( in.m_name ) };

        for ( const auto& a : m_call.m_accesses ) {
            if ( a.m_step >= step )
                break;

            if ( !a.m_write || !a.has_value( ) )
                continue;

            for ( std::uint8_t b{ }; b < in.m_size; ++b )
                if ( const auto byte{ in.m_address + b }; a.covers( byte ) )
                    out = ( out & ~( 0xFFULL << b * 8 ) ) | std::uint64_t{ a.byte_at( byte ) } << b * 8;
        }

        return out;
    }

    meeting_t meeting_of(
        const after_decision_t&                 a,
        const after_decision_t&                 b,
        const std::optional< machine_point_t >& decision,
        const std::size_t                       window,
        const std::optional< std::size_t >      not_before ) {
        const auto& x{ a.m_trace->m_points };
        const auto& y{ b.m_trace->m_points };
        auto        from_a{ a.m_next };
        auto        from_b{ b.m_next };

        if ( not_before ) {
            const auto first{ std::ranges::lower_bound( x, *not_before, { }, &passed_point_t::m_step ) };

            from_a = std::max( from_a, static_cast< std::size_t >( first - x.begin( ) ) );
        }
        else {
            // both may go on alike for a while: the VM pushes the target right away and jumps to it later. they do not
            // meet before they have parted
            const auto parted{ std::ranges::mismatch(
                x | std::views::drop( from_a ), y | std::views::drop( from_b ), { }, &passed_point_t::m_point,
                &passed_point_t::m_point ) };

            // they never do, it is only their data that differs
            if ( parted.in1 == x.end( ) || parted.in2 == y.end( ) )
                return steps_at( *a.m_trace, from_a, *b.m_trace, from_b );

            from_a = static_cast< std::size_t >( parted.in1 - x.begin( ) );
            from_b = static_cast< std::size_t >( parted.in2 - y.begin( ) );
        }

        std::map< window_t, std::size_t > in_b{ };
        auto                              found{ x.size( ) };
        std::size_t                       found_in_b{ };

        for_each_window( b, from_b, decision, window, [ & ]( const std::size_t j, const window_t& w ) {
            in_b.try_emplace( w, j );
            return false;
        } );

        for_each_window( a, from_a, decision, window, [ & ]( const std::size_t i, const window_t& w ) {
            const auto it{ in_b.find( w ) };

            if ( it == in_b.end( ) )
                return false;

            found      = i;
            found_in_b = it->second;

            return true;
        } );

        return steps_at( *a.m_trace, found, *b.m_trace, found_in_b );
    }

    std::expected< std::unique_ptr< merge_trace_t >, std::string > c_merge_recorder::record(
        const std::vector< std::uint64_t >& values, const std::uint64_t max_steps ) {
        if ( ++m_recorded > m_options.m_max_traces )
            return std::unexpected( std::format( "more than {} traces", m_options.m_max_traces ) );

        auto spec{ m_spec };

        spec.m_max_steps = std::min( spec.m_max_steps, max_steps );

        auto run{ emulation::call( m_emulator, spec, values ) };

        if ( !run.m_error.empty( ) )
            return std::unexpected(
                run.m_fault.m_kind == emulation::e_fault::step_limit
                    ? std::format( "the other arm runs past {} steps (a loop, not modelled here)", spec.m_max_steps )
                    : "a trace did not complete: " + run.m_error );

        auto  out{ std::make_unique< merge_trace_t >( ) };
        auto& t{ *out };

        t.m_id          = m_recorded;
        t.m_call        = std::move( run.m_result );
        t.m_first_reads = replay::first_reads( t.m_call );

        if ( m_options.m_on_trace )
            m_options.m_on_trace( values, t.m_call );

        const auto positions{ positions_of( m_image, t.m_call ) };

        if ( !positions )
            return std::unexpected( positions.error( ) );

        for ( const auto& [ position, step ] : *positions ) {
            const machine_point_t point{ position, t.m_call.m_steps.gpr( step, arch::k_rsp ) };

            t.m_points.push_back( { .m_point = point, .m_step = step } );

            ++t.m_counts[ point ];
        }

        for ( const auto& [ in, value ] : std::views::zip( m_inputs, values ) )
            t.m_inputs[ in.m_name ] = value & symbolic::width_mask( in.m_size );

        set_end( t );

        return out;
    }

    std::expected< void, std::string > c_merge_recorder::end_at_head( merge_trace_t& first, const std::size_t head ) {
        const auto at{ std::ranges::find( first.m_points, head, &passed_point_t::m_step ) };

        if ( at == first.m_points.end( ) )
            return std::unexpected( std::format( "the loop head at step {} starts no run", head ) );

        m_head = at->m_point;

        set_end( first );

        if ( first.m_end != head )
            return std::unexpected( "the loop head occurs earlier in its own trace" );

        // no decision inside of another loop can be merged. to find that out for each of them would take many traces
        std::set< model::position_t > passed{ };

        for ( const auto& p : std::ranges::subrange( first.m_points.begin( ), at ) )
            if ( !passed.insert( p.m_point.m_position ).second )
                return std::unexpected( "a loop before the loop head (a position repeats on the way in)" );

        return { };
    }

    void c_merge_recorder::set_end( merge_trace_t& t ) const {
        const auto head{ m_head ? std::ranges::find( t.m_points, *m_head, &passed_point_t::m_point )
                                : t.m_points.end( ) };

        t.m_gets_to_head = head != t.m_points.end( );
        t.m_end          = t.m_gets_to_head ? head->m_step : t.m_call.m_steps.size( );
    }

} // namespace devmp::devirt::recovery
