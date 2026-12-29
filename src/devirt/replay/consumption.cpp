#include "consumption.hpp"

#include <algorithm>
#include <optional>
#include <ranges>

namespace devmp::devirt::replay {

    namespace {

        /// @brief the accesses of steps [@p at, @p at + @p count) of @p call, in order
        [[nodiscard]] std::span< const emulation::access_t > accesses_of(
            const emulation::call_result_t& call, const std::size_t at, const std::size_t count ) {
            const auto lo{ std::ranges::lower_bound( call.m_accesses, at, { }, &emulation::access_t::m_step ) };
            const auto hi{
                std::ranges::lower_bound( lo, call.m_accesses.end( ), at + count, { }, &emulation::access_t::m_step ) };

            return { lo, hi };
        }

        /// @brief whether both runs execute the same instructions in these steps, go to the same place after them, and
        ///        make accesses of the same sizes and kinds
        [[nodiscard]] bool same_instructions(
            const emulation::call_result_t& was,
            const std::size_t               from,
            const emulation::call_result_t& call,
            const std::size_t               first,
            const std::size_t               count ) {
            const auto after{ []( const emulation::call_result_t& c, const std::size_t at ) {
                return at < c.m_steps.size( ) ? std::optional{ c.m_steps.address( at ) } : std::nullopt;
            } };

            if ( after( was, from + count ) != after( call, first + count ) )
                return false;

            for ( std::size_t i{ }; i < count; ++i )
                if ( !was.m_steps.same_instruction( from + i, call.m_steps, first + i ) )
                    return false;

            const auto alike_access{ [ & ]( const emulation::access_t& a, const emulation::access_t& b ) {
                return a.m_step - from == b.m_step - first && a.m_size == b.m_size && a.m_write == b.m_write;
            } };

            return std::ranges::equal(
                accesses_of( was, from, count ), accesses_of( call, first, count ), alike_access );
        }

        /// @brief whether @p access has what the walk has taken from the same access of the other run
        [[nodiscard]] bool access_fits( const consumed_t& taken, const emulation::access_t& access ) {
            if ( taken.m_kind == consumed_t::e_kind::access_bits )
                return ( access.m_value & taken.m_a ) == taken.m_b;

            const auto at{ access.m_address.value( ) };

            return access.m_size != 0
                && at >= taken.m_a
                && at + access.m_size <= taken.m_b
                && ( at - taken.m_a ) % access.m_size == taken.m_phase;
        }

    } // namespace

    void c_consumption_log::gpr( const std::size_t r, const std::uint64_t value ) {
        if ( m_to != nullptr )
            m_to->m_values.push_back(
                { .m_step  = m_step,
                  .m_kind  = consumed_t::e_kind::gpr,
                  .m_index = static_cast< std::uint8_t >( r ),
                  .m_a     = ~std::uint64_t{ },
                  .m_b     = value } );
    }

    void c_consumption_log::bits( const emulation::access_t& access, const std::uint64_t mask ) {
        if ( m_to != nullptr && mask != 0 )
            m_to->m_values.push_back(
                { .m_step  = m_step,
                  .m_kind  = consumed_t::e_kind::access_bits,
                  .m_index = index_of( access ),
                  .m_a     = mask,
                  .m_b     = access.m_value & mask } );
    }

    bool c_consumption_log::within(
        const region_t& region, const binary::c_address at, const std::uint8_t size, const bool is_write ) {
        if ( m_to == nullptr )
            return true;

        const auto access{ std::ranges::find_if( m_accesses, [ & ]( const emulation::access_t& a ) {
            return a.m_write == is_write && a.m_address == at && a.m_size == size;
        } ) };

        if ( access == m_accesses.end( ) )
            return false;

        m_to->m_values.push_back(
            { .m_step  = m_step,
              .m_kind  = consumed_t::e_kind::access_within,
              .m_index = index_of( *access ),
              .m_phase = static_cast< std::uint8_t >( ( at - region.m_begin ) % size ),
              .m_a     = region.m_begin.value( ),
              .m_b     = region.m_end.value( ) } );

        return true;
    }

    bool walks_alike(
        const emulation::call_result_t& was,
        const std::size_t               from,
        const emulation::call_result_t& call,
        const std::size_t               first,
        const std::size_t               count,
        const consumption_t&            used ) {
        if ( used.m_unrepeatable
             || from + count > was.m_steps.size( )
             || first + count > call.m_steps.size( )
             || !same_instructions( was, from, call, first, count ) )
            return false;

        const auto                were{ accesses_of( was, from, count ) };
        const auto                are{ accesses_of( call, first, count ) };
        std::vector< bool >       may_have_moved( are.size( ) );
        std::size_t               at{ };
        emulation::c_steps_cursor steps{ emulation::c_steps_view{ call.m_steps }.subspan( first, count ) };

        for ( const auto& taken : used.m_values ) {
            if ( taken.m_step >= count )
                return false;

            if ( taken.m_kind == consumed_t::e_kind::gpr ) {
                if ( ( steps.at( taken.m_step ).m_gpr[ taken.m_index ] & taken.m_a ) != taken.m_b )
                    return false;

                continue;
            }

            // the values are in the order of the steps, so the search for the first access of a step can go on from the
            // last one
            if ( at >= are.size( ) || are[ at ].m_step - first > taken.m_step )
                at = 0;

            while ( at < are.size( ) && are[ at ].m_step - first < taken.m_step )
                ++at;

            const auto i{ at + taken.m_index };

            if ( i >= are.size( ) || are[ i ].m_step - first != taken.m_step || !access_fits( taken, are[ i ] ) )
                return false;

            if ( taken.m_kind == consumed_t::e_kind::access_within )
                may_have_moved[ i ] = true;
        }

        for ( std::size_t i{ }; i < were.size( ); ++i )
            if ( !may_have_moved[ i ] && were[ i ].m_address != are[ i ].m_address )
                return false;

        return true;
    }

} // namespace devmp::devirt::replay
