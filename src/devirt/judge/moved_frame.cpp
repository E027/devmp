#include "moved_frame.hpp"

#include <algorithm>
#include <utility>

#include "arch/calling_convention.hpp"

namespace devmp::devirt::judge {

    using arch::k_word;

    bool c_moved_frame::fits( const std::uint64_t from, const std::uint64_t to ) {
        const auto              by{ to - from };
        const binary::c_address at{ from };

        if ( !m_possible.empty( ) && !std::ranges::contains( m_possible, by ) )
            return false;

        const auto inner{ inner_with( at ) };

        if ( !inner && is_of_caller( at ) ) {
            if ( by == m_stack_moved && !std::exchange( m_gives_arguments, true ) )
                m_all.push_back( by );

            return by == m_stack_moved;
        }

        auto&      frame{ m_frames[ inner ] };
        const auto is_known{ std::ranges::contains( frame.m_seen, by ) };

        if ( !is_known && frame.m_seen.size( ) == ( memory_with( at ) != nullptr ? 2U : 1U ) )
            return false;

        if ( const auto part{ part_of( at ) }; part != nullptr ) {
            if ( frame.*part && frame.*part != by )
                return false;

            frame.*part = by;
        }

        if ( !is_known ) {
            frame.m_seen.push_back( by );
            m_all.push_back( by );
        }

        return true;
    }

    std::vector< std::uint64_t > c_moved_frame::distances_of( const binary::c_address at ) const {
        const auto inner{ inner_with( at ) };

        if ( !inner && is_of_caller( at ) )
            return { m_stack_moved };

        const auto frame{ m_frames.find( inner ) };

        if ( frame == m_frames.end( ) )
            return { };

        if ( const auto part{ part_of( at ) }; part != nullptr )
            if ( const auto by{ frame->second.*part } )
                return { *by };

        return frame->second.m_seen;
    }

    bool c_moved_frame::is_its_own( const std::uint64_t address ) const {
        const binary::c_address at{ address };

        return is_frame_address( address ) && !is_of_caller( at ) && !inner_with( at );
    }

    bool c_moved_frame::is_unowned( const frame_word_t& w ) const {
        const auto inner{ inner_with( w.m_at ) };

        if ( !inner && is_of_caller( w.m_at ) )
            return !m_gives_arguments;

        const auto frame{ m_frames.find( inner ) };
        const auto is_seen{ frame != m_frames.end( ) };

        if ( inner && !is_seen )
            return true;

        const auto* const memory{ memory_with( w.m_at ) };

        if ( memory == nullptr )
            return false;

        return w.m_at < memory->m_below + memory->m_passed ? w.m_fixed : !is_seen || !frame->second.m_rest;
    }

    c_moved_frame::part_t c_moved_frame::part_of( const binary::c_address at ) const {
        constexpr std::uint64_t k_passed{ arch::k_win64.home_slots( ) * k_word };

        const auto* const memory{ memory_with( at ) };

        if ( memory == nullptr )
            return nullptr;

        if ( at < memory->m_below + k_passed )
            return &distances_t::m_taken;

        return at <= memory->m_below + memory->m_passed ? nullptr : &distances_t::m_rest;
    }

    std::optional< c_moved_frame::inner_t > c_moved_frame::inner_with( const binary::c_address at ) const {
        const auto of{ m_call != nullptr ? m_call->frame_with( at ) : std::nullopt };

        return of ? std::optional{ inner_t{ *of, at >= of->m_end + k_word } } : std::nullopt;
    }

} // namespace devmp::devirt::judge
