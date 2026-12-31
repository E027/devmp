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

        if ( const auto inner{ inner_with( at ) } ) {
            const auto [ it, added ]{ m_inner.try_emplace( *inner, by ) };

            if ( added )
                m_all.push_back( by );

            return it->second == by;
        }

        if ( is_of_caller( at ) ) {
            if ( by == m_stack_moved && !std::exchange( m_gives_arguments, true ) )
                m_all.push_back( by );

            return by == m_stack_moved;
        }

        const auto is_known{ std::ranges::contains( m_outer, by ) };

        if ( !is_known && m_outer.size( ) == ( m_memory ? 2U : 1U ) )
            return false;

        if ( const auto part{ part_of( at ) }; part != nullptr ) {
            if ( this->*part && this->*part != by )
                return false;

            this->*part = by;
        }

        if ( !is_known ) {
            m_outer.push_back( by );
            m_all.push_back( by );
        }

        return true;
    }

    std::vector< std::uint64_t > c_moved_frame::distances_of( const binary::c_address at ) const {
        if ( const auto inner{ inner_with( at ) } ) {
            const auto by{ m_inner.find( *inner ) };

            return by != m_inner.end( ) ? std::vector{ by->second } : std::vector< std::uint64_t >{ };
        }

        if ( is_of_caller( at ) )
            return { m_stack_moved };

        if ( const auto part{ part_of( at ) }; part != nullptr )
            if ( const auto by{ this->*part } )
                return { *by };

        return m_outer;
    }

    bool c_moved_frame::is_its_own( const std::uint64_t address ) const {
        const binary::c_address at{ address };

        return is_frame_address( address ) && !is_of_caller( at ) && !inner_with( at );
    }

    bool c_moved_frame::is_unowned( const frame_word_t& w ) const {
        if ( const auto inner{ inner_with( w.m_at ) } )
            return !m_inner.contains( *inner );

        if ( is_of_caller( w.m_at ) )
            return !m_gives_arguments;

        if ( !m_memory )
            return false;

        return w.m_at < m_memory->m_below + m_memory->m_passed ? w.m_fixed : !m_rest;
    }

    c_moved_frame::part_t c_moved_frame::part_of( const binary::c_address at ) const {
        constexpr std::uint64_t k_passed{ arch::k_win64.home_slots( ) * k_word };

        if ( m_memory && at < m_memory->m_below + k_passed )
            return &c_moved_frame::m_taken;

        return m_memory && at <= m_memory->m_below + m_memory->m_passed ? nullptr : &c_moved_frame::m_rest;
    }

    std::optional< c_moved_frame::inner_t > c_moved_frame::inner_with( const binary::c_address at ) const {
        const auto of{ m_call != nullptr ? m_call->frame_with( at ) : std::nullopt };

        return of ? std::optional{ inner_t{ *of, at >= of->m_end + k_word } } : std::nullopt;
    }

} // namespace devmp::devirt::judge
