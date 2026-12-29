#pragma once

#include <algorithm>
#include <optional>
#include <vector>

#include "devirt/recovery/blocks/places.hpp"

namespace devmp::devirt::recovery::blocks {

    /// @brief the blocks that have to be run, each of them once
    /// @note whenever something changes at a place, all the code behind it is run again. so the blocks that were never
    ///       run go first, they may bring more paths to the others
    class c_work_list {
    public:
        /// @brief adds @p b. it goes before all the others that are not more urgent
        void add( const block_index_t b, e_news news ) {
            if ( const auto at{ std::ranges::find( m_waiting, b, &waiting_t::m_block ) }; at != m_waiting.end( ) ) {
                news = std::max( news, at->m_news );

                m_waiting.erase( at );
            }

            m_waiting.insert( std::ranges::upper_bound( m_waiting, news, { }, &waiting_t::m_news ), { news, b } );
        }

        /// @brief takes the next block out
        [[nodiscard]] std::optional< block_index_t > take( ) {
            if ( m_waiting.empty( ) )
                return std::nullopt;

            const auto out{ m_waiting.back( ).m_block };

            m_waiting.pop_back( );

            return out;
        }

    private:
        struct waiting_t {
            e_news        m_news{ };
            block_index_t m_block{ };
        };

        std::vector< waiting_t > m_waiting{ }; ///< the next one is the last
    };

} // namespace devmp::devirt::recovery::blocks
