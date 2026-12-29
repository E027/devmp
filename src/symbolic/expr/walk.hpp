#pragma once

#include <cstddef>
#include <optional>
#include <ranges>
#include <unordered_set>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief nodes still to look at, the last one added first. each comes out once, however many others lead to it
    class c_walk {
    public:
        c_walk( ) = default;

        explicit c_walk( const id_t first ) : m_left{ first } {}

        void add( const id_t e ) { m_left.push_back( e ); }

        void add_range( const std::ranges::input_range auto& all ) { m_left.append_range( all ); }

        [[nodiscard]] std::optional< id_t > next( ) {
            while ( !m_left.empty( ) ) {
                const auto e{ m_left.back( ) };

                m_left.pop_back( );

                if ( e != k_none && m_seen.insert( e ).second )
                    return e;
            }

            return std::nullopt;
        }

        /// @brief how many came out so far
        [[nodiscard]] std::size_t seen( ) const noexcept { return m_seen.size( ); }

    private:
        std::vector< id_t >        m_left{ };
        std::unordered_set< id_t > m_seen{ };
    };

    /// @brief calls @p visit for every node under @p root that is not done yet, after its operands
    /// @param is_done true for whatever was visited, in an earlier walk too
    /// @param operands_of what to visit before a node, first to last. asked once more when all of it is done
    /// @note recursion would not do: a long trace builds expressions millions of nodes deep
    template < class IsDone, class OperandsOf, class Visit >
    void post_order( const id_t root, const IsDone& is_done, const OperandsOf& operands_of, const Visit& visit ) {
        std::vector< id_t > left{ root };

        while ( !left.empty( ) ) {
            const auto x{ left.back( ) };

            if ( x == k_none || is_done( x ) ) {
                left.pop_back( );
                continue;
            }

            const auto before{ left.size( ) };

            for ( const auto o : operands_of( x ) | std::views::reverse )
                if ( o != k_none && !is_done( o ) )
                    left.push_back( o );

            if ( left.size( ) == before ) {
                left.pop_back( );

                visit( x );
            }
        }
    }

} // namespace devmp::symbolic
