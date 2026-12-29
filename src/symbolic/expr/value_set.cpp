#include "value_set.hpp"

#include <algorithm>
#include <bit>
#include <limits>
#include <utility>

#include "symbolic/expr/known_bits.hpp"

namespace devmp::symbolic {

    namespace {

        using set_t = std::vector< std::uint64_t >; // ascending, each value once

        constexpr std::size_t k_max_visits{ 1 << 16 };
        constexpr std::size_t k_max_depth{ 256 };

        class c_value_sets {
        public:
            c_value_sets( const c_arena& arena, const std::size_t most ) noexcept : m_arena{ arena }, m_most{ most } {}

            [[nodiscard]] std::optional< set_t > of( const id_t id, const std::size_t depth ) {
                if ( m_visits == k_max_visits || depth > k_max_depth )
                    return std::nullopt;

                ++m_visits;

                const auto& n{ m_arena.at( id ) };

                switch ( n.m_kind ) {
                    case e_kind::constant: return set_t{ n.m_value };
                    case e_kind::extract:  {
                        auto out{ of( n.m_a, depth + 1 ) };

                        if ( !out )
                            return std::nullopt;

                        for ( auto& v : *out )
                            v &= width_mask( n.m_width );

                        return few( std::move( *out ) );
                    }
                    case e_kind::select: {
                        auto       out{ of( n.m_b, depth + 1 ) };
                        const auto others{ out ? of( n.m_c, depth + 1 ) : std::nullopt };

                        if ( !out || !others )
                            return std::nullopt;

                        out->append_range( *others );

                        return few( std::move( *out ) );
                    }
                    case e_kind::bit_and:
                    case e_kind::bit_or:  return of_mask( n ).or_else( [ & ] { return of_operands( n, depth + 1 ); } );
                    case e_kind::shr:
                        // where the bits shifted out may be anything the operand has too many values
                        return of_operands( n, depth + 1 ).or_else( [ & ] { return by_unknown_bits( id ); } );
                    case e_kind::add:
                    case e_kind::sub:
                    case e_kind::bit_xor:
                    case e_kind::mul:
                    case e_kind::shl:     return of_operands( n, depth + 1 );
                    default:              return std::nullopt;
                }
            }

        private:
            /// @brief every value of the one operand with every value of the other
            [[nodiscard]] std::optional< set_t > of_operands( const node_t& n, const std::size_t depth ) {
                const auto a{ of( n.m_a, depth ) };
                const auto b{ a ? of( n.m_b, depth ) : std::nullopt };

                if ( !a || !b || a->size( ) * b->size( ) > m_most * m_most )
                    return std::nullopt;

                set_t out{ };

                for ( const auto x : *a )
                    for ( const auto y : *b )
                        out.push_back( operate( n.m_kind, n.m_width, x, y ).value_or( 0 ) );

                return few( std::move( out ) );
            }

            /// @brief x & c and x | c, whatever x is
            [[nodiscard]] std::optional< set_t > of_mask( const node_t& n ) const {
                const auto c{ m_arena.constant_of( n.m_b ).or_else( [ & ] { return m_arena.constant_of( n.m_a ); } ) };

                if ( !c )
                    return std::nullopt;

                return n.m_kind == e_kind::bit_and ? combinations( 0, *c )
                                                   : combinations( *c, ~*c & width_mask( n.m_width ) );
            }

            [[nodiscard]] std::optional< set_t > by_unknown_bits( const id_t id ) const {
                constexpr std::size_t k_near{ 1024 };

                const auto bits{ c_known_bits{ m_arena, k_near }.of( id ) };

                return combinations( bits.m_ones, ~bits.known( ) );
            }

            /// @brief @p fixed with every combination of the bits @p open
            [[nodiscard]] std::optional< set_t > combinations(
                const std::uint64_t fixed, const std::uint64_t open ) const {
                const auto count{ std::popcount( open ) };

                if ( count >= std::numeric_limits< std::size_t >::digits || std::size_t{ 1 } << count > m_most )
                    return std::nullopt;

                set_t out{ };

                // counts up in the open bits only: the borrow runs over the others
                for ( std::uint64_t bits{ };; bits = ( bits - open ) & open ) {
                    out.push_back( fixed | bits );

                    if ( bits == open )
                        return out;
                }
            }

            [[nodiscard]] std::optional< set_t > few( set_t values ) const {
                std::ranges::sort( values );

                const auto repeated{ std::ranges::unique( values ) };

                values.erase( repeated.begin( ), repeated.end( ) );

                return values.size( ) <= m_most ? std::optional{ std::move( values ) } : std::nullopt;
            }

            const c_arena& m_arena;
            std::size_t    m_most;
            std::size_t    m_visits{ };
        };

    } // namespace

    std::optional< std::vector< std::uint64_t > > value_set(
        const c_arena& arena, const id_t id, const std::size_t most ) {
        return c_value_sets{ arena, most }.of( id, 0 );
    }

} // namespace devmp::symbolic
