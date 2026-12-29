#include "fold.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    namespace {

        [[nodiscard]] constexpr bool is_folded( const e_kind kind ) noexcept {
            return is_bitwise( kind )
                || kind == e_kind::add
                || kind == e_kind::sub
                || kind == e_kind::mul
                || kind == e_kind::shl
                || kind == e_kind::shr
                || kind == e_kind::extract;
        }

        class c_folder {
        public:
            explicit c_folder( c_arena& arena ) noexcept : m_arena{ arena } {}

            [[nodiscard]] id_t folded( const id_t root ) {
                post_order(
                    root, [ this ]( const id_t x ) { return m_folded.contains( x ); },
                    [ this ]( const id_t x ) {
                        const auto& n{ m_arena.at( x ) };
                        return is_folded( n.m_kind ) ? operands( n ) : operands_t{ };
                    },
                    [ this ]( const id_t x ) { m_folded.emplace( x, node( x ) ); } );

                return m_folded.at( root );
            }

        private:
            /// @brief @p id, its operands folded before
            [[nodiscard]] id_t node( const id_t id ) {
                if ( !is_folded( m_arena.at( id ).m_kind ) )
                    return id;

                const auto n{ m_arena.at( id ) }; // a copy: building moves the nodes
                const auto a{ m_folded.at( n.m_a ) };

                if ( n.m_kind == e_kind::extract )
                    return a == n.m_a ? id : m_arena.extract( a, n.m_width );

                const auto b{ m_folded.at( n.m_b ) };
                const auto rebuilt{ a == n.m_a && b == n.m_b ? id : m_arena.binary( n.m_kind, a, b ) };
                const auto kind{ m_arena.at( rebuilt ).m_kind };

                if ( kind == e_kind::add )
                    return sum( rebuilt );

                if ( kind == e_kind::bit_xor )
                    if ( const auto out{ difference( rebuilt ) }; out != k_none )
                        return out;

                return is_bitwise( kind ) ? net( rebuilt ) : rebuilt;
            }

            /// @brief x + x + y + x as 3 * x + y
            [[nodiscard]] id_t sum( const id_t id ) {
                struct group_t {
                    id_t          m_of{ };
                    std::uint64_t m_times{ };
                };

                const auto             width{ m_arena.at( id ).m_width };
                const auto             terms{ terms_of( id ) };
                std::vector< group_t > groups{ };
                std::uint64_t          constant{ };

                for ( const auto term : terms ) {
                    const auto t{ m_arena.extract( term, width ) };

                    if ( const auto c{ m_arena.constant_of( t ) } ) {
                        constant += *c;
                        continue;
                    }

                    // the low bytes of a sum hang on the low bytes of its terms only
                    const auto&   cut{ m_arena.at( t ) };
                    auto          of{ t };
                    std::uint64_t times{ 1 };

                    if ( cut.m_kind == e_kind::extract && m_arena.at( cut.m_a ).m_width >= width )
                        of = cut.m_a;

                    if ( const auto& n{ m_arena.at( of ) }; n.m_kind == e_kind::mul ) {
                        if ( const auto by_a{ m_arena.constant_of( n.m_a ) } ) {
                            times = *by_a;
                            of    = n.m_b;
                        }
                        else if ( const auto by_b{ m_arena.constant_of( n.m_b ) } ) {
                            times = *by_b;
                            of    = n.m_a;
                        }
                    }

                    if ( const auto known{ std::ranges::find( groups, of, &group_t::m_of ) }; known != groups.end( ) )
                        known->m_times += times;
                    else
                        groups.push_back( { of, times } );
                }

                if ( groups.size( ) + ( constant != 0 ? 1U : 0U ) >= terms.size( ) )
                    return id;

                auto       out{ k_none };
                const auto add{
                    [ & ]( const id_t e ) { out = out == k_none ? e : m_arena.binary( e_kind::add, out, e ); } };

                for ( const auto& [ of, times ] : groups ) {
                    const auto x{ m_arena.extract( of, width ) };

                    add( times == 1 ? x : m_arena.binary( e_kind::mul, m_arena.constant( times, width ), x ) );
                }

                if ( constant != 0 || out == k_none )
                    add( m_arena.constant( constant, width ) );

                return out;
            }

            [[nodiscard]] std::vector< id_t > terms_of( const id_t sum ) const {
                const auto          width{ m_arena.at( sum ).m_width };
                std::vector< id_t > out{ };
                std::vector< id_t > left{ sum };

                while ( !left.empty( ) ) {
                    const auto  x{ left.back( ) };
                    const auto& n{ m_arena.at( x ) };

                    left.pop_back( );

                    // a narrower sum is one term, it wraps on its own
                    if ( n.m_kind == e_kind::add && n.m_width == width )
                        left.append_range( std::array{ n.m_b, n.m_a } );
                    else
                        out.push_back( x );
                }

                return out;
            }

            /// @brief ( ~a + b ) ^ ~0 as a - b, k_none if it is something else. for an a narrower than the sum: the
            ///        arena does the others itself
            [[nodiscard]] id_t difference( const id_t id ) {
                const auto width{ m_arena.at( id ).m_width };
                const auto complemented{ [ this, width ]( const id_t x ) {
                    const auto& n{ m_arena.at( x ) };

                    if ( n.m_width != width )
                        return k_none;
                    if ( n.m_kind == e_kind::nand && n.m_a == n.m_b )
                        return n.m_a;
                    if ( n.m_kind != e_kind::bit_xor )
                        return k_none;
                    if ( m_arena.constant_of( n.m_b ) == width_mask( width ) )
                        return n.m_a;

                    return m_arena.constant_of( n.m_a ) == width_mask( width ) ? n.m_b : k_none;
                } };

                const auto n{ m_arena.at( complemented( id ) ) };

                if ( n.m_kind != e_kind::add )
                    return k_none;

                for ( const auto& [ x, b ] : { std::pair{ n.m_a, n.m_b }, std::pair{ n.m_b, n.m_a } } )
                    if ( const auto a{ complemented( x ) }; a != k_none )
                        return m_arena.binary( e_kind::sub, m_arena.extract( a, width ), b );

                return k_none;
            }

            [[nodiscard]] id_t net( const id_t id ) {
                const auto leaves{ leaves_of( id, is_bitwise ) };

                if ( const auto out{ xor_of( id, leaves ) }; out != k_none && out != id )
                    return out;

                // a chain of xors may have terms like ( a & b ) | c. taken whole they are leaves as well
                if ( m_arena.at( id ).m_kind == e_kind::bit_xor ) {
                    const auto terms{ leaves_of( id, []( const e_kind k ) { return k == e_kind::bit_xor; } ) };

                    if ( const auto out{ xor_of( id, terms ) }; out != k_none && out != id )
                        return out;
                }

                return leaves.size( ) == 2 ? one_operation( id, leaves ) : id;
            }

            /// @brief what the net is built over, first to last, without the constants
            /// @param opens which operations belong to the net
            template < class Opens >
            [[nodiscard]] std::vector< id_t > leaves_of( const id_t net, const Opens& opens ) const {
                std::vector< id_t > out{ };
                c_walk              walk{ net };

                // one too many is enough to know that
                while ( out.size( ) <= k_max_leaves ) {
                    const auto x{ walk.next( ) };

                    if ( !x )
                        break;

                    if ( const auto& n{ m_arena.at( *x ) }; opens( n.m_kind ) )
                        walk.add_range( std::array{ n.m_b, n.m_a } );
                    else if ( n.m_kind != e_kind::constant )
                        out.push_back( *x );
                }

                return out;
            }

            /// @brief the net where the leaves in the set @p ones are all ones and the others are 0
            [[nodiscard]] std::uint64_t value(
                const id_t net, const std::span< const id_t > leaves, const std::size_t ones ) const {
                std::unordered_map< id_t, std::uint64_t > values{ };

                for ( std::size_t i{ }; i < leaves.size( ); ++i )
                    values.emplace(
                        leaves[ i ], ( ones >> i & 1U ) != 0 ? width_mask( m_arena.at( leaves[ i ] ).m_width ) : 0 );

                post_order(
                    net, [ & ]( const id_t x ) { return values.contains( x ); },
                    [ this ]( const id_t x ) { return operands( m_arena.at( x ) ); },
                    [ & ]( const id_t x ) {
                        const auto& n{ m_arena.at( x ) };

                        values.emplace(
                            x, n.m_kind == e_kind::constant
                                   ? n.m_value
                                   : apply_bitwise( n.m_kind, values.at( n.m_a ), values.at( n.m_b ) )
                                         & width_mask( n.m_width ) );
                    } );

                return values.at( net );
            }

            /// @brief the net as c ^ ( x & m ) ^ ( y & n ) ^ ..., k_none if it is not linear in its leaves. every net
            ///        with one leaf is
            [[nodiscard]] id_t xor_of( const id_t net, const std::span< const id_t > leaves ) {
                if ( leaves.empty( ) || leaves.size( ) > k_max_leaves )
                    return k_none;

                const auto                   width{ m_arena.at( net ).m_width };
                const auto                   of_zeroes{ value( net, leaves, 0 ) };
                std::vector< std::uint64_t > masks{ };

                for ( std::size_t i{ }; i < leaves.size( ); ++i )
                    masks.push_back( value( net, leaves, std::size_t{ 1 } << i ) ^ of_zeroes );

                for ( std::size_t ones{ }; ones < std::size_t{ 1 } << leaves.size( ); ++ones ) {
                    auto expected{ of_zeroes };

                    for ( std::size_t i{ }; i < leaves.size( ); ++i )
                        expected ^= ( ones >> i & 1U ) != 0 ? masks[ i ] : 0;

                    if ( value( net, leaves, ones ) != expected )
                        return k_none;
                }

                auto       out{ k_none };
                const auto add{
                    [ & ]( const id_t e ) { out = out == k_none ? e : m_arena.binary( e_kind::bit_xor, out, e ); } };

                for ( const auto& [ leaf, mask ] : std::views::zip( leaves, masks ) )
                    if ( mask == width_mask( width ) )
                        add( leaf );
                    else if ( mask != 0 )
                        add( m_arena.binary( e_kind::bit_and, leaf, m_arena.constant( mask, width ) ) );

                if ( of_zeroes != 0 || out == k_none )
                    add( m_arena.constant( of_zeroes, width ) );

                return out;
            }

            /// @brief the net over two leaves as a single operation, or @p net again
            [[nodiscard]] id_t one_operation( const id_t net, const std::span< const id_t > leaves ) {
                const auto mask{ width_mask( m_arena.at( net ).m_width ) };

                const std::array values{ value( net, leaves, 0 ), value( net, leaves, 1 ), value( net, leaves, 2 ),
                                         value( net, leaves, 3 ) };

                for ( const auto kind : { e_kind::bit_and, e_kind::bit_or, e_kind::nand, e_kind::nor } ) {
                    const std::array wanted{ apply_bitwise( kind, 0, 0 ) & mask, apply_bitwise( kind, mask, 0 ) & mask,
                                             apply_bitwise( kind, 0, mask ) & mask,
                                             apply_bitwise( kind, mask, mask ) & mask };

                    if ( values == wanted )
                        return m_arena.binary( kind, leaves[ 0 ], leaves[ 1 ] );
                }

                return net;
            }

            static constexpr std::size_t k_max_leaves{ 6 }; ///< of a net: proving one takes 2^n evaluations

            c_arena&                         m_arena;
            std::unordered_map< id_t, id_t > m_folded{ };
        };

    } // namespace

    id_t fold_bitwise( c_arena& arena, const id_t id ) {
        return id != k_none ? c_folder{ arena }.folded( id ) : k_none;
    }

} // namespace devmp::symbolic
