#include "known_bits.hpp"

#include <bit>
#include <utility>

#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    namespace {

        [[nodiscard]] constexpr known_bits_t operator~( const known_bits_t a ) noexcept {
            return { .m_zeros = a.m_ones, .m_ones = a.m_zeros };
        }

        [[nodiscard]] constexpr known_bits_t operator&( const known_bits_t a, const known_bits_t b ) noexcept {
            return { .m_zeros = a.m_zeros | b.m_zeros, .m_ones = a.m_ones & b.m_ones };
        }

        [[nodiscard]] constexpr known_bits_t operator|( const known_bits_t a, const known_bits_t b ) noexcept {
            return { .m_zeros = a.m_zeros & b.m_zeros, .m_ones = a.m_ones | b.m_ones };
        }

        [[nodiscard]] constexpr known_bits_t operator^( const known_bits_t a, const known_bits_t b ) noexcept {
            return { .m_zeros = ( a.m_zeros & b.m_zeros ) | ( a.m_ones & b.m_ones ),
                     .m_ones  = ( a.m_zeros & b.m_ones ) | ( a.m_ones & b.m_zeros ) };
        }

        [[nodiscard]] constexpr known_bits_t common( const known_bits_t a, const known_bits_t b ) noexcept {
            return { .m_zeros = a.m_zeros & b.m_zeros, .m_ones = a.m_ones & b.m_ones };
        }

        [[nodiscard]] constexpr known_bits_t sum( const known_bits_t a, const known_bits_t b ) noexcept {
            const auto x{ a.maybe_ones( ) };
            const auto y{ b.maybe_ones( ) };

            // nothing is carried
            if ( ( x & y ) == 0 )
                return a | b;

            const auto most{ x + y };
            const auto has_wrapped{ most < x };

            return { .m_zeros = ( has_wrapped ? 0 : ~low_bits( std::bit_width( most ) ) )
                              | low_bits( std::countr_zero( x | y ) ) };
        }

        /// @brief a product with a power of two is a shift, of any other nothing is known
        [[nodiscard]] constexpr known_bits_t product( const known_bits_t a, const known_bits_t b ) noexcept {
            for ( const auto& [ by, moved ] : { std::pair{ a, b }, std::pair{ b, a } } )
                if ( by.known( ) == ~std::uint64_t{ } && std::has_single_bit( by.m_ones ) ) {
                    const auto count{ std::countr_zero( by.m_ones ) };

                    return { .m_zeros = moved.m_zeros << count | low_bits( count ), .m_ones = moved.m_ones << count };
                }

            return { };
        }

        /// @brief @p a moved by the constant @p count as @p shift does it
        [[nodiscard]] constexpr known_bits_t shifted(
            const known_bits_t a, const node_t& shift, const std::uint64_t count ) noexcept {
            const auto by{ count & shift_count_mask( shift.m_width ) };
            const auto mask{ width_mask( shift.m_width ) };

            if ( shift.m_kind == e_kind::shl )
                return { .m_zeros = a.m_zeros << by | low_bits( by ), .m_ones = a.m_ones << by };

            return { .m_zeros = ( a.m_zeros & mask ) >> by | ~( mask >> by ), .m_ones = ( a.m_ones & mask ) >> by };
        }

        /// @brief the operands that c_known_bits::computed asks about
        [[nodiscard]] operands_t asked_about( const c_arena& arena, const node_t& n ) noexcept {
            switch ( n.m_kind ) {
                case e_kind::extract:
                case e_kind::bit_and:
                case e_kind::bit_or:
                case e_kind::bit_xor:
                case e_kind::nand:
                case e_kind::nor:
                case e_kind::add:
                case e_kind::mul:     return operands( n );
                case e_kind::select:  return { n.m_b, n.m_c };
                case e_kind::shl:
                case e_kind::shr:     return arena.constant_of( n.m_b ) ? operands_t{ n.m_a } : operands_t{ };
                default:              return { };
            }
        }

    } // namespace

    known_bits_t c_known_bits::of( const id_t e ) {
        std::size_t looks{ };

        post_order(
            e, [ this ]( const id_t x ) { return m_done.contains( x ); },
            [ & ]( const id_t x ) {
                return looks++ < m_most ? asked_about( m_arena, m_arena.at( x ) ) : operands_t{ };
            },
            [ & ]( const id_t x ) {
                const auto& n{ m_arena.at( x ) };
                const auto  mask{ width_mask( n.m_width ) };
                auto        known{ looks <= m_most ? computed( n ) : known_bits_t{ } };

                known.m_ones &= mask;
                known.m_zeros |= ~mask;

                m_done.emplace( x, known );
            } );

        return m_done.at( e );
    }

    known_bits_t c_known_bits::computed( const node_t& n ) const {
        const auto operand{ [ this ]( const id_t x ) { return m_done.at( x ); } };

        switch ( n.m_kind ) {
            case e_kind::constant: return { .m_zeros = ~n.m_value, .m_ones = n.m_value };
            case e_kind::extract:  return operand( n.m_a );
            case e_kind::bit_and:  return operand( n.m_a ) & operand( n.m_b );
            case e_kind::bit_or:   return operand( n.m_a ) | operand( n.m_b );
            case e_kind::bit_xor:  return operand( n.m_a ) ^ operand( n.m_b );
            case e_kind::nand:     return ~( operand( n.m_a ) & operand( n.m_b ) );
            case e_kind::nor:      return ~( operand( n.m_a ) | operand( n.m_b ) );
            case e_kind::add:      return sum( operand( n.m_a ), operand( n.m_b ) );
            case e_kind::mul:      return product( operand( n.m_a ), operand( n.m_b ) );
            case e_kind::select:   return common( operand( n.m_b ), operand( n.m_c ) );
            case e_kind::shl:
            case e_kind::shr:      {
                const auto count{ m_arena.constant_of( n.m_b ) };
                return count ? shifted( operand( n.m_a ), n, *count ) : known_bits_t{ };
            }
            default:
                return is_comparison( n.m_kind ) ? known_bits_t{ .m_zeros = ~std::uint64_t{ 1 } } : known_bits_t{ };
        }
    }

} // namespace devmp::symbolic
