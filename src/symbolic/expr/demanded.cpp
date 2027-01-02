#include "demanded.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <functional>
#include <ranges>
#include <utility>

#include "symbolic/expr/bit_test.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    namespace {

        /// @brief what the bits @p bits of a sum depend on: carries come from every lower one
        [[nodiscard]] std::uint64_t up_to( const std::uint64_t bits ) {
            return low_bits( std::bit_width( bits ) );
        }

        [[nodiscard]] constexpr bool is_shift( const e_kind kind ) noexcept {
            return kind == e_kind::shl || kind == e_kind::shr;
        }

        [[nodiscard]] bool is_shift_by_constant( const c_arena& arena, const node_t& n ) {
            return is_shift( n.m_kind ) && arena.constant_of( n.m_b ) && std::has_single_bit( n.m_width );
        }

        [[nodiscard]] bool is_looked_into( const e_kind kind ) {
            return kind != e_kind::load && !is_division( kind ) && !is_leaf( kind );
        }

        /// @brief the bits of the operands that the bits @p bits of an and or an or depend on: a constant on the other
        ///        side decides some of them alone
        [[nodiscard]] std::array< std::uint64_t, 3 > bits_let_through(
            const c_arena& arena, const e_kind kind, const node_t& n, const std::uint64_t bits ) {
            const auto beside{ [ & ]( const id_t other ) {
                const auto mask{ arena.constant_of( other ) };

                if ( !mask )
                    return bits;

                return kind == e_kind::bit_and ? bits & *mask : bits & ~*mask;
            } };

            return { beside( n.m_b ), beside( n.m_a ), 0 };
        }

        /// @brief whether each of the bits @p bits of the sum or difference @p n comes from only the same bit of its
        ///        operands
        [[nodiscard]] bool carries_nothing(
            const c_arena& arena, c_known_bits& known, const node_t& n, const std::uint64_t bits ) {
            // an address may have other bits after the move, so it may carry then
            if ( arena.is_address( arena.at( n.m_a ), bits ) || arena.is_address( arena.at( n.m_b ), bits ) )
                return false;

            const auto a{ known.of( n.m_a ) };
            const auto b{ known.of( n.m_b ).maybe_ones( ) };

            // x | 55h has every bit there that is taken away from it
            return ( b & ( n.m_kind == e_kind::add ? a.maybe_ones( ) : ~a.m_ones ) ) == 0;
        }

    } // namespace

    std::array< std::uint64_t, 3 > bits_of_operands(
        const c_arena& arena, c_known_bits& known, const node_t& n, const std::uint64_t bits ) {
        const auto [ a, b, c ]{ operands( n ) };
        const auto all_of{ [ &arena ]( const id_t e ) {
            return e != k_none ? width_mask( arena.at( e ).m_width ) : std::uint64_t{ };
        } };

        switch ( n.m_kind ) {
            case e_kind::bit_and:
            case e_kind::bit_or:  return bits_let_through( arena, n.m_kind, n, bits );
            case e_kind::bit_xor:
            case e_kind::nand:
            case e_kind::nor:     return { bits, bits, 0 };
            case e_kind::mul:     return { up_to( bits ), up_to( bits ), 0 };
            case e_kind::extract: return { bits, 0, 0 };
            case e_kind::select:  return { all_of( a ), bits, bits };

            case e_kind::add:
            case e_kind::sub: {
                const auto lower{ up_to( bits ) };

                if ( lower == bits || !carries_nothing( arena, known, n, lower ) )
                    return { lower, lower, 0 };

                return n.m_kind == e_kind::add ? bits_let_through( arena, e_kind::bit_or, n, bits )
                                               : std::array{ bits, bits, std::uint64_t{ } };
            }

            case e_kind::shl:
            case e_kind::shr: {
                const auto counts{ shift_count_mask( n.m_width ) };

                if ( !is_shift_by_constant( arena, n ) )
                    return { all_of( a ), counts, 0 };

                const auto count{ arena.at( b ).m_value & counts };
                const auto moved{ n.m_kind == e_kind::shl ? bits >> count
                                                          : ( bits << count ) & width_mask( n.m_width ) };

                return { moved, counts, 0 };
            }

            case e_kind::cmp_slt:
            case e_kind::cmp_sge: {
                // x < 0 is the sign of x
                const auto of_a{ arena.constant_of( b ) == 0U ? std::uint64_t{ 1 } << ( n.m_width * 8U - 1U )
                                                              : all_of( a ) };

                return { of_a, all_of( b ), 0 };
            }

            default: return { all_of( a ), all_of( b ), all_of( c ) };
        }
    }

    std::size_t c_demanded::hash_t::operator( )( const key_t& k ) const noexcept {
        constexpr std::uint64_t k_golden{ 0x9E37'79B9'7F4A'7C15 };

        return std::hash< std::uint64_t >{ }( ( k.m_bits * k_golden ) ^ ( k.m_e * k_golden >> 7 ) );
    }

    id_t c_demanded::whole( const id_t e ) {
        return in( e, width_mask( m_arena.at( e ).m_width ) );
    }

    id_t c_demanded::in( const id_t e, const std::uint64_t bits ) {
        if ( const auto known{ ask( e, bits ) } )
            return *known;

        std::vector< key_t > left{ m_missing };

        while ( !left.empty( ) ) {
            const auto key{ left.back( ) };

            if ( m_done.contains( key ) ) {
                left.pop_back( );
                continue;
            }

            m_missing.clear( );

            if ( const auto out{ made( key.m_e, key.m_bits ) } )
                keep( key, without_arithmetic( without_pieces( without_choices( *out ), key ), key.m_bits ) );
            else
                left.append_range( m_missing );
        }

        return ask( e, bits ).value_or( e );
    }

    void c_demanded::keep( const key_t& key, const id_t made ) {
        m_done.emplace( key, made );

        // an older one was not made here, it is no copy
        if ( made > key.m_e && !is_leaf( m_arena.at( made ).m_kind ) )
            m_arena.add_copy( { .m_copy = made, .m_of = key.m_e, .m_bits = key.m_bits } );
    }

    std::optional< id_t > c_demanded::ask( const id_t e, std::uint64_t bits ) {
        const node_t n{ m_arena.at( e ) };

        bits &= width_mask( n.m_width );

        if ( bits == 0 )
            return m_arena.constant( 0, n.m_width );
        if ( n.m_kind == e_kind::constant && !m_arena.is_address( n, bits ) )
            return m_arena.constant( n.m_value & bits, n.m_width );
        if ( is_leaf( n.m_kind ) )
            return e;

        const key_t key{ e, bits };

        if ( const auto known{ m_done.find( key ) }; known != m_done.end( ) )
            return known->second;

        m_missing.push_back( key );

        return std::nullopt;
    }

    std::optional< id_t > c_demanded::made( const id_t e, const std::uint64_t bits ) {
        const node_t n{ m_arena.at( e ) };

        if ( !is_looked_into( n.m_kind ) )
            return e;

        // a register that held an address, and was partly overwritten since: of the address nothing is left in that
        // part
        if ( n.m_kind == e_kind::bit_or )
            for ( const auto& [ held, put ] : { std::pair{ n.m_a, n.m_b }, std::pair{ n.m_b, n.m_a } } )
                if ( const auto& address{ m_arena.at( held ) };
                     m_arena.is_address( address, bits )
                     && ( bits & ~cleared_in( address.m_value, m_known.of( put ).maybe_ones( ) ) ) == 0 )
                    return ask( put, bits );

        const auto asked{ bits_of_operands( m_arena, m_known, n, bits ) };
        auto       of{ operands( n ) };
        auto       has_all{ true };

        // all of them are asked, so that what is missing is found at once
        for ( auto&& [ operand, of_it ] : std::views::zip( of, asked ) )
            if ( operand != k_none ) {
                const auto one{ ask( operand, of_it ) };

                has_all = has_all && one;
                operand = one.value_or( operand );
            }

        if ( !has_all )
            return std::nullopt;

        if ( is_shift_by_constant( m_arena, n ) )
            return shifted( n, of[ 0 ], bits );

        auto as{ n };

        // only a sum that carries nothing asks for no lower bits
        if ( const auto is_bit_by_bit{ asked[ 0 ] != up_to( bits ) }; is_bit_by_bit && n.m_kind == e_kind::add ) {
            as.m_kind = e_kind::bit_or;
        }
        else if ( is_bit_by_bit && n.m_kind == e_kind::sub ) {
            as.m_kind = e_kind::bit_xor;

            // what is taken from is often a number then, and pieces_in looks for one in the second operand
            std::swap( of[ 0 ], of[ 1 ] );
        }

        const auto out{ as.m_kind == e_kind::bit_and || as.m_kind == e_kind::bit_or ? masked( as, of, bits )
                                                                                    : m_arena.with_operands( as, of ) };

        return m_arena.extract( out, n.m_width );
    }

    id_t c_demanded::masked( const node_t& n, const operands_t& of, const std::uint64_t bits ) {
        // a mask that clears only what nobody reads
        if ( n.m_kind == e_kind::bit_and )
            for ( const auto& [ mask, rest ] : { std::pair{ n.m_a, of[ 1 ] }, std::pair{ n.m_b, of[ 0 ] } } )
                if ( const auto kept{ m_arena.constant_of( mask ) }; kept && ( bits & ~*kept ) == 0 )
                    return rest;

        return m_arena.with_operands( n, of );
    }

    id_t c_demanded::shifted( const node_t& n, const id_t moved, const std::uint64_t bits ) {
        const auto mask{ width_mask( n.m_width ) };
        const auto counts{ shift_count_mask( n.m_width ) };
        const auto count{ m_arena.at( n.m_b ).m_value & counts };
        const auto is_left{ n.m_kind == e_kind::shl };

        const auto   x{ m_arena.extract( moved, n.m_width ) };
        const node_t before{ m_arena.at( x ) };
        const auto   by{ m_arena.constant_of( before.m_b ) };

        if ( !is_shift( before.m_kind ) || before.m_kind == n.m_kind || !by )
            return m_arena.binary( n.m_kind, x, n.m_b );

        // moved there and back. it is one shift if nobody asks for what fell off on the way or for the zeroes that came
        // in
        const auto count_before{ *by & counts };
        const auto from{ is_left ? bits >> count : ( bits << count ) & mask };
        const auto kept{ is_left ? mask >> count_before : ( mask << count_before ) & mask };
        const auto filled{ is_left ? ~( mask << count ) : ~( mask >> count ) };

        if ( ( from & ~kept ) != 0 || ( bits & filled ) != 0 )
            return m_arena.binary( n.m_kind, x, n.m_b );

        const auto is_further{ count > count_before };
        const auto rest{ is_further ? count - count_before : count_before - count };

        return m_arena.binary(
            is_further ? n.m_kind : before.m_kind, before.m_a, m_arena.constant( rest, m_arena.at( n.m_b ).m_width ) );
    }

    id_t c_demanded::without_choices( const id_t e ) {
        const node_t n{ m_arena.at( e ) };

        if ( is_leaf( n.m_kind ) || n.m_kind == e_kind::load || n.m_kind == e_kind::select )
            return e;

        auto condition{ k_none };
        auto where_held{ operands( n ) };
        auto where_not{ where_held };

        for ( auto&& [ held, other ] : std::views::zip( where_held, where_not ) ) {
            if ( held == k_none || m_arena.constant_of( held ) )
                continue;

            const auto& o{ m_arena.at( held ) };

            if ( o.m_kind != e_kind::select
                 || !m_arena.constant_of( o.m_b )
                 || !m_arena.constant_of( o.m_c )
                 || ( condition != k_none && condition != o.m_a ) )
                return e;

            condition = o.m_a;
            other     = o.m_c;
            held      = o.m_b;
        }

        if ( condition == k_none )
            return e;

        const auto yes{ m_arena.with_operands( n, where_held ) };
        const auto no{ m_arena.with_operands( n, where_not ) };

        if ( !m_arena.constant_of( yes ) || !m_arena.constant_of( no ) )
            return e;

        // comparing the two results of a comparison gives that one again, or its opposite
        if ( is_comparison( n.m_kind ) && is_comparison( m_arena.at( condition ).m_kind ) && yes != no )
            return m_arena.constant_of( yes ) != 0U
                     ? m_arena.extract( condition, n.m_width )
                     : m_arena.compare(
                           e_kind::cmp_eq, condition, m_arena.constant( 0, m_arena.at( condition ).m_width ) );

        return m_arena.select( condition, yes, no );
    }

    id_t c_demanded::without_pieces( const id_t e, const key_t& asked ) {
        if ( m_arena.at( e ).m_kind != e_kind::bit_or )
            return e;

        const auto width{ m_arena.at( asked.m_e ).m_width };
        const auto p{ piece_of( e ) };

        // every bit asked for has to come from the same place in the other value
        if ( p.m_of == e || p.m_left != 0 || ( asked.m_bits & ~p.m_mask ) != 0 || m_arena.at( p.m_of ).m_width < width )
            return e;

        const auto out{ m_arena.extract( p.m_of, width ) };

        return p.m_flipped != 0 ? m_arena.binary( e_kind::bit_xor, out, m_arena.constant( p.m_flipped, width ) ) : out;
    }

    c_demanded::piece_t c_demanded::piece_of( const id_t e ) {
        post_order(
            e, [ this ]( const id_t x ) { return m_pieces.contains( x ); },
            [ this ]( const id_t x ) { return pieces_in( m_arena.at( x ) ); },
            [ this ]( const id_t x ) { m_pieces.emplace( x, joined( x ) ); } );

        return m_pieces.at( e );
    }

    operands_t c_demanded::pieces_in( const node_t& n ) const {
        switch ( n.m_kind ) {
            case e_kind::extract: return { n.m_a };
            case e_kind::bit_or:  return { n.m_a, n.m_b };
            case e_kind::bit_and:
            case e_kind::bit_xor: return m_arena.constant_of( n.m_b ) ? operands_t{ n.m_a } : operands_t{ };
            default:              return is_shift_by_constant( m_arena, n ) ? operands_t{ n.m_a } : operands_t{ };
        }
    }

    c_demanded::piece_t c_demanded::joined( const id_t e ) const {
        const auto&   n{ m_arena.at( e ) };
        const auto    mask{ width_mask( n.m_width ) };
        const piece_t itself{ .m_of = e, .m_mask = mask };
        const auto    in{ pieces_in( n ) };

        if ( in[ 0 ] == k_none )
            return itself;

        auto out{ m_pieces.at( in[ 0 ] ) };

        if ( n.m_kind == e_kind::extract ) {
            out.m_mask &= mask;
            out.m_flipped &= mask;

            return out;
        }

        if ( n.m_kind == e_kind::bit_or ) {
            const auto& other{ m_pieces.at( in[ 1 ] ) };

            // x | ~x is 1, and no bit of x
            const auto clash{ ( out.m_flipped ^ other.m_flipped ) & out.m_mask & other.m_mask };

            if ( out.m_of != other.m_of || out.m_left != other.m_left || clash != 0 )
                return itself;

            out.m_mask |= other.m_mask;
            out.m_flipped |= other.m_flipped;

            return out;
        }

        const auto by{ m_arena.at( n.m_b ).m_value };

        if ( n.m_kind == e_kind::bit_and ) {
            out.m_mask &= by;
            out.m_flipped &= by;

            return out;
        }

        if ( n.m_kind == e_kind::bit_xor ) {
            out.m_flipped ^= by;

            // a bit that is 0 becomes 1
            return ( by & ~out.m_mask ) == 0 ? out : itself;
        }

        const auto count{ by & shift_count_mask( n.m_width ) };
        const auto is_left{ n.m_kind == e_kind::shl };
        const auto moved{
            [ & ]( const std::uint64_t bits ) { return is_left ? ( bits << count ) & mask : bits >> count; } };

        out.m_left += is_left ? static_cast< int >( count ) : -static_cast< int >( count );
        out.m_mask    = moved( out.m_mask );
        out.m_flipped = moved( out.m_flipped );

        return out;
    }

    id_t c_demanded::without_arithmetic( const id_t e, const std::uint64_t bits ) {
        const node_t n{ m_arena.at( e ) };

        if ( n.m_kind == e_kind::cmp_eq || n.m_kind == e_kind::cmp_ne )
            return without_arithmetic( e, n );
        if ( !std::has_single_bit( bits ) || !is_bitwise( n.m_kind ) )
            return e;

        const auto test{ bit_test( m_arena, m_known, e, bits, e_bits_asked::are_part ) };

        return test ? m_arena.select( *test, m_arena.constant( bits, n.m_width ), m_arena.constant( 0, n.m_width ) )
                    : e;
    }

    id_t c_demanded::without_arithmetic( const id_t e, const node_t& compared ) {
        constexpr auto k_max_flags{ 4 };

        const auto ones{ m_known.of( compared.m_a ).maybe_ones( ) };
        const auto number{ m_arena.constant_of( compared.m_b ) };

        // x == 0, or x == 40h where nothing but this bit can be set
        if ( std::popcount( ones ) > k_max_flags
             || !number
             || ( *number != 0 && ( *number != ones || !std::has_single_bit( ones ) ) ) )
            return e;

        const node_t masked{ m_arena.at( compared.m_a ) };

        // ( x & 40h ) == 0 is as simple as what comes out
        const auto is_plain{ masked.m_kind == e_kind::bit_and
                             && !is_shift_by_constant( m_arena, m_arena.at( masked.m_a ) )
                             && !is_shift_by_constant( m_arena, m_arena.at( masked.m_b ) ) };

        const auto test{ bit_test(
            m_arena, m_known, compared.m_a, ones, is_plain ? e_bits_asked::are_part : e_bits_asked::decide ) };

        if ( !test || ( compared.m_kind == e_kind::cmp_ne ) == ( *number == 0 ) )
            return test.value_or( e );

        const node_t set{ m_arena.at( *test ) };

        return is_comparison( set.m_kind ) ? m_arena.compare( negated( set.m_kind ), set.m_a, set.m_b )
                                           : m_arena.constant( set.m_value ^ 1U, 1 );
    }

} // namespace devmp::symbolic
