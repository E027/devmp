#include "vector.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace devmp::arch::x64 {

    namespace {

        using symbolic::c_value;
        using halves_t = std::array< c_value, 2 >; // 128 bits, the low half first

        constexpr std::uint8_t k_lane_halves{ 2 };
        constexpr std::int64_t k_lane_size{ 16 };

        [[nodiscard]] c_value element( const c_value half, const std::size_t i, const std::uint8_t bytes ) {
            if ( bytes == 8 )
                return half;

            const auto shifted{ i == 0 ? half : half >> ( i * bytes * 8 ) };

            return shifted.as( bytes );
        }

        /// @brief the inverse of element( ): low ones first
        [[nodiscard]] c_value pack( const std::span< const c_value > elements, const std::uint8_t bytes ) {
            if ( bytes == 8 )
                return elements.front( );

            auto out{ elements.front( ).as( 8 ) };

            for ( std::size_t i{ 1 }; i < elements.size( ); ++i )
                out |= elements[ i ].as( 8 ) << i * bytes * 8;

            return out;
        }

        /// @brief { f( 0 ), f( 1 ), .. }: c_value has no default state to fill an array with
        template < std::size_t N >
        [[nodiscard]] std::array< c_value, N > each( const auto& f ) {
            return [ & ]< std::size_t... K >( std::index_sequence< K... > ) {
                return std::array{ f( K )... };
            }( std::make_index_sequence< N >{ } );
        }

        using bytes_t = std::array< c_value, 16 >;

        [[nodiscard]] bytes_t bytes_of( const halves_t& v ) {
            return each< 16 >( [ & ]( const std::size_t i ) { return element( v[ i / 8 ], i % 8, 1 ); } );
        }

        [[nodiscard]] halves_t from_bytes( const bytes_t& b ) {
            const std::span all{ b };

            return { pack( all.first( 8 ), 1 ), pack( all.last( 8 ), 1 ) };
        }

        [[nodiscard]] bool is_xmm( const operand_t& op ) {
            return op.m_kind == e_operand_kind::reg && op.m_register.ymm( ).has_value( );
        }

        [[nodiscard]] std::uint8_t element_size( const e_vector_op op ) {
            switch ( op ) {
                case e_vector_op::paddb:
                case e_vector_op::psubb:
                case e_vector_op::pcmpeqb:
                case e_vector_op::pminub:
                case e_vector_op::punpcklbw: return 1;
                case e_vector_op::paddw:
                case e_vector_op::psubw:
                case e_vector_op::pcmpeqw:
                case e_vector_op::psrlw:
                case e_vector_op::psllw:
                case e_vector_op::punpcklwd: return 2;
                case e_vector_op::paddd:
                case e_vector_op::psubd:
                case e_vector_op::pmulld:
                case e_vector_op::pcmpeqd:
                case e_vector_op::psrld:
                case e_vector_op::pslld:
                case e_vector_op::punpckldq:
                case e_vector_op::punpckhdq: return 4;
                default:                     return 8;
            }
        }

        [[nodiscard]] bool has_one_source( const e_vector_op op ) {
            return op == e_vector_op::movd
                || op == e_vector_op::movq
                || op == e_vector_op::movss
                || op == e_vector_op::movsd
                || moves_whole( op )
                || op == e_vector_op::pmovmskb
                || op == e_vector_op::pshufd;
        }

        /// @brief one 128-bit lane of one instruction
        class c_lane {
        public:
            c_lane( c_machine& m, const instruction_t& dec, const std::uint8_t lane )
                : m_machine{ m },
                  m_dec{ dec },
                  m_op{ dec.m_vector },
                  m_lane{ lane },
                  m_element{ element_size( dec.m_vector ) },
                  m_first{ dec.m_vex && !has_one_source( dec.m_vector ) && !stores( ) ? std::size_t{ 1 }
                                                                                      : std::size_t{ 0 } } {}

            /// @return false if this form is not modelled, nothing is written then
            [[nodiscard]] bool execute( ) {
                if ( m_first != 0 && m_dec.m_operand_count < 3 )
                    return false;

                switch ( m_op ) {
                    case e_vector_op::movdqa:
                    case e_vector_op::movdqu:
                    case e_vector_op::movaps:
                    case e_vector_op::movups:
                    case e_vector_op::movapd:
                    case e_vector_op::movupd:     return move_whole( );
                    case e_vector_op::movd:
                    case e_vector_op::movq:       return move_and_clear( );
                    case e_vector_op::movss:
                    case e_vector_op::movsd:      return move_scalar( );
                    case e_vector_op::movlps:
                    case e_vector_op::movhps:     return move_half( );
                    case e_vector_op::movlhps:    return write( to( ), { read( first( ) )[ 0 ], read( second( ) )[ 0 ] } );
                    case e_vector_op::movhlps:    return write( to( ), { read( second( ) )[ 1 ], read( first( ) )[ 1 ] } );
                    case e_vector_op::pxor:
                    case e_vector_op::xorps:
                    case e_vector_op::xorpd:
                    case e_vector_op::por:
                    case e_vector_op::orps:
                    case e_vector_op::pand:
                    case e_vector_op::andps:
                    case e_vector_op::pandn:
                    case e_vector_op::andnps:     return combine_bits( );
                    case e_vector_op::paddb:
                    case e_vector_op::paddw:
                    case e_vector_op::paddd:
                    case e_vector_op::paddq:
                    case e_vector_op::psubb:
                    case e_vector_op::psubw:
                    case e_vector_op::psubd:
                    case e_vector_op::psubq:
                    case e_vector_op::pmulld:
                    case e_vector_op::pmuludq:
                    case e_vector_op::pminub:
                    case e_vector_op::pcmpeqb:
                    case e_vector_op::pcmpeqw:
                    case e_vector_op::pcmpeqd:    return combine_elements( );
                    case e_vector_op::pshufd:     return shuffle_dwords( );
                    case e_vector_op::pshufb:     return shuffle_bytes( );
                    case e_vector_op::punpcklbw:
                    case e_vector_op::punpcklwd:
                    case e_vector_op::punpckldq:
                    case e_vector_op::punpcklqdq:
                    case e_vector_op::punpckhdq:
                    case e_vector_op::punpckhqdq: return interleave( );
                    case e_vector_op::psrldq:
                    case e_vector_op::pslldq:     return shift_bytes( );
                    case e_vector_op::psrlw:
                    case e_vector_op::psrld:
                    case e_vector_op::psrlq:
                    case e_vector_op::psllw:
                    case e_vector_op::pslld:
                    case e_vector_op::psllq:      return shift_elements( );
                    case e_vector_op::pmovmskb:   return collect_top_bits( );
                    case e_vector_op::psadbw:     return sum_differences( );
                    default:                      return false;
                }
            }

        private:
            [[nodiscard]] const operand_t& to( ) const { return m_dec.m_operands[ 0 ]; }

            [[nodiscard]] const operand_t& from( ) const { return m_dec.m_operands[ 1 ]; }

            /// @brief of two sources: dst = dst op src in the legacy encoding, dst = src1 op src2 with VEX
            [[nodiscard]] const operand_t& first( ) const { return m_dec.m_operands[ m_first ]; }

            [[nodiscard]] const operand_t& second( ) const { return m_dec.m_operands[ m_first + 1 ]; }

            [[nodiscard]] bool stores( ) const { return to( ).m_kind == e_operand_kind::memory; }

            [[nodiscard]] c_value number( const std::uint64_t v, const std::uint8_t bytes ) {
                return c_value::number( m_machine.arena( ), v, bytes );
            }

            [[nodiscard]] std::uint8_t half( const std::uint8_t of_lane ) const {
                return static_cast< std::uint8_t >( ( m_lane * k_lane_halves ) + of_lane );
            }

            /// @brief memory is read and written in halves, so that the walk sees accesses of the usual sizes
            [[nodiscard]] operand_t half_of_memory( const operand_t& op, const std::int64_t offset ) const {
                auto out{ op };

                out.m_size = 64;
                out.m_displacement += offset + ( m_lane * k_lane_size );

                return out;
            }

            [[nodiscard]] halves_t read( const operand_t& op ) {
                if ( const auto r{ op.m_register.ymm( ) } )
                    return { m_machine.read_xmm( *r, half( 0 ) ), m_machine.read_xmm( *r, half( 1 ) ) };

                return { m_machine.read( half_of_memory( op, 0 ), 64 ), m_machine.read( half_of_memory( op, 8 ), 64 ) };
            }

            /// @return true, for the cases of execute( )
            bool write( const operand_t& op, const halves_t& v ) {
                if ( const auto r{ op.m_register.ymm( ) } ) {
                    m_machine.write_xmm( *r, half( 0 ), v[ 0 ] );
                    m_machine.write_xmm( *r, half( 1 ), v[ 1 ] );
                }
                else {
                    m_machine.write( half_of_memory( op, 0 ), v[ 0 ] );
                    m_machine.write( half_of_memory( op, 8 ), v[ 1 ] );
                }

                return true;
            }

            /// @brief writes f( x, y ) for every pair of elements
            bool write_elements( const halves_t& x, const halves_t& y, const auto& f ) {
                return write( to( ), each< 2 >( [ & ]( const std::size_t h ) {
                                  std::vector< c_value > out{ };

                                  for ( std::size_t i{ }; i < 8U / m_element; ++i )
                                      out.push_back(
                                          f( element( x[ h ], i, m_element ), element( y[ h ], i, m_element ) ) );

                                  return pack( out, m_element );
                              } ) );
            }

            bool move_whole( ) {
                const auto bits{ m_dec.m_wide ? 256 : 128 };

                return to( ).m_size == bits && from( ).m_size == bits && write( to( ), read( from( ) ) );
            }

            /// @brief movd, movq: what goes into an xmm register clears the rest of it
            bool move_and_clear( ) {
                const auto size{ m_op == e_vector_op::movd ? std::uint8_t{ 4 } : std::uint8_t{ 8 } };

                if ( is_xmm( to( ) ) ) {
                    const auto v{ is_xmm( from( ) )
                                      ? read( from( ) )[ 0 ]
                                      : m_machine.read( from( ), static_cast< std::uint16_t >( size * 8 ) ) };

                    return write( to( ), { v.as( size ).as( 8 ), number( 0, 8 ) } );
                }

                if ( !is_xmm( from( ) ) )
                    return false;

                m_machine.write( to( ), read( from( ) )[ 0 ].as( size ) );

                return true;
            }

            /// @brief movss, movsd: a load clears the rest of the register, a move between registers keeps it
            bool move_scalar( ) {
                const auto size{ m_op == e_vector_op::movss ? std::uint8_t{ 4 } : std::uint8_t{ 8 } };
                const auto bits{ static_cast< std::uint16_t >( size * 8 ) };

                // the VEX form with three registers takes the rest from its second operand
                if ( m_dec.m_operand_count != 2 )
                    return false;

                if ( !is_xmm( from( ) ) )
                    return write( to( ), { m_machine.read( from( ), bits ).as( size ).as( 8 ), number( 0, 8 ) } );

                const auto moved{ read( from( ) )[ 0 ] };

                if ( !is_xmm( to( ) ) ) {
                    m_machine.write( to( ), moved.as( size ) );
                    return true;
                }

                const auto kept{ read( to( ) ) };

                return write(
                    to( ), { size == 8 ? moved : ( kept[ 0 ] & 0xFFFF'FFFF'0000'0000 ) | moved.as( size ).as( 8 ),
                             kept[ 1 ] } );
            }

            bool move_half( ) {
                const auto h{ m_op == e_vector_op::movlps ? std::size_t{ 0 } : std::size_t{ 1 } };

                if ( stores( ) ) {
                    m_machine.write( to( ), read( from( ) )[ h ] );
                    return true;
                }

                auto out{ read( first( ) ) };

                out[ h ] = m_machine.read( second( ), 64 );

                return write( to( ), out );
            }

            bool combine_bits( ) {
                const auto x{ read( first( ) ) };
                const auto y{ read( second( ) ) };

                return write( to( ), each< 2 >( [ & ]( const std::size_t h ) {
                                  switch ( m_op ) {
                                      case e_vector_op::pxor:
                                      case e_vector_op::xorps:
                                      case e_vector_op::xorpd: return x[ h ] ^ y[ h ];
                                      case e_vector_op::por:
                                      case e_vector_op::orps:  return x[ h ] | y[ h ];
                                      case e_vector_op::pand:
                                      case e_vector_op::andps: return x[ h ] & y[ h ];
                                      default:                 return ~x[ h ] & y[ h ];
                                  }
                              } ) );
            }

            bool combine_elements( ) {
                const auto y{ read( second( ) ) };
                const auto x{ read( first( ) ) };

                return write_elements( x, y, [ this ]( const c_value a, const c_value b ) {
                    switch ( m_op ) {
                        case e_vector_op::paddb:
                        case e_vector_op::paddw:
                        case e_vector_op::paddd:
                        case e_vector_op::paddq:   return a + b;
                        case e_vector_op::psubb:
                        case e_vector_op::psubw:
                        case e_vector_op::psubd:
                        case e_vector_op::psubq:   return a - b;
                        case e_vector_op::pmulld:  return a * b;
                        case e_vector_op::pmuludq: return a.as( 4 ).as( 8 ) * b.as( 4 ).as( 8 );
                        case e_vector_op::pminub:  return a.below( b ).choose( a, b );
                        default:
                            return a.compare( symbolic::e_kind::cmp_eq, b )
                                .choose(
                                    number( symbolic::width_mask( m_element ), m_element ), number( 0, m_element ) );
                    }
                } );
            }

            bool shuffle_dwords( ) {
                if ( m_dec.m_operand_count < 3 || m_dec.m_operands[ 2 ].m_kind != e_operand_kind::immediate )
                    return false;

                const auto      v{ read( from( ) ) };
                const auto      order{ static_cast< std::uint64_t >( m_dec.m_operands[ 2 ].m_immediate ) };
                const auto      picked{ each< 4 >( [ & ]( const std::size_t i ) {
                    const auto n{ ( order >> ( 2 * i ) ) & 3U };

                    return element( v[ n / 2 ], n % 2, 4 );
                } ) };
                const std::span all{ picked };

                return write( to( ), { pack( all.first( 2 ), 4 ), pack( all.last( 2 ), 4 ) } );
            }

            /// @brief a selector with its top bit set gives 0, otherwise its low four bits pick the byte
            bool shuffle_bytes( ) {
                const auto x{ bytes_of( read( first( ) ) ) };
                const auto selectors{ bytes_of( read( second( ) ) ) };

                return write( to( ), from_bytes( each< 16 >( [ & ]( const std::size_t i ) {
                                  const auto index{ selectors[ i ] & 15 };
                                  auto       chosen{ x[ 15 ] };

                                  for ( std::size_t j{ 15 }; j-- > 0; )
                                      chosen = index.equals( j ).choose( x[ j ], chosen );

                                  return selectors[ i ].below( 0x80 ).choose( chosen, number( 0, 1 ) );
                              } ) ) );
            }

            bool interleave( ) {
                const auto high{ m_op == e_vector_op::punpckhdq || m_op == e_vector_op::punpckhqdq };
                const auto x{ read( first( ) )[ high ? 1 : 0 ] };
                const auto y{ read( second( ) )[ high ? 1 : 0 ] };
                const auto count{ std::size_t{ 8 } / m_element };

                std::vector< c_value > out{ };

                for ( std::size_t i{ }; i < count; ++i ) {
                    out.push_back( element( x, i, m_element ) );
                    out.push_back( element( y, i, m_element ) );
                }

                const std::span all{ out };

                return write( to( ), { pack( all.first( count ), m_element ), pack( all.last( count ), m_element ) } );
            }

            bool shift_bytes( ) {
                if ( second( ).m_kind != e_operand_kind::immediate )
                    return false;

                const auto down{ m_op == e_vector_op::psrldq };
                const auto by{ static_cast< std::size_t >( second( ).m_immediate & 0xFF ) };
                const auto b{ bytes_of( read( first( ) ) ) };

                return write( to( ), from_bytes( each< 16 >( [ & ]( const std::size_t i ) {
                                  const auto inside{ down ? i + by < b.size( ) : i >= by };

                                  return inside ? b[ down ? i + by : i - by ] : number( 0, 1 );
                              } ) ) );
            }

            bool shift_elements( ) {
                const auto is_immediate{ second( ).m_kind == e_operand_kind::immediate };

                // both lanes take a register count from the low one, which the first lane may have overwritten by now
                if ( m_dec.m_wide && !is_immediate )
                    return false;

                const auto count{ is_immediate
                                      ? number( static_cast< std::uint64_t >( second( ).m_immediate & 0xFF ), 8 )
                                      : read( second( ) )[ 0 ] };
                const auto left{
                    m_op == e_vector_op::psllw || m_op == e_vector_op::pslld || m_op == e_vector_op::psllq };
                const auto x{ read( first( ) ) };

                // unlike shl and shr the count is not masked: past the element width nothing is left
                return write_elements( x, x, [ & ]( const c_value e, c_value ) {
                    const auto by{ count.as( m_element ) };
                    const auto moved{ e.apply( left ? symbolic::e_kind::shl : symbolic::e_kind::shr, by ) };

                    return count.compare( symbolic::e_kind::cmp_uge, m_element * 8 )
                        .choose( number( 0, m_element ), moved );
                } );
            }

            [[nodiscard]] c_value top_bits( ) {
                const auto b{ bytes_of( read( from( ) ) ) };
                auto       out{ ( b[ 0 ] >> 7 ).as( 4 ) };

                for ( std::size_t i{ 1 }; i < b.size( ); ++i )
                    out |= ( b[ i ] >> 7 ).as( 4 ) << i;

                return out;
            }

            /// @brief pmovmskb. the result is one general register, so a wide one does both lanes at once
            bool collect_top_bits( ) {
                if ( !is_xmm( from( ) ) )
                    return false;

                auto bits{ top_bits( ) };

                if ( m_dec.m_wide )
                    bits |= c_lane{ m_machine, m_dec, 1 }.top_bits( ) << k_lane_size;

                m_machine.write( to( ), bits );

                return true;
            }

            /// @brief psadbw
            bool sum_differences( ) {
                const auto x{ read( first( ) ) };
                const auto y{ read( second( ) ) };

                return write( to( ), each< 2 >( [ & ]( const std::size_t h ) {
                                  auto sum{ number( 0, 8 ) };

                                  for ( std::size_t i{ }; i < 8; ++i ) {
                                      const auto p{ element( x[ h ], i, 1 ) };
                                      const auto q{ element( y[ h ], i, 1 ) };

                                      sum += p.below( q ).choose( q - p, p - q ).as( 8 );
                                  }

                                  return sum;
                              } ) );
            }

            c_machine&           m_machine;
            const instruction_t& m_dec;
            const e_vector_op    m_op{ };
            const std::uint8_t   m_lane{ };
            const std::uint8_t   m_element{ }; ///< size of an element in bytes
            const std::size_t    m_first{ };   ///< the operand first( ) is
        };

    } // namespace

    bool execute_vector( c_machine& m, const instruction_t& dec ) {
        if ( dec.m_operand_count < 2 || ( dec.m_wide && !m.has_upper( ) ) || !c_lane{ m, dec, 0 }.execute( ) )
            return false;

        if ( dec.m_wide )
            return dec.m_vector == e_vector_op::pmovmskb || c_lane{ m, dec, 1 }.execute( );

        // a VEX instruction clears the register above the 128 bits it writes, a legacy one leaves that alone
        const auto& to{ dec.m_operands[ 0 ] };

        if ( const auto r{ to.m_register.ymm( ) };
             dec.m_vex && m.has_upper( ) && to.m_kind == e_operand_kind::reg && r )
            zero_upper( m, *r );

        return true;
    }

    void zero_upper( c_machine& m, const std::uint8_t reg ) {
        for ( std::uint8_t half{ k_lane_halves }; half < 2 * k_lane_halves; ++half )
            m.write_xmm( reg, half, c_value::number( m.arena( ), 0, sizeof( std::uint64_t ) ) );
    }

} // namespace devmp::arch::x64
