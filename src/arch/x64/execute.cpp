#include "execute.hpp"

#include "arch/registers.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/instruction.hpp"
#include "arch/x64/operations.hpp"
#include "arch/x64/vector.hpp"
#include "symbolic/expr/known_bits.hpp"

namespace devmp::arch::x64 {

    namespace {

        using symbolic::c_value;

        constexpr gpr_view_t k_ah{ 0, 8, 8 };

        struct operands_t {
            c_value m_first;
            c_value m_second;
        };

        /// @brief both operands at the width of the first one
        [[nodiscard]] operands_t read_both( c_machine& m, const instruction_t& dec ) {
            const auto bits{ dec.m_operands[ 0 ].m_size };
            const auto first{ m.read( dec.m_operands[ 0 ], bits ) };

            return { first, m.read( dec.m_operands[ 1 ], bits ) };
        }

        /// @brief a 64-bit address, no segment and no repne
        [[nodiscard]] bool is_modelled_string( const instruction_t& dec ) {
            return dec.m_operands[ 0 ].m_address_bits == 64
                && dec.m_segment == e_segment::none
                && dec.m_repeat != e_repeat::repne;
        }

        /// @brief one round of movs or stos. with rep it only happens if rcx is not 0, so every write is a select on
        ///        that, and the walk assumes the side the run took
        /// @note the direction flag counts as clear, which the ABI demands. if it is set, the registers will not match
        ///       the run
        void execute_string( c_machine& m, const instruction_t& dec ) {
            if ( !is_modelled_string( dec ) ) {
                m.unmodelled( dec );
                return;
            }

            constexpr auto k_count{ gpr_view_t::of( e_gpr::c ) };
            constexpr auto k_from{ gpr_view_t::of( e_gpr::si ) };
            constexpr auto k_to{ gpr_view_t::of( e_gpr::di ) };

            const auto bits{ dec.m_operand_bits };
            const auto rep{ dec.m_repeat == e_repeat::rep };
            const auto loads{ dec.m_mnemonic == e_mnemonic::movs };
            auto&      arena{ m.arena( ) };
            const auto rcx{ m.read_register( k_count ) };
            const auto go{ rep ? rcx.differs( 0 ) : c_value::number( arena, 1, 1 ) };
            const auto known{ go.constant( ) };

            if ( known == 0 )
                return;

            const auto always{ known.has_value( ) };
            const auto guarded{
                [ & ]( const c_value now, const c_value before ) { return always ? now : go.choose( now, before ); } };
            const auto& destination{ dec.m_operands[ 0 ] }; // [ rdi ]
            const auto  value{ m.read( dec.m_operands[ 1 ], bits ) };

            m.write( destination, guarded( value, always ? value : m.read( destination, bits ) ) );

            const auto step{ guarded( c_value::number( arena, bits / 8U, 8 ), c_value::number( arena, 0, 8 ) ) };

            m.write_register( k_to, m.read_register( k_to ) + step );

            if ( loads )
                m.write_register( k_from, m.read_register( k_from ) + step );

            if ( rep )
                m.write_register(
                    k_count, rcx - guarded( c_value::number( arena, 1, 8 ), c_value::number( arena, 0, 8 ) ) );
        }

        /// @brief a cmps or scas with a 64-bit address and no segment
        [[nodiscard]] bool is_comparison_of_strings( const instruction_t& dec ) noexcept {
            return ( dec.m_mnemonic == e_mnemonic::cmps || dec.m_mnemonic == e_mnemonic::scas )
                && dec.m_operands[ 1 ].m_address_bits == 64
                && dec.m_segment == e_segment::none;
        }

        /// @brief one round of cmps or scas. what a repeated one reads decides if it goes on, so that is not modelled
        ///        here
        void execute_comparison( c_machine& m, const instruction_t& dec ) {
            const auto& last{ dec.m_operands[ 1 ] }; // [ rdi ], the other one is [ rsi ] or the accumulator

            if ( !is_comparison_of_strings( dec ) || dec.m_repeat != e_repeat::none ) {
                m.unmodelled( dec );
                return;
            }

            const auto bits{ dec.m_operand_bits };
            const auto a{ m.read( dec.m_operands[ 0 ], bits ) };
            const auto b{ m.read( last, bits ) };
            const auto step{ c_value::number( m.arena( ), bits / 8U, 8 ) };

            m.flags( ) = flags_sub( a, b, a - b );

            for ( const auto pointer : { e_gpr::si, e_gpr::di } )
                if ( pointer == e_gpr::di || dec.m_mnemonic == e_mnemonic::cmps ) {
                    const auto view{ gpr_view_t::of( pointer ) };

                    m.write_register( view, m.read_register( view ) + step );
                }
        }

        /// @brief writes the 32-bit @p now if @p writes holds. if not, the register keeps its upper half too: an
        ///        instruction that writes nothing does not clear it
        /// @note this is what processors do. Intel calls it undefined and Unicorn clears the half, so a run where it
        ///       matters does not match the model and the function is refused
        void write_low_half_if( c_machine& m, const instruction_t& dec, const c_value& writes, const c_value& now ) {
            const auto view{ dec.m_operands[ 0 ].m_register.gpr( ) };

            if ( dec.m_operands[ 0 ].m_kind != e_operand_kind::reg || !view ) {
                m.write( dec.m_operands[ 0 ], writes.choose( now, m.read( dec.m_operands[ 0 ], 32 ) ) );
                return;
            }

            const auto whole{ gpr_view_t{ .m_index = view->m_index, .m_bits = 64 } };
            const auto was{ m.read_register( whole ) };

            if ( was.as( 4 ).as( 8 ).id( ) == was.id( ) ) // its upper half is clear anyway
                m.write( dec.m_operands[ 0 ], writes.choose( now, was.as( 4 ) ) );
            else
                m.write_register( whole, writes.choose( now.as( 8 ), was ) );
        }

        /// @brief cmpxchg r/m, r. like the processor it writes memory in either case and the accumulator only if the
        ///        comparison failed: a 32-bit one is then zero-extended into rax, otherwise rax stays whole
        void execute_cmpxchg( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto acc{ m.read_register( gpr_view_t::of( e_gpr::a, w ) ) };
            const auto d{ m.read( dec.m_operands[ 0 ], w ) };
            const auto src{ m.read( dec.m_operands[ 1 ], w ) };
            const auto equal{ acc.equals( d ) };

            m.flags( ) = flags_sub( acc, d, acc - d );

            if ( w == 32 && dec.m_operands[ 0 ].m_kind == e_operand_kind::reg )
                write_low_half_if( m, dec, equal, src );
            else
                m.write( dec.m_operands[ 0 ], equal.choose( src, d ) );

            if ( w == 32 )
                m.write_register(
                    gpr_view_t::of( e_gpr::a ),
                    equal.choose( m.read_register( gpr_view_t::of( e_gpr::a ) ), d.as( 8 ) ) );
            else
                m.write_register( gpr_view_t::of( e_gpr::a, w ), equal.choose( acc, d ) );
        }

        // VMProtect's mutation scatters the following ones through its code. results and flags are what QEMU computes,
        // because the runs they are compared with come from it

        /// @brief bt, bts, btr and btc. a memory operand with the bit index in a register is not modelled, it can reach
        ///        beyond the operand
        void execute_bit_test( c_machine& m, const instruction_t& dec ) {
            auto&      arena{ m.arena( ) };
            auto&      f{ m.flags( ) };
            const auto w{ dec.m_operands[ 0 ].m_size };

            if ( dec.m_operands[ 0 ].m_kind == e_operand_kind::memory
                 && dec.m_operands[ 1 ].m_kind == e_operand_kind::reg ) {
                m.unmodelled( dec );
                return;
            }

            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto k{ [ & ]( const std::uint64_t v ) { return c_value::number( arena, v, wb ); } };

            const auto dst{ m.read( dec.m_operands[ 0 ], w ) };
            const auto index{ m.read( dec.m_operands[ 1 ], w ).as( wb ) & ( w - 1 ) };
            const auto shifted{ dst >> index };
            const auto cf{ shifted.bit( 0 ) };
            const auto mask{ k( 1 ) << index };

            // only CF changes. QEMU may forget the other flags, but not with a hook on every instruction, which all
            // recorded runs have (checked with Unicorn)
            if ( !f.m_known )
                f = { .m_known = true,
                      .m_cf    = cf.id( ),
                      .m_of    = arena.unknown( 1 ),
                      .m_zf    = arena.unknown( 1 ),
                      .m_sf    = arena.unknown( 1 ),
                      .m_pf    = arena.unknown( 1 ),
                      .m_width = wb };
            else
                f.m_cf = cf.id( );

            if ( dec.m_mnemonic == e_mnemonic::bts )
                m.write( dec.m_operands[ 0 ], dst | mask );
            else if ( dec.m_mnemonic == e_mnemonic::btr )
                m.write( dec.m_operands[ 0 ], dst & ( ~mask ) );
            else if ( dec.m_mnemonic == e_mnemonic::btc )
                m.write( dec.m_operands[ 0 ], dst ^ mask );
        }

        /// @brief rcl and rcr by a known count. only CF and OF change
        void execute_rotate_through_carry( c_machine& m, const instruction_t& dec ) {
            auto&      arena{ m.arena( ) };
            auto&      f{ m.flags( ) };
            const auto left{ dec.m_mnemonic == e_mnemonic::rcl };
            const auto w{ dec.m_operands[ 0 ].m_size };
            // only the bits that are not masked off have to be known
            const auto count_of{ [ & ]( const c_value e ) -> std::optional< std::uint64_t > {
                // `mov cl, 5` makes cl the low byte of ( rcx & ~0xFF ) | 5
                constexpr std::size_t k_near{ 64 };

                const auto bits{ symbolic::c_known_bits{ arena, k_near }.of( e.id( ) ) };

                if ( const std::uint64_t need{ w == 64 ? 0x3FU : 0x1FU }; ( bits.known( ) & need ) == need )
                    return bits.m_ones & need;

                return std::nullopt;
            } };
            // a symbolic count is not pinned to its value in the run, that would split the paths for every value. the
            // rotates mutation adds are dead code anyway, so an unknown result does no harm
            const auto by{ dec.m_operand_count >= 2 ? count_of( m.read( dec.m_operands[ 1 ], 8 ) )
                                                    : std::optional< std::uint64_t >{ 1 } };

            if ( !by || !f.m_known || ( w != 8 && w != 16 && w != 32 && w != 64 ) ) {
                m.unmodelled( dec );
                return;
            }

            auto count{ *by & ( w == 64 ? 0x3FU : 0x1FU ) };

            if ( w == 8 )
                count %= 9;
            else if ( w == 16 )
                count %= 17;

            const auto src{ m.read( dec.m_operands[ 0 ], w ) };

            if ( count == 0 ) {
                m.write( dec.m_operands[ 0 ], src ); // this still writes a 32-bit register, which clears its upper half
                return;
            }

            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto k{ [ & ]( const std::uint64_t v ) { return c_value::number( arena, v, wb ); } };
            const auto carry{ carry_flag( arena, f ).as( wb ) };
            // shifting 8 or 16 bits by their full width leaves nothing, while the arena would take the count modulo the
            // width
            const auto out{ [ & ]( const symbolic::e_kind kind, const c_value v, const std::uint64_t by ) {
                return by >= w ? k( 0 ) : v.apply( kind, by );
            } };

            auto res{ left ? out( symbolic::e_kind::shl, src, count ) | ( carry << ( count - 1 ) )
                           : out( symbolic::e_kind::shr, src, count ) | ( carry << ( w - count ) ) };

            if ( count > 1 )
                res |= left ? src >> ( w + 1 - count ) : src << ( w + 1 - count );

            const auto cf{ src.bit( left ? w - count : count - 1 ) };

            f.m_cf = cf.id( );
            f.m_of = ( src ^ res ).bit( w - 1 ).as( 1 ).id( );
            m.write( dec.m_operands[ 0 ], res );
        }

        /// @brief cbw, cwde, cdqe: the accumulator from its lower half. cwd, cdq, cqo: rdx from the sign of the
        ///        accumulator
        void execute_sign_extension( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operand_bits };
            const auto wb{ static_cast< std::uint8_t >( w / 8 ) };
            // all ones if bit @p b of @p x is set, else 0
            const auto ones_if{ [ & ]( const c_value x, const std::uint64_t b ) { return -x.bit( b ); } };

            if ( dec.m_mnemonic == e_mnemonic::cdqe ) {
                const auto low{ m.read_register( gpr_view_t::of( e_gpr::a, w / 2 ) ).as( wb ) };
                const auto upper{ ~symbolic::low_bits( w / 2U ) };

                m.write_register( gpr_view_t::of( e_gpr::a, w ), low | ( ones_if( low, w / 2U - 1U ) & upper ) );
            }
            else {
                m.write_register(
                    gpr_view_t::of( e_gpr::d, w ),
                    ones_if( m.read_register( gpr_view_t::of( e_gpr::a, w ) ), w - 1U ) );
            }
        }

        /// @brief SF ZF 0 AF 0 PF 1 CF, from bit 7 to bit 0
        void execute_lahf( c_machine& m, const instruction_t& dec ) {
            auto&       arena{ m.arena( ) };
            const auto& f{ m.flags( ) };

            if ( !f.m_known ) {
                m.unmodelled( dec );
                return;
            }

            const auto at_bit{ [ & ]( const c_value b, const std::uint64_t pos ) { return b << pos; } };
            auto       v{ c_value::number( arena, 2, 1 ) };

            v |= at_bit( carry_flag( arena, f ), k_cf_bit );
            v |= at_bit( parity_flag( arena, f ), k_pf_bit );
            v |= at_bit( adjust_flag( arena, f ), k_af_bit );
            v |= at_bit( zero_flag( arena, f ), k_zf_bit );
            v |= at_bit( sign_flag( arena, f ), k_sf_bit );
            m.write_register( k_ah, v );
        }

        /// @brief the same flags back from ah, OF stays
        void execute_sahf( c_machine& m ) {
            auto&      f{ m.flags( ) };
            const auto v{ m.read_register( k_ah ) };
            const auto bit{ [ & ]( const std::uint64_t pos ) { return v.bit( pos ).id( ); } };

            f = { .m_known = true,
                  .m_cf    = bit( k_cf_bit ),
                  .m_of    = f.m_known ? f.m_of : m.arena( ).unknown( 1 ),
                  .m_zf    = bit( k_zf_bit ),
                  .m_sf    = bit( k_sf_bit ),
                  .m_pf    = bit( k_pf_bit ),
                  .m_width = 1,
                  .m_af    = bit( k_af_bit ) };
        }

        /// @brief clc, stc and cmc
        void execute_carry( c_machine& m, const instruction_t& dec ) {
            auto& arena{ m.arena( ) };
            auto& f{ m.flags( ) };

            if ( !f.m_known ) {
                m.unmodelled( dec );
                return;
            }

            f.m_cf = ( dec.m_mnemonic == e_mnemonic::cmc
                           ? carry_flag( arena, f ) ^ 1
                           : c_value::number( arena, dec.m_mnemonic == e_mnemonic::stc ? 1 : 0, 1 ) )
                         .id( );
        }

        void execute_pop( c_machine& m, const instruction_t& dec ) {
            const auto v{ m.pop( ) };
            auto       to{ dec.m_operands[ 0 ] };

            if ( to.m_kind != e_operand_kind::memory ) {
                // before the write, because `pop rsp` keeps what it popped
                m.move_rsp( 8 );
                m.write( to, v );

                return;
            }

            // an address on rsp is computed after the pop has moved it, but the machine still has the old rsp
            if ( const auto base{ to.m_base.gpr( ) }; base && base->m_index == k_rsp )
                to.m_displacement += 8;

            m.write( to, v );
            m.move_rsp( 8 );
        }

        /// @brief bsf, bsr, tzcnt, lzcnt and popcnt, with results and flags as in QEMU. bsf and bsr of 0 keep the
        ///        destination, their flags are those of the operand; tzcnt and lzcnt set CF for 0; popcnt clears all
        ///        flags but ZF
        void execute_bit_count( c_machine& m, const instruction_t& dec ) {
            const auto counts{ dec.m_mnemonic != e_mnemonic::bsf && dec.m_mnemonic != e_mnemonic::bsr };
            const auto from_low{ dec.m_mnemonic == e_mnemonic::bsf || dec.m_mnemonic == e_mnemonic::tzcnt };
            auto&      a{ m.arena( ) };
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto src{ m.read( dec.m_operands[ 1 ], w ) };
            const auto k{ [ & ]( const std::uint64_t v ) { return c_value::number( a, v, wb ); } };
            const auto bit{ [ & ]( const int i ) { return src.bit( i ).as( 1 ); } };
            const auto zero{ src.equals( 0 ) };
            const auto none{ c_value::number( a, 0, 1 ) };
            const auto logic{ flags_logic( src ) };

            if ( dec.m_mnemonic == e_mnemonic::popcnt ) {
                auto count{ k( 0 ) };

                for ( int i{ }; i < w; ++i )
                    count += src.bit( i );

                m.flags( ) = { .m_known = true,
                               .m_res   = src.id( ),
                               .m_cf    = none.id( ),
                               .m_of    = none.id( ),
                               .m_zf    = zero.id( ),
                               .m_sf    = none.id( ),
                               .m_pf    = none.id( ),
                               .m_width = wb,
                               .m_af    = none.id( ) };
                m.write( dec.m_operands[ 0 ], count );

                return;
            }

            // a chain of selects in which the last hit wins. an operand of 0 leaves the value it starts with
            auto found{ counts ? k( w ) : m.read( dec.m_operands[ 0 ], w ).as( wb ) };

            if ( from_low ) {
                for ( int i{ w }; i-- > 0; )
                    found = bit( i ).choose( k( i ), found );
            }
            else {
                for ( int i{ }; i < w; ++i )
                    found = bit( i ).choose( k( counts ? w - 1 - i : i ), found );
            }

            m.flags( ) = counts ? flags_t{ .m_known = true,
                                           .m_res   = found.id( ),
                                           .m_cf    = zero.id( ),
                                           .m_of    = none.id( ),
                                           .m_pf    = none.id( ),
                                           .m_width = wb,
                                           .m_af    = none.id( ) }
                                : logic;

            if ( w == 32 && !counts )
                write_low_half_if( m, dec, src.differs( 0 ), found );
            else
                m.write( dec.m_operands[ 0 ], found );
        }

        /// @brief the count of a shift: the low 5 bits of @p operand, or 6 for a 64-bit shift
        /// @param width of the result, in bytes
        c_value shift_count(
            c_machine& m, const operand_t& operand, const std::uint16_t bits, const std::uint8_t width ) {
            return m.read( operand, 8 ).as( width ) & ( bits == 64 ? 0x3F : 0x1F );
        }

        /// @brief shl and shr. 8 and 16 bits can be shifted by more than their width, which leaves 0
        void execute_shift( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto left{ dec.m_mnemonic == e_mnemonic::shl };
            const auto a{ m.read( dec.m_operands[ 0 ], w ) };
            const auto cnt{ shift_count( m, dec.m_operands[ 1 ], w, a.width( ) ) };
            const auto shifted{ a.apply( left ? symbolic::e_kind::shl : symbolic::e_kind::shr, cnt ) };
            // the arena takes a count modulo the width, the processor does not
            const auto result{ w < 32 ? cnt.at_least( w ).choose( a.same_width( 0 ), shifted ) : shifted };
            const auto within{ [ & ]( const c_value bit ) {
                return w < 32 ? cnt.above( w ).choose( bit.same_width( 0 ), bit ) : bit;
            } };
            // the last bit shifted out
            const auto cf{ within( left ? a.bit( a.same_width( w ) - cnt ) : a.bit( cnt - 1 ) ) };
            // OF as QEMU computes it for any count but 0: whether the last step of the shift changed the top bit. for
            // shl the bit before that step is CF
            const auto msb_src{ left ? cf : within( ( a >> ( cnt - 1 ) ).bit( w - 1 ) ) };
            const auto of{ msb_src.as( 1 ) ^ result.bit( w - 1 ).as( 1 ) };

            m.flags( ) = flags_if( cnt.differs( 0 ), flags_of( result, cf, of ), m.flags( ) );
            m.write( dec.m_operands[ 0 ], result );
        }

        /// @brief sar( a, n ) is ( ( a ^ m ) >> n ) ^ m, where m is all ones for a negative a. 8 and 16 bits shifted by
        ///        their width or more are all sign, as after width - 1
        void execute_sar( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto a{ m.read( dec.m_operands[ 0 ], w ) };
            const auto cnt{ shift_count( m, dec.m_operands[ 1 ], w, a.width( ) ) };
            const auto top{ a.same_width( w - 1U ) };
            const auto fill{ -a.bit( top ) };
            const auto shifted{ [ & ]( const c_value n ) {
                return ( ( a ^ fill ) >> ( w < 32 ? n.above( top ).choose( top, n ) : n ) ) ^ fill;
            } };
            const auto result{ shifted( cnt ) };

            m.flags( ) = flags_if(
                cnt.differs( 0 ), flags_of( result, shifted( cnt - 1 ) & 1, c_value::number( m.arena( ), 0, 1 ) ),
                m.flags( ) );
            m.write( dec.m_operands[ 0 ], result );
        }

        /// @brief rol and ror. they change CF and OF alone, and not even these if the masked count is 0
        void execute_rotate( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto left{ dec.m_mnemonic == e_mnemonic::rol };
            const auto a{ m.read( dec.m_operands[ 0 ], w ) };
            const auto cnt{ shift_count( m, dec.m_operands[ 1 ], w, a.width( ) ) };
            const auto result{ rotate( left ? symbolic::e_kind::shl : symbolic::e_kind::shr, a, cnt ) };
            const auto msb{ result.bit( w - 1 ).as( 1 ) };
            const auto cf{ left ? result.bit( 0 ).as( 1 ) : msb };
            const auto of{ left ? msb ^ cf : msb ^ result.bit( w - 2 ).as( 1 ) };
            auto       after{ m.flags( ) };

            if ( !after.m_known ) // the others were unknown before, and a rotate does not set them
                after = { .m_known = true,
                          .m_res   = c_value::unknown( m.arena( ), a.width( ) ).id( ),
                          .m_width = a.width( ) };

            after.m_cf = cf.id( );
            after.m_of = of.id( );
            m.flags( ) = flags_if( cnt.differs( 0 ), after, m.flags( ) );
            m.write( dec.m_operands[ 0 ], result );
        }

        /// @brief shld and shrd, which the shift and rotate handlers of VMProtect are made of. a count of 0 changes
        ///        nothing. CF and OF are QEMU's: they come from @c tmp, the operand shifted by one less
        void execute_double_shift( c_machine& m, const instruction_t& dec ) {
            const auto left{ dec.m_mnemonic == e_mnemonic::shld };
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto [ dst, src ]{ read_both( m, dec ) };
            const auto finish{ [ & ]( const c_value cnt, const c_value result, const c_value tmp ) {
                const auto cf{ left ? tmp.bit( w - 1 ) : tmp.bit( 0 ) };
                // undefined for counts above 1. QEMU does not put the bits of src into tmp for a 64-bit shrd
                const auto before{ w == 64 && !left ? dst >> ( cnt - 1 ) : tmp };
                const auto of{ ( before ^ result ).bit( w - 1 ).as( 1 ) };

                m.flags( ) = flags_if( cnt.differs( 0 ), flags_of( result, cf, of ), m.flags( ) );
                m.write( dec.m_operands[ 0 ], result );
            } };

            // VMProtect's mutation shifts 16 bits by more than 16, which Intel leaves undefined. QEMU shifts
            // dst:src:dst by count & 31 and takes the 16 bits that end up where dst was
            if ( w == 16 ) {
                const auto d64{ dst.as( 8 ) };
                const auto x{ ( ( d64 << 32 ) | ( src.as( 8 ) << 16 ) ) | d64 };
                const auto cnt{ shift_count( m, dec.m_operands[ 2 ], w, 8 ) };
                const auto by{ [ & ]( const c_value n ) { return ( left ? ( x << n ) >> 32 : x >> n ).as( 2 ); } };
                const auto zero{ cnt.equals( 0 ) };

                finish( cnt, zero.choose( dst, by( cnt ) ), zero.choose( dst, by( cnt - 1 ) ) );
                return;
            }

            const auto cnt{ shift_count( m, dec.m_operands[ 2 ], w, dst.width( ) ) };
            const auto shifted{ [ & ]( const c_value by ) { // 1 to w - 1
                const auto rest{ dst.same_width( w ) - by };
                return left ? ( dst << by ) | ( src >> rest ) : ( dst >> by ) | ( src << rest );
            } };
            const auto result{ cnt.equals( 0 ).choose( dst, shifted( cnt ) ) };

            finish( cnt, result, ( cnt.equals( 1 ) | cnt.equals( 0 ) ).choose( dst, shifted( cnt - 1 ) ) );
        }

        /// @brief movzx
        void execute_zero_extension( c_machine& m, const instruction_t& dec ) {
            const auto& to{ dec.m_operands[ 0 ] };
            const auto& from{ dec.m_operands[ 1 ] };

            m.write( to, m.read( from, from.m_size ).as( to.bytes( ) ) );
        }

        /// @brief movsx and movsxd
        void execute_signed_move( c_machine& m, const instruction_t& dec ) {
            const auto src_bits{ static_cast< std::uint8_t >( dec.m_operands[ 1 ].m_size ) };
            const auto dst_bytes{ dec.m_operands[ 0 ].bytes( ) };
            const auto src{ m.read( dec.m_operands[ 1 ], src_bits ).as( dst_bytes ) };
            const auto ones_if_negative{ -src.bit( src_bits - 1 ) };
            const auto upper{ src_bits >= dst_bytes * 8U ? 0U : ~symbolic::low_bits( src_bits ) };
            const auto above{ ones_if_negative & upper };

            m.write( dec.m_operands[ 0 ], src | above );
        }

        /// @brief the destination is written in either case, so a 32-bit one is always zero-extended
        void execute_conditional_move( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto cond{ m.condition( dec.m_condition ) };
            const auto taken{ m.read( dec.m_operands[ 1 ], w ) };
            const auto kept{ m.read( dec.m_operands[ 0 ], w ) };

            m.write( dec.m_operands[ 0 ], cond.choose( taken, kept ) );
        }

        void execute_exchange( c_machine& m, const instruction_t& dec ) {
            const auto [ a, b ]{ read_both( m, dec ) };

            m.write( dec.m_operands[ 0 ], b );
            m.write( dec.m_operands[ 1 ], a );
        }

        /// @brief a 16-bit operand becomes 0: undefined in the manual, but processors and QEMU do it
        void execute_byte_swap( c_machine& m, const instruction_t& dec ) {
            auto&      arena{ m.arena( ) };
            const auto w{ dec.m_operands[ 0 ].m_size };

            if ( w == 16 ) {
                m.write( dec.m_operands[ 0 ], c_value::number( arena, 0, 2 ) );
                return;
            }

            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto x{ m.read( dec.m_operands[ 0 ], w ) };
            auto       result{ c_value::number( arena, 0, wb ) };

            for ( std::uint8_t i{ }; i < wb; ++i ) {
                const auto byte{ ( x >> ( i * 8ULL ) ) & 0xFF };
                const auto placed{ byte << ( ( wb - 1U - i ) * 8ULL ) };

                result |= placed;
            }

            m.write( dec.m_operands[ 0 ], result );
        }

        /// @brief whether an add or sub moves rsp by a constant
        [[nodiscard]] bool steps_rsp( const instruction_t& dec ) {
            const auto& to{ dec.m_operands[ 0 ] };
            const auto  r{ to.m_register.gpr( ) };

            return to.m_kind == e_operand_kind::reg
                && r
                && r->m_index == k_rsp
                && dec.m_operands[ 1 ].m_kind == e_operand_kind::immediate;
        }

        /// @brief add and sub
        void execute_sum( c_machine& m, const instruction_t& dec, const bool subtract ) {
            const auto [ a, b ]{ read_both( m, dec ) };
            const auto result{ subtract ? a - b : a + b };

            m.flags( ) = subtract ? flags_sub( a, b, result ) : flags_add( a, b, result );

            // the machine updates the register itself
            if ( steps_rsp( dec ) )
                m.move_rsp( ( subtract ? -1 : 1 ) * dec.m_operands[ 1 ].m_immediate );
            else
                m.write( dec.m_operands[ 0 ], result );
        }

        /// @brief adc and sbb
        void execute_sum_with_carry( c_machine& m, const instruction_t& dec, const bool subtract ) {
            const auto [ a, b ]{ read_both( m, dec ) };
            const auto carry{ carry_or_unknown( m.arena( ), m.flags( ) ).as( 1 ) };
            const auto wide{ carry.as( dec.m_operands[ 0 ].bytes( ) ) };
            const auto result{ subtract ? a - b - wide : a + b + wide };

            m.flags( ) = subtract ? flags_sub( a, b, result, carry ) : flags_add( a, b, result, carry );
            m.write( dec.m_operands[ 0 ], result );
        }

        void execute_exchange_add( c_machine& m, const instruction_t& dec ) {
            const auto [ d, s ]{ read_both( m, dec ) };
            const auto sum{ d + s };

            m.flags( ) = flags_add( d, s, sum );
            m.write( dec.m_operands[ 1 ], d );
            m.write( dec.m_operands[ 0 ], sum );
        }

        /// @brief inc and dec. CF stays
        void execute_step( c_machine& m, const instruction_t& dec, const bool down ) {
            auto&      arena{ m.arena( ) };
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto a{ m.read( dec.m_operands[ 0 ], w ) };
            const auto one{ c_value::number( arena, 1, wb ) };
            const auto result{ down ? a - one : a + one };
            const auto cf{ carry_or_unknown( arena, m.flags( ) ) };

            m.flags( ) = flags_sum( a, one, result, cf, a.equals( down ? smin( wb ) : smax( wb ) ) );
            m.write( dec.m_operands[ 0 ], result );
        }

        void execute_negation( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto a{ m.read( dec.m_operands[ 0 ], w ) };
            const auto zero{ c_value::number( m.arena( ), 0, wb ) };
            const auto result{ -a };

            m.flags( ) = flags_sum( zero, a, result, a.differs( zero ), a.equals( smin( wb ) ) );
            m.write( dec.m_operands[ 0 ], result );
        }

        void execute_compare( c_machine& m, const instruction_t& dec ) {
            const auto [ a, b ]{ read_both( m, dec ) };

            m.flags( ) = flags_sub( a, b, a - b );
        }

        /// @brief and, or and xor
        void execute_logic( c_machine& m, const instruction_t& dec, const symbolic::e_kind operation ) {
            const auto [ a, b ]{ read_both( m, dec ) };
            const auto result{ a.apply( operation, b ) };

            m.flags( ) = flags_logic( result );
            m.write( dec.m_operands[ 0 ], result );
        }

        void execute_test( c_machine& m, const instruction_t& dec ) {
            const auto [ a, b ]{ read_both( m, dec ) };

            m.flags( ) = flags_logic( a & b );
        }

        /// @brief mul and imul with one operand: rdx:rax, or ax for 8 bits, is the accumulator times it
        void execute_wide_multiply( c_machine& m, const instruction_t& dec, const bool is_signed ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto acc{ m.read_register( gpr_view_t::of( e_gpr::a, w ) ) };
            const auto by{ m.read( dec.m_operands[ 0 ], w ) };
            const auto p{ multiply_wide( acc, by, wb, is_signed ) };

            if ( wb == 1 ) {
                const auto ax{ p.m_lo.as( 2 ) | ( p.m_hi.as( 2 ) << 8 ) };

                m.write_register( gpr_view_t::of( e_gpr::a, 16 ), ax );
            }
            else {
                m.write_register( gpr_view_t::of( e_gpr::a, w ), p.m_lo );
                m.write_register( gpr_view_t::of( e_gpr::d, w ), p.m_hi );
            }

            m.flags( ) = flags_mul( p, is_signed );
        }

        /// @brief imul with two operands or three
        void execute_multiply( c_machine& m, const instruction_t& dec ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto wb{ dec.m_operands[ 0 ].bytes( ) };
            const auto first{ dec.m_operand_count == 3 ? std::size_t{ 1 } : std::size_t{ } };
            const auto lhs{ m.read( dec.m_operands[ first ], w ) };
            const auto rhs{ m.read( dec.m_operands[ first + 1 ], w ) };
            const auto p{ multiply_wide( lhs, rhs, wb, true ) };

            m.flags( ) = flags_mul( p, true );
            m.write( dec.m_operands[ 0 ], p.m_lo );
        }

        /// @brief div and idiv. the dividend has twice the width, in rdx:rax or ax. only modelled if its upper half
        ///        extends the lower one, as cdq or xor edx, edx leave it: that is a division of the lower half
        void execute_divide( c_machine& m, const instruction_t& dec, const bool is_signed ) {
            const auto w{ dec.m_operands[ 0 ].m_size };
            const auto lower{ gpr_view_t::of( e_gpr::a, w ) };
            const auto upper{ w == 8 ? k_ah : gpr_view_t::of( e_gpr::d, w ) };
            const auto dividend{ m.read_register( lower ) };
            const auto divisor{ m.read( dec.m_operands[ 0 ], w ) };
            const auto extension{ is_signed ? -dividend.bit( w - 1 ) : dividend.same_width( 0 ) };

            if ( !m.assume( m.read_register( upper ).equals( extension ) ) ) {
                m.unmodelled( dec );
                return;
            }

            m.write_register(
                lower, dividend.apply( is_signed ? symbolic::e_kind::sdiv : symbolic::e_kind::udiv, divisor ) );
            m.write_register(
                upper, dividend.apply( is_signed ? symbolic::e_kind::smod : symbolic::e_kind::umod, divisor ) );

            // undefined in the manual
            m.flags( ) = { };
        }

        /// @brief what ret imm16 pops besides the return address
        [[nodiscard]] std::int64_t popped_by_return( const instruction_t& dec ) {
            return dec.m_operand_count >= 1 && dec.m_operands[ 0 ].m_kind == e_operand_kind::immediate
                     ? dec.m_operands[ 0 ].m_immediate
                     : 0;
        }

        /// @brief an SSE instruction, or one the decoder has no name for
        void execute_other( c_machine& m, const instruction_t& dec ) {
            if ( dec.m_vector == e_vector_op::none || !execute_vector( m, dec ) )
                m.unmodelled( dec );
        }

    } // namespace

    void execute_instruction( c_machine& m, const instruction_t& dec ) {
        const auto& ops{ dec.m_operands };

        switch ( dec.m_mnemonic ) {
            case e_mnemonic::mov:     m.write( ops[ 0 ], m.read( ops[ 1 ], ops[ 0 ].m_size ) ); break;
            case e_mnemonic::movzx:   execute_zero_extension( m, dec ); break;
            case e_mnemonic::movsx:
            case e_mnemonic::movsxd:  execute_signed_move( m, dec ); break;
            case e_mnemonic::cmovcc:  execute_conditional_move( m, dec ); break;
            case e_mnemonic::setcc:   m.write( ops[ 0 ], m.condition( dec.m_condition ).as( 1 ) ); break;
            case e_mnemonic::lea:     m.lea( ops[ 0 ], ops[ 1 ] ); break;
            case e_mnemonic::xchg:    execute_exchange( m, dec ); break;
            case e_mnemonic::cmpxchg: execute_cmpxchg( m, dec ); break;
            case e_mnemonic::bswap:   execute_byte_swap( m, dec ); break;
            case e_mnemonic::cdqe:
            case e_mnemonic::cqo:     execute_sign_extension( m, dec ); break;
            case e_mnemonic::movs:
            case e_mnemonic::stos:    execute_string( m, dec ); break;
            case e_mnemonic::cmps:
            case e_mnemonic::scas:    execute_comparison( m, dec ); break;

            case e_mnemonic::add:  execute_sum( m, dec, false ); break;
            case e_mnemonic::sub:  execute_sum( m, dec, true ); break;
            case e_mnemonic::adc:  execute_sum_with_carry( m, dec, false ); break;
            case e_mnemonic::sbb:  execute_sum_with_carry( m, dec, true ); break;
            case e_mnemonic::xadd: execute_exchange_add( m, dec ); break;
            case e_mnemonic::inc:  execute_step( m, dec, false ); break;
            case e_mnemonic::dec:  execute_step( m, dec, true ); break;
            case e_mnemonic::neg:  execute_negation( m, dec ); break;
            case e_mnemonic::cmp:  execute_compare( m, dec ); break;
            case e_mnemonic::mul:  execute_wide_multiply( m, dec, false ); break;
            case e_mnemonic::imul:
                if ( dec.m_operand_count == 1 )
                    execute_wide_multiply( m, dec, true );
                else
                    execute_multiply( m, dec );

                break;
            case e_mnemonic::div:  execute_divide( m, dec, false ); break;
            case e_mnemonic::idiv: execute_divide( m, dec, true ); break;

            case e_mnemonic::bit_and: execute_logic( m, dec, symbolic::e_kind::bit_and ); break;
            case e_mnemonic::bit_or:  execute_logic( m, dec, symbolic::e_kind::bit_or ); break;
            case e_mnemonic::bit_xor: execute_logic( m, dec, symbolic::e_kind::bit_xor ); break;
            case e_mnemonic::bit_not: m.write( ops[ 0 ], ~m.read( ops[ 0 ], ops[ 0 ].m_size ) ); break;
            case e_mnemonic::test:    execute_test( m, dec ); break;
            case e_mnemonic::shl:
            case e_mnemonic::shr:     execute_shift( m, dec ); break;
            case e_mnemonic::sar:     execute_sar( m, dec ); break;
            case e_mnemonic::rol:
            case e_mnemonic::ror:     execute_rotate( m, dec ); break;
            case e_mnemonic::rcl:
            case e_mnemonic::rcr:     execute_rotate_through_carry( m, dec ); break;
            case e_mnemonic::shld:
            case e_mnemonic::shrd:    execute_double_shift( m, dec ); break;
            case e_mnemonic::bt:
            case e_mnemonic::bts:
            case e_mnemonic::btr:
            case e_mnemonic::btc:     execute_bit_test( m, dec ); break;
            case e_mnemonic::bsf:
            case e_mnemonic::bsr:
            case e_mnemonic::tzcnt:
            case e_mnemonic::lzcnt:
            case e_mnemonic::popcnt:  execute_bit_count( m, dec ); break;

            case e_mnemonic::lahf: execute_lahf( m, dec ); break;
            case e_mnemonic::sahf: execute_sahf( m ); break;
            case e_mnemonic::clc:
            case e_mnemonic::stc:
            case e_mnemonic::cmc:  execute_carry( m, dec ); break;

            case e_mnemonic::push:   m.push( m.read( ops[ 0 ], 64 ) ); break;
            case e_mnemonic::pop:    execute_pop( m, dec ); break;
            case e_mnemonic::pushfq: m.push_flags( ); break;
            case e_mnemonic::popfq:  m.pop_flags( ); break;
            case e_mnemonic::jmp:    m.jump( dec ); break;
            case e_mnemonic::call:   m.call( dec ); break;
            case e_mnemonic::ret:    m.ret( popped_by_return( dec ) ); break;

            case e_mnemonic::nop:
                if ( dec.m_zeroes_upper && m.has_upper( ) )
                    for ( std::uint8_t r{ }; r < arch::k_xmm_count; ++r )
                        zero_upper( m, r );

                break;

            case e_mnemonic::jcc: // the walk follows it
            case e_mnemonic::sfence:
            case e_mnemonic::mfence: break;

            case e_mnemonic::other:  execute_other( m, dec ); break;
            case e_mnemonic::cpuid:
            case e_mnemonic::rdtsc:
            case e_mnemonic::xgetbv: m.unmodelled( dec ); break;
        }
    }

    std::optional< std::size_t > may_leave_upper_half( const instruction_t& dec ) noexcept {
        const auto& to{ dec.m_operands[ 0 ] };

        if ( dec.m_mnemonic != e_mnemonic::bsf
             && dec.m_mnemonic != e_mnemonic::bsr
             && dec.m_mnemonic != e_mnemonic::cmpxchg )
            return std::nullopt;

        const auto view{ to.m_kind == e_operand_kind::reg && to.m_size == 32 ? to.m_register.gpr( ) : std::nullopt };

        return view ? std::optional< std::size_t >{ view->m_index } : std::nullopt;
    }

    std::optional< bool > repeats( const instruction_t& dec ) {
        const auto string{ dec.m_mnemonic == e_mnemonic::movs || dec.m_mnemonic == e_mnemonic::stos };

        return string && is_modelled_string( dec ) ? std::optional{ dec.m_repeat == e_repeat::rep } : std::nullopt;
    }

    bool compares_until( const instruction_t& dec ) noexcept {
        return is_comparison_of_strings( dec ) && dec.m_repeat != e_repeat::none;
    }

} // namespace devmp::arch::x64
