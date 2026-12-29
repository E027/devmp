#include "decoder.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#include <Zydis/Zydis.h>

namespace devmp::arch::x64 {

    namespace {

        /// @brief an instruction with all its operands: first those an assembler shows, then the implicit ones
        struct decoded_t {
            ZydisDecodedInstruction                                    m_instruction{ };
            std::array< ZydisDecodedOperand, ZYDIS_MAX_OPERAND_COUNT > m_operands{ };

            [[nodiscard]] std::span< const ZydisDecodedOperand > operands( ) const noexcept {
                return std::span{ m_operands }.first( m_instruction.operand_count );
            }
        };

        /// @note decoding never writes to it, so all threads share one
        [[nodiscard]] const ZydisDecoder& shared_decoder( ) noexcept {
            static const ZydisDecoder s_decoder{ [] {
                ZydisDecoder decoder{ };
                ZydisDecoderInit( &decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64 );
                return decoder;
            }( ) };

            return s_decoder;
        }

        [[nodiscard]] std::optional< decoded_t > decode_fully( const std::span< const std::uint8_t > bytes ) noexcept {
            std::optional< decoded_t > out{ std::in_place };

            if ( !ZYAN_SUCCESS( ZydisDecoderDecodeFull(
                     &shared_decoder( ), bytes.data( ), bytes.size( ), &out->m_instruction,
                     out->m_operands.data( ) ) ) )
                out.reset( );

            return out;
        }

        [[nodiscard]] e_mnemonic string_operation( const ZydisMnemonic mnemonic ) noexcept {
            switch ( mnemonic ) {
                case ZYDIS_MNEMONIC_MOVSB:
                case ZYDIS_MNEMONIC_MOVSW:
                case ZYDIS_MNEMONIC_MOVSD:
                case ZYDIS_MNEMONIC_MOVSQ: return e_mnemonic::movs;
                case ZYDIS_MNEMONIC_STOSB:
                case ZYDIS_MNEMONIC_STOSW:
                case ZYDIS_MNEMONIC_STOSD:
                case ZYDIS_MNEMONIC_STOSQ: return e_mnemonic::stos;
                case ZYDIS_MNEMONIC_CMPSB:
                case ZYDIS_MNEMONIC_CMPSW:
                case ZYDIS_MNEMONIC_CMPSD:
                case ZYDIS_MNEMONIC_CMPSQ: return e_mnemonic::cmps;
                case ZYDIS_MNEMONIC_SCASB:
                case ZYDIS_MNEMONIC_SCASW:
                case ZYDIS_MNEMONIC_SCASD:
                case ZYDIS_MNEMONIC_SCASQ: return e_mnemonic::scas;
                default:                   return e_mnemonic::other;
            }
        }

        /// @brief 7x or 0F 8x. the conditional branches that are neither, loop and jrcxz, test a register
        [[nodiscard]] bool is_jcc( const ZydisDecodedInstruction& instruction ) noexcept {
            const auto row{ instruction.opcode & 0xF0 };

            return instruction.meta.category == ZYDIS_CATEGORY_COND_BR
                && instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_LEGACY
                && ( row == 0x70 || row == 0x80 );
        }

        [[nodiscard]] e_mnemonic classify( const ZydisDecodedInstruction& instruction ) noexcept {
            switch ( instruction.meta.category ) {
                case ZYDIS_CATEGORY_STRINGOP: return string_operation( instruction.mnemonic );
                case ZYDIS_CATEGORY_SETCC:    return e_mnemonic::setcc;
                case ZYDIS_CATEGORY_CMOV:     return e_mnemonic::cmovcc;
                case ZYDIS_CATEGORY_COND_BR:  return is_jcc( instruction ) ? e_mnemonic::jcc : e_mnemonic::other;
                default:                      break;
            }

            switch ( instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_MOV:
                case ZYDIS_MNEMONIC_MOVNTI:      return e_mnemonic::mov;
                case ZYDIS_MNEMONIC_MOVZX:       return e_mnemonic::movzx;
                case ZYDIS_MNEMONIC_MOVSX:       return e_mnemonic::movsx;
                case ZYDIS_MNEMONIC_MOVSXD:      return e_mnemonic::movsxd;
                case ZYDIS_MNEMONIC_LEA:         return e_mnemonic::lea;
                case ZYDIS_MNEMONIC_JMP:         return e_mnemonic::jmp;
                case ZYDIS_MNEMONIC_CALL:        return e_mnemonic::call;
                case ZYDIS_MNEMONIC_RET:         return e_mnemonic::ret;
                case ZYDIS_MNEMONIC_PUSH:        return e_mnemonic::push;
                case ZYDIS_MNEMONIC_POP:         return e_mnemonic::pop;
                case ZYDIS_MNEMONIC_PUSHFQ:      return e_mnemonic::pushfq;
                case ZYDIS_MNEMONIC_POPFQ:       return e_mnemonic::popfq;
                case ZYDIS_MNEMONIC_ADD:         return e_mnemonic::add;
                case ZYDIS_MNEMONIC_SUB:         return e_mnemonic::sub;
                case ZYDIS_MNEMONIC_ADC:         return e_mnemonic::adc;
                case ZYDIS_MNEMONIC_SBB:         return e_mnemonic::sbb;
                case ZYDIS_MNEMONIC_INC:         return e_mnemonic::inc;
                case ZYDIS_MNEMONIC_DEC:         return e_mnemonic::dec;
                case ZYDIS_MNEMONIC_NEG:         return e_mnemonic::neg;
                case ZYDIS_MNEMONIC_CMP:         return e_mnemonic::cmp;
                case ZYDIS_MNEMONIC_MUL:         return e_mnemonic::mul;
                case ZYDIS_MNEMONIC_IMUL:        return e_mnemonic::imul;
                case ZYDIS_MNEMONIC_DIV:         return e_mnemonic::div;
                case ZYDIS_MNEMONIC_IDIV:        return e_mnemonic::idiv;
                case ZYDIS_MNEMONIC_AND:         return e_mnemonic::bit_and;
                case ZYDIS_MNEMONIC_OR:          return e_mnemonic::bit_or;
                case ZYDIS_MNEMONIC_XOR:         return e_mnemonic::bit_xor;
                case ZYDIS_MNEMONIC_NOT:         return e_mnemonic::bit_not;
                case ZYDIS_MNEMONIC_TEST:        return e_mnemonic::test;
                case ZYDIS_MNEMONIC_SHL:         return e_mnemonic::shl;
                case ZYDIS_MNEMONIC_SHR:         return e_mnemonic::shr;
                case ZYDIS_MNEMONIC_SAR:         return e_mnemonic::sar;
                case ZYDIS_MNEMONIC_SHLD:        return e_mnemonic::shld;
                case ZYDIS_MNEMONIC_SHRD:        return e_mnemonic::shrd;
                case ZYDIS_MNEMONIC_ROL:         return e_mnemonic::rol;
                case ZYDIS_MNEMONIC_ROR:         return e_mnemonic::ror;
                case ZYDIS_MNEMONIC_RCL:         return e_mnemonic::rcl;
                case ZYDIS_MNEMONIC_RCR:         return e_mnemonic::rcr;
                case ZYDIS_MNEMONIC_BT:          return e_mnemonic::bt;
                case ZYDIS_MNEMONIC_BTS:         return e_mnemonic::bts;
                case ZYDIS_MNEMONIC_BTR:         return e_mnemonic::btr;
                case ZYDIS_MNEMONIC_BTC:         return e_mnemonic::btc;
                case ZYDIS_MNEMONIC_BSF:         return e_mnemonic::bsf;
                case ZYDIS_MNEMONIC_BSR:         return e_mnemonic::bsr;
                case ZYDIS_MNEMONIC_TZCNT:       return e_mnemonic::tzcnt;
                case ZYDIS_MNEMONIC_LZCNT:       return e_mnemonic::lzcnt;
                case ZYDIS_MNEMONIC_POPCNT:      return e_mnemonic::popcnt;
                case ZYDIS_MNEMONIC_BSWAP:       return e_mnemonic::bswap;
                case ZYDIS_MNEMONIC_XCHG:        return e_mnemonic::xchg;
                case ZYDIS_MNEMONIC_XADD:        return e_mnemonic::xadd;
                case ZYDIS_MNEMONIC_CMPXCHG:     return e_mnemonic::cmpxchg;
                case ZYDIS_MNEMONIC_CBW:
                case ZYDIS_MNEMONIC_CWDE:
                case ZYDIS_MNEMONIC_CDQE:        return e_mnemonic::cdqe;
                case ZYDIS_MNEMONIC_CWD:
                case ZYDIS_MNEMONIC_CDQ:
                case ZYDIS_MNEMONIC_CQO:         return e_mnemonic::cqo;
                case ZYDIS_MNEMONIC_LAHF:        return e_mnemonic::lahf;
                case ZYDIS_MNEMONIC_SAHF:        return e_mnemonic::sahf;
                case ZYDIS_MNEMONIC_CLC:         return e_mnemonic::clc;
                case ZYDIS_MNEMONIC_STC:         return e_mnemonic::stc;
                case ZYDIS_MNEMONIC_CMC:         return e_mnemonic::cmc;
                case ZYDIS_MNEMONIC_CPUID:       return e_mnemonic::cpuid;
                case ZYDIS_MNEMONIC_RDTSC:       return e_mnemonic::rdtsc;
                case ZYDIS_MNEMONIC_XGETBV:      return e_mnemonic::xgetbv;
                case ZYDIS_MNEMONIC_MFENCE:      return e_mnemonic::mfence;
                case ZYDIS_MNEMONIC_SFENCE:      return e_mnemonic::sfence;
                case ZYDIS_MNEMONIC_NOP:
                case ZYDIS_MNEMONIC_CLD:         // the flag is clear already, std is not modelled
                case ZYDIS_MNEMONIC_ENDBR64:
                case ZYDIS_MNEMONIC_PAUSE:
                case ZYDIS_MNEMONIC_LFENCE:      // x86 keeps loads in order without it
                case ZYDIS_MNEMONIC_VZEROUPPER:  // see instruction_t::m_zeroes_upper
                case ZYDIS_MNEMONIC_PREFETCH:
                case ZYDIS_MNEMONIC_PREFETCHNTA:
                case ZYDIS_MNEMONIC_PREFETCHT0:
                case ZYDIS_MNEMONIC_PREFETCHT1:
                case ZYDIS_MNEMONIC_PREFETCHT2:
                case ZYDIS_MNEMONIC_PREFETCHW:
                case ZYDIS_MNEMONIC_PREFETCHWT1: return e_mnemonic::nop;
                default:                         return e_mnemonic::other;
            }
        }

        [[nodiscard]] e_vector_op classify_vector( const ZydisDecodedInstruction& instruction ) noexcept {
            // an EVEX form can mask or broadcast, and movsd is the name of a string instruction too
            if ( ( instruction.encoding != ZYDIS_INSTRUCTION_ENCODING_LEGACY
                   && instruction.encoding != ZYDIS_INSTRUCTION_ENCODING_VEX )
                 || instruction.meta.category == ZYDIS_CATEGORY_STRINGOP )
                return e_vector_op::none;

            // a non-temporal move (nt) is an ordinary one here: only the order other threads see differs
            switch ( instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_MOVD:
                case ZYDIS_MNEMONIC_VMOVD:       return e_vector_op::movd;
                case ZYDIS_MNEMONIC_MOVQ:
                case ZYDIS_MNEMONIC_VMOVQ:       return e_vector_op::movq;
                case ZYDIS_MNEMONIC_MOVDQA:
                case ZYDIS_MNEMONIC_MOVNTDQ:
                case ZYDIS_MNEMONIC_MOVNTDQA:
                case ZYDIS_MNEMONIC_VMOVDQA:
                case ZYDIS_MNEMONIC_VMOVNTDQ:
                case ZYDIS_MNEMONIC_VMOVNTDQA:   return e_vector_op::movdqa;
                case ZYDIS_MNEMONIC_MOVDQU:
                case ZYDIS_MNEMONIC_VMOVDQU:     return e_vector_op::movdqu;
                case ZYDIS_MNEMONIC_MOVAPS:
                case ZYDIS_MNEMONIC_MOVNTPS:
                case ZYDIS_MNEMONIC_VMOVAPS:
                case ZYDIS_MNEMONIC_VMOVNTPS:    return e_vector_op::movaps;
                case ZYDIS_MNEMONIC_MOVUPS:
                case ZYDIS_MNEMONIC_VMOVUPS:     return e_vector_op::movups;
                case ZYDIS_MNEMONIC_MOVAPD:
                case ZYDIS_MNEMONIC_MOVNTPD:
                case ZYDIS_MNEMONIC_VMOVAPD:
                case ZYDIS_MNEMONIC_VMOVNTPD:    return e_vector_op::movapd;
                case ZYDIS_MNEMONIC_MOVUPD:
                case ZYDIS_MNEMONIC_VMOVUPD:     return e_vector_op::movupd;
                case ZYDIS_MNEMONIC_MOVSS:
                case ZYDIS_MNEMONIC_VMOVSS:      return e_vector_op::movss;
                case ZYDIS_MNEMONIC_MOVSD:
                case ZYDIS_MNEMONIC_VMOVSD:      return e_vector_op::movsd;
                case ZYDIS_MNEMONIC_MOVLPS:
                case ZYDIS_MNEMONIC_MOVLPD:
                case ZYDIS_MNEMONIC_VMOVLPS:
                case ZYDIS_MNEMONIC_VMOVLPD:     return e_vector_op::movlps;
                case ZYDIS_MNEMONIC_MOVHPS:
                case ZYDIS_MNEMONIC_MOVHPD:
                case ZYDIS_MNEMONIC_VMOVHPS:
                case ZYDIS_MNEMONIC_VMOVHPD:     return e_vector_op::movhps;
                case ZYDIS_MNEMONIC_MOVLHPS:
                case ZYDIS_MNEMONIC_VMOVLHPS:    return e_vector_op::movlhps;
                case ZYDIS_MNEMONIC_MOVHLPS:
                case ZYDIS_MNEMONIC_VMOVHLPS:    return e_vector_op::movhlps;
                case ZYDIS_MNEMONIC_PXOR:
                case ZYDIS_MNEMONIC_VPXOR:       return e_vector_op::pxor;
                case ZYDIS_MNEMONIC_XORPS:
                case ZYDIS_MNEMONIC_VXORPS:      return e_vector_op::xorps;
                case ZYDIS_MNEMONIC_XORPD:
                case ZYDIS_MNEMONIC_VXORPD:      return e_vector_op::xorpd;
                case ZYDIS_MNEMONIC_POR:
                case ZYDIS_MNEMONIC_VPOR:        return e_vector_op::por;
                case ZYDIS_MNEMONIC_ORPS:
                case ZYDIS_MNEMONIC_ORPD:
                case ZYDIS_MNEMONIC_VORPS:
                case ZYDIS_MNEMONIC_VORPD:       return e_vector_op::orps;
                case ZYDIS_MNEMONIC_PAND:
                case ZYDIS_MNEMONIC_VPAND:       return e_vector_op::pand;
                case ZYDIS_MNEMONIC_ANDPS:
                case ZYDIS_MNEMONIC_ANDPD:
                case ZYDIS_MNEMONIC_VANDPS:
                case ZYDIS_MNEMONIC_VANDPD:      return e_vector_op::andps;
                case ZYDIS_MNEMONIC_PANDN:
                case ZYDIS_MNEMONIC_VPANDN:      return e_vector_op::pandn;
                case ZYDIS_MNEMONIC_ANDNPS:
                case ZYDIS_MNEMONIC_ANDNPD:
                case ZYDIS_MNEMONIC_VANDNPS:
                case ZYDIS_MNEMONIC_VANDNPD:     return e_vector_op::andnps;
                case ZYDIS_MNEMONIC_PADDB:
                case ZYDIS_MNEMONIC_VPADDB:      return e_vector_op::paddb;
                case ZYDIS_MNEMONIC_PADDW:
                case ZYDIS_MNEMONIC_VPADDW:      return e_vector_op::paddw;
                case ZYDIS_MNEMONIC_PADDD:
                case ZYDIS_MNEMONIC_VPADDD:      return e_vector_op::paddd;
                case ZYDIS_MNEMONIC_PADDQ:
                case ZYDIS_MNEMONIC_VPADDQ:      return e_vector_op::paddq;
                case ZYDIS_MNEMONIC_PSUBB:
                case ZYDIS_MNEMONIC_VPSUBB:      return e_vector_op::psubb;
                case ZYDIS_MNEMONIC_PSUBW:
                case ZYDIS_MNEMONIC_VPSUBW:      return e_vector_op::psubw;
                case ZYDIS_MNEMONIC_PSUBD:
                case ZYDIS_MNEMONIC_VPSUBD:      return e_vector_op::psubd;
                case ZYDIS_MNEMONIC_PSUBQ:
                case ZYDIS_MNEMONIC_VPSUBQ:      return e_vector_op::psubq;
                case ZYDIS_MNEMONIC_PMULLD:
                case ZYDIS_MNEMONIC_VPMULLD:     return e_vector_op::pmulld;
                case ZYDIS_MNEMONIC_PMULUDQ:
                case ZYDIS_MNEMONIC_VPMULUDQ:    return e_vector_op::pmuludq;
                case ZYDIS_MNEMONIC_PSHUFD:
                case ZYDIS_MNEMONIC_VPSHUFD:     return e_vector_op::pshufd;
                case ZYDIS_MNEMONIC_PUNPCKLBW:
                case ZYDIS_MNEMONIC_VPUNPCKLBW:  return e_vector_op::punpcklbw;
                case ZYDIS_MNEMONIC_PUNPCKLWD:
                case ZYDIS_MNEMONIC_VPUNPCKLWD:  return e_vector_op::punpcklwd;
                case ZYDIS_MNEMONIC_PUNPCKLDQ:
                case ZYDIS_MNEMONIC_UNPCKLPS:
                case ZYDIS_MNEMONIC_VPUNPCKLDQ:
                case ZYDIS_MNEMONIC_VUNPCKLPS:   return e_vector_op::punpckldq;
                case ZYDIS_MNEMONIC_PUNPCKLQDQ:
                case ZYDIS_MNEMONIC_UNPCKLPD:
                case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
                case ZYDIS_MNEMONIC_VUNPCKLPD:   return e_vector_op::punpcklqdq;
                case ZYDIS_MNEMONIC_PUNPCKHDQ:
                case ZYDIS_MNEMONIC_UNPCKHPS:
                case ZYDIS_MNEMONIC_VPUNPCKHDQ:
                case ZYDIS_MNEMONIC_VUNPCKHPS:   return e_vector_op::punpckhdq;
                case ZYDIS_MNEMONIC_PUNPCKHQDQ:
                case ZYDIS_MNEMONIC_UNPCKHPD:
                case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
                case ZYDIS_MNEMONIC_VUNPCKHPD:   return e_vector_op::punpckhqdq;
                case ZYDIS_MNEMONIC_PSRLDQ:
                case ZYDIS_MNEMONIC_VPSRLDQ:     return e_vector_op::psrldq;
                case ZYDIS_MNEMONIC_PSLLDQ:
                case ZYDIS_MNEMONIC_VPSLLDQ:     return e_vector_op::pslldq;
                case ZYDIS_MNEMONIC_PSRLW:
                case ZYDIS_MNEMONIC_VPSRLW:      return e_vector_op::psrlw;
                case ZYDIS_MNEMONIC_PSRLD:
                case ZYDIS_MNEMONIC_VPSRLD:      return e_vector_op::psrld;
                case ZYDIS_MNEMONIC_PSRLQ:
                case ZYDIS_MNEMONIC_VPSRLQ:      return e_vector_op::psrlq;
                case ZYDIS_MNEMONIC_PSLLW:
                case ZYDIS_MNEMONIC_VPSLLW:      return e_vector_op::psllw;
                case ZYDIS_MNEMONIC_PSLLD:
                case ZYDIS_MNEMONIC_VPSLLD:      return e_vector_op::pslld;
                case ZYDIS_MNEMONIC_PSLLQ:
                case ZYDIS_MNEMONIC_VPSLLQ:      return e_vector_op::psllq;
                case ZYDIS_MNEMONIC_PCMPEQB:
                case ZYDIS_MNEMONIC_VPCMPEQB:    return e_vector_op::pcmpeqb;
                case ZYDIS_MNEMONIC_PCMPEQW:
                case ZYDIS_MNEMONIC_VPCMPEQW:    return e_vector_op::pcmpeqw;
                case ZYDIS_MNEMONIC_PCMPEQD:
                case ZYDIS_MNEMONIC_VPCMPEQD:    return e_vector_op::pcmpeqd;
                case ZYDIS_MNEMONIC_PMOVMSKB:
                case ZYDIS_MNEMONIC_VPMOVMSKB:   return e_vector_op::pmovmskb;
                case ZYDIS_MNEMONIC_PMINUB:
                case ZYDIS_MNEMONIC_VPMINUB:     return e_vector_op::pminub;
                case ZYDIS_MNEMONIC_PSHUFB:
                case ZYDIS_MNEMONIC_VPSHUFB:     return e_vector_op::pshufb;
                case ZYDIS_MNEMONIC_PSADBW:
                case ZYDIS_MNEMONIC_VPSADBW:     return e_vector_op::psadbw;
                default:                         return e_vector_op::none;
            }
        }

        [[nodiscard]] e_control_flow classify_flow( const ZydisInstructionCategory category ) noexcept {
            switch ( category ) {
                case ZYDIS_CATEGORY_COND_BR:   return e_control_flow::conditional_branch;
                case ZYDIS_CATEGORY_UNCOND_BR: return e_control_flow::unconditional_branch;
                case ZYDIS_CATEGORY_CALL:      return e_control_flow::call;
                case ZYDIS_CATEGORY_RET:       return e_control_flow::ret;
                case ZYDIS_CATEGORY_INTERRUPT: return e_control_flow::interrupt;
                default:                       return e_control_flow::none;
            }
        }

        [[nodiscard]] e_condition condition_of( const e_mnemonic mnemonic, const std::uint8_t opcode ) noexcept {
            switch ( mnemonic ) {
                case e_mnemonic::jcc:
                case e_mnemonic::setcc:
                case e_mnemonic::cmovcc: return static_cast< e_condition >( opcode & 0xF );
                default:                 return e_condition::none;
            }
        }

        [[nodiscard]] register_t describe( const ZydisRegister reg ) noexcept {
            constexpr auto k_mode{ ZYDIS_MACHINE_MODE_LONG_64 };
            const auto     whole{ ZydisRegisterGetLargestEnclosing( k_mode, reg ) };
            const auto     id{ ZydisRegisterGetId( whole == ZYDIS_REGISTER_NONE ? reg : whole ) };
            const auto     high{ reg >= ZYDIS_REGISTER_AH && reg <= ZYDIS_REGISTER_BH };
            register_t     out{ .m_class      = e_register_class::other,
                                .m_index      = static_cast< std::uint8_t >( std::max< int >( id, 0 ) ),
                                .m_bits       = ZydisRegisterGetWidth( k_mode, reg ),
                                .m_bit_offset = static_cast< std::uint8_t >( high ? 8 : 0 ) };

            switch ( ZydisRegisterGetClass( reg ) ) {
                case ZYDIS_REGCLASS_GPR8:
                case ZYDIS_REGCLASS_GPR16:
                case ZYDIS_REGCLASS_GPR32:
                case ZYDIS_REGCLASS_GPR64: out.m_class = e_register_class::general; break;
                case ZYDIS_REGCLASS_XMM:
                case ZYDIS_REGCLASS_YMM:
                case ZYDIS_REGCLASS_ZMM:   out.m_class = e_register_class::vector; break;
                case ZYDIS_REGCLASS_IP:    out.m_class = e_register_class::instruction_pointer; break;
                default:                   break;
            }

            return out;
        }

        /// @brief describe( ), looked up: every operand of every instruction asks for it
        [[nodiscard]] const register_t& register_of( const ZydisRegister reg ) noexcept {
            using table_t = std::array< register_t, ZYDIS_REGISTER_MAX_VALUE + 1 >;

            static const table_t s_table{ [] {
                table_t out{ };

                for ( std::size_t i{ ZYDIS_REGISTER_NONE + 1 }; i < out.size( ); ++i )
                    out[ i ] = describe( static_cast< ZydisRegister >( i ) );

                return out;
            }( ) };

            return s_table[ reg ];
        }

        /// @brief whether it names a register that an instruction_t cannot describe, like cr8 or mm0
        [[nodiscard]] bool names_other_register( const decoded_t& decoded ) noexcept {
            return std::ranges::any_of( decoded.operands( ), []( const ZydisDecodedOperand& o ) {
                return o.type == ZYDIS_OPERAND_TYPE_REGISTER
                    && o.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN
                    && register_of( o.reg.value ).m_class == e_register_class::other;
            } );
        }

        /// @brief the whole register @p reg is a part of; empty for one a set cannot hold, like a segment
        [[nodiscard]] c_register_set set_of( const ZydisRegister reg ) noexcept {
            const auto& r{ register_of( reg ) };

            if ( r.m_index >= k_gpr_count )
                return { };

            switch ( r.m_class ) {
                case e_register_class::general: return c_register_set::gpr( r.m_index );
                case e_register_class::vector:  return c_register_set::xmm( r.m_index );
                default:                        return { };
            }
        }

        [[nodiscard]] field_t relative_field( const ZydisDecodedInstruction& instruction ) noexcept {
            const auto field{ []( const ZyanU8 offset, const ZyanU8 bits ) {
                return field_t{ offset, static_cast< std::uint8_t >( bits / 8 ) };
            } };

            if ( ( instruction.attributes & ZYDIS_ATTRIB_IS_RELATIVE ) == 0 )
                return { };

            for ( const auto& immediate : instruction.raw.imm )
                if ( immediate.is_relative != 0 )
                    return field( immediate.offset, immediate.size );

            return field( instruction.raw.disp.offset, instruction.raw.disp.size );
        }

        /// @brief whether nothing of register operand @p index is used but its upper half, and that only as the one of
        ///        the result. for some of these zydis says that they read it, for others not
        [[nodiscard]] bool only_passes_upper_half(
            const ZydisDecodedInstruction& instruction, const std::size_t index ) noexcept {
            // a VEX form names the register apart from the one it writes. with two operands it is a load or a store
            const auto is_vex{ instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX };

            if ( index != ( is_vex ? 1U : 0U ) || ( is_vex && instruction.operand_count_visible < 3 ) )
                return false;

            switch ( instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_CVTSI2SD:
                case ZYDIS_MNEMONIC_VCVTSI2SD:
                case ZYDIS_MNEMONIC_CVTSI2SS:
                case ZYDIS_MNEMONIC_VCVTSI2SS:
                case ZYDIS_MNEMONIC_VCVTSD2SS:
                case ZYDIS_MNEMONIC_VCVTSS2SD:
                case ZYDIS_MNEMONIC_SQRTSD:
                case ZYDIS_MNEMONIC_VSQRTSD:
                case ZYDIS_MNEMONIC_SQRTSS:
                case ZYDIS_MNEMONIC_VSQRTSS:
                case ZYDIS_MNEMONIC_ROUNDSD:
                case ZYDIS_MNEMONIC_VROUNDSD:
                case ZYDIS_MNEMONIC_ROUNDSS:
                case ZYDIS_MNEMONIC_VROUNDSS:
                case ZYDIS_MNEMONIC_RCPSS:
                case ZYDIS_MNEMONIC_VRCPSS:
                case ZYDIS_MNEMONIC_RSQRTSS:
                case ZYDIS_MNEMONIC_VRSQRTSS:
                case ZYDIS_MNEMONIC_MOVHLPS:
                case ZYDIS_MNEMONIC_VMOVHLPS:
                case ZYDIS_MNEMONIC_MOVLPD:
                case ZYDIS_MNEMONIC_VMOVLPD:
                case ZYDIS_MNEMONIC_MOVLPS:
                case ZYDIS_MNEMONIC_VMOVLPS:
                case ZYDIS_MNEMONIC_VMOVSD:
                case ZYDIS_MNEMONIC_VMOVSS:    return true;
                default:                       return false;
            }
        }

        [[nodiscard]] c_register_set reads_of( const decoded_t& decoded ) noexcept {
            // a conditional write may leave the old value there, so that value matters too
            constexpr auto k_keeps{ ZYDIS_OPERAND_ACTION_MASK_READ | ZYDIS_OPERAND_ACTION_CONDWRITE };
            c_register_set out{ };

            for ( std::size_t index{ }; const auto& operand : decoded.operands( ) ) {
                const auto is_passed_on{ only_passes_upper_half( decoded.m_instruction, index++ ) };

                if ( operand.type == ZYDIS_OPERAND_TYPE_MEMORY )
                    out |= set_of( operand.mem.base ) | set_of( operand.mem.index );
                else if ( operand.type == ZYDIS_OPERAND_TYPE_REGISTER
                          && ( operand.actions & k_keeps ) != 0
                          && !is_passed_on )
                    out |= set_of( operand.reg.value );
            }

            return out;
        }

        /// @brief whether @p decoded is the VEX form of an operation on one number that passes the upper half of its
        ///        first source on to the result
        [[nodiscard]] bool is_vex_scalar( const decoded_t& decoded ) noexcept {
            switch ( decoded.m_instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_VADDSD:
                case ZYDIS_MNEMONIC_VADDSS:
                case ZYDIS_MNEMONIC_VCMPSD:
                case ZYDIS_MNEMONIC_VCMPSS:
                case ZYDIS_MNEMONIC_VDIVSD:
                case ZYDIS_MNEMONIC_VDIVSS:
                case ZYDIS_MNEMONIC_VMAXSD:
                case ZYDIS_MNEMONIC_VMAXSS:
                case ZYDIS_MNEMONIC_VMINSD:
                case ZYDIS_MNEMONIC_VMINSS:
                case ZYDIS_MNEMONIC_VMULSD:
                case ZYDIS_MNEMONIC_VMULSS:
                case ZYDIS_MNEMONIC_VSUBSD:
                case ZYDIS_MNEMONIC_VSUBSS: return true;
                default:                    return only_passes_upper_half( decoded.m_instruction, 1 );
            }
        }

        /// @brief whether @p decoded multiplies and adds one number. the upper half of the register it writes stays
        [[nodiscard]] bool is_scalar_fma( const decoded_t& decoded ) noexcept {
            return decoded.m_instruction.meta.isa_ext == ZYDIS_ISA_EXT_FMA && decoded.m_operands[ 1 ].size <= 64;
        }

        /// @brief whether the upper half of @p operand matters, vector register number @p source of those that
        ///        @p decoded reads
        [[nodiscard]] bool reads_upper_half(
            const decoded_t& decoded, const ZydisDecodedOperand& operand, const std::size_t source ) noexcept {
            // shuffles name the elements they take in their immediate, a part of it is for each source
            const auto takes{ [ by = decoded.m_instruction.raw.imm[ 0 ].value.u,
                                source ]( const ZyanU64 upper_of_first, const ZyanU64 upper_of_second ) {
                return ( by & ( source == 0 ? upper_of_first : upper_of_second ) ) != 0;
            } };

            switch ( decoded.m_instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_MOVLHPS:
                case ZYDIS_MNEMONIC_VMOVLHPS:
                case ZYDIS_MNEMONIC_PUNPCKLBW:
                case ZYDIS_MNEMONIC_VPUNPCKLBW:
                case ZYDIS_MNEMONIC_PUNPCKLWD:
                case ZYDIS_MNEMONIC_VPUNPCKLWD:
                case ZYDIS_MNEMONIC_PUNPCKLDQ:
                case ZYDIS_MNEMONIC_VPUNPCKLDQ:
                case ZYDIS_MNEMONIC_UNPCKLPS:
                case ZYDIS_MNEMONIC_VUNPCKLPS:
                case ZYDIS_MNEMONIC_PUNPCKLQDQ:
                case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
                case ZYDIS_MNEMONIC_UNPCKLPD:
                case ZYDIS_MNEMONIC_VUNPCKLPD:
                case ZYDIS_MNEMONIC_VUCOMISD:
                case ZYDIS_MNEMONIC_VUCOMISS:
                case ZYDIS_MNEMONIC_VBROADCASTSS: return false;
                // the second one says by how much
                case ZYDIS_MNEMONIC_PSLLW:
                case ZYDIS_MNEMONIC_VPSLLW:
                case ZYDIS_MNEMONIC_PSLLD:
                case ZYDIS_MNEMONIC_VPSLLD:
                case ZYDIS_MNEMONIC_PSLLQ:
                case ZYDIS_MNEMONIC_VPSLLQ:
                case ZYDIS_MNEMONIC_PSRLW:
                case ZYDIS_MNEMONIC_VPSRLW:
                case ZYDIS_MNEMONIC_PSRLD:
                case ZYDIS_MNEMONIC_VPSRLD:
                case ZYDIS_MNEMONIC_PSRLQ:
                case ZYDIS_MNEMONIC_VPSRLQ:
                case ZYDIS_MNEMONIC_PSRAW:
                case ZYDIS_MNEMONIC_VPSRAW:
                case ZYDIS_MNEMONIC_PSRAD:
                case ZYDIS_MNEMONIC_VPSRAD:      return source == 0;
                case ZYDIS_MNEMONIC_MOVHLPS:
                case ZYDIS_MNEMONIC_VMOVHLPS:    return source == 1;
                case ZYDIS_MNEMONIC_PUNPCKHBW:
                case ZYDIS_MNEMONIC_VPUNPCKHBW:
                case ZYDIS_MNEMONIC_PUNPCKHWD:
                case ZYDIS_MNEMONIC_VPUNPCKHWD:
                case ZYDIS_MNEMONIC_PUNPCKHDQ:
                case ZYDIS_MNEMONIC_VPUNPCKHDQ:
                case ZYDIS_MNEMONIC_UNPCKHPS:
                case ZYDIS_MNEMONIC_VUNPCKHPS:
                case ZYDIS_MNEMONIC_PUNPCKHQDQ:
                case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
                case ZYDIS_MNEMONIC_UNPCKHPD:
                case ZYDIS_MNEMONIC_VUNPCKHPD:   return true;
                case ZYDIS_MNEMONIC_SHUFPS:
                case ZYDIS_MNEMONIC_VSHUFPS:     return takes( 0x0A, 0xA0 );
                case ZYDIS_MNEMONIC_SHUFPD:
                case ZYDIS_MNEMONIC_VSHUFPD:     return takes( 0x01, 0x02 );
                case ZYDIS_MNEMONIC_PSHUFD:
                case ZYDIS_MNEMONIC_VPSHUFD:     return takes( 0xAA, 0 );
                default:                         return operand.size >= 128 && !is_vex_scalar( decoded ) && !is_scalar_fma( decoded );
            }
        }

        /// @brief see instruction_t::m_reads_upper
        [[nodiscard]] c_register_set upper_halves_read( const decoded_t& decoded ) noexcept {
            c_register_set out{ };

            for ( std::size_t source{ }; const auto& operand : decoded.operands( ) )
                if ( operand.type == ZYDIS_OPERAND_TYPE_REGISTER
                     && ( operand.actions & ZYDIS_OPERAND_ACTION_MASK_READ ) != 0
                     && register_of( operand.reg.value ).m_class == e_register_class::vector
                     && reads_upper_half( decoded, operand, source++ ) )
                    out |= set_of( operand.reg.value );

            return out;
        }

        [[nodiscard]] writes_t writes_of( const decoded_t& decoded ) noexcept {
            writes_t out{ };

            for ( const auto& operand : decoded.operands( ) )
                if ( operand.type == ZYDIS_OPERAND_TYPE_REGISTER
                     && ( operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ) != 0 )
                    out.m_registers |= set_of( operand.reg.value );

            if ( const auto* const flags{ decoded.m_instruction.cpu_flags }; flags != nullptr ) {
                const auto written{ flags->modified | flags->set_0 | flags->set_1 | flags->undefined };

                out.m_cf = ( written & ZYDIS_CPUFLAG_CF ) != 0;
                out.m_pf = ( written & ZYDIS_CPUFLAG_PF ) != 0;
                out.m_zf = ( written & ZYDIS_CPUFLAG_ZF ) != 0;
                out.m_sf = ( written & ZYDIS_CPUFLAG_SF ) != 0;
                out.m_of = ( written & ZYDIS_CPUFLAG_OF ) != 0;
                out.m_af = ( written & ZYDIS_CPUFLAG_AF ) != 0;
            }

            return out;
        }

        [[nodiscard]] e_repeat repeat_of( const ZydisDecodedInstruction& instruction ) noexcept {
            if ( ( instruction.attributes & ( ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE ) ) != 0 )
                return e_repeat::rep;

            return ( instruction.attributes & ZYDIS_ATTRIB_HAS_REPNE ) != 0 ? e_repeat::repne : e_repeat::none;
        }

        [[nodiscard]] e_segment segment_of( const ZydisDecodedInstruction& instruction ) noexcept {
            if ( ( instruction.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_FS ) != 0 )
                return e_segment::fs;

            return ( instruction.attributes & ZYDIS_ATTRIB_HAS_SEGMENT_GS ) != 0 ? e_segment::gs : e_segment::none;
        }

        [[nodiscard]] e_x87 classify_x87( const ZydisDecodedInstruction& instruction ) noexcept {
            constexpr std::uint8_t k_opcode_of_80_bits{ 0xDB };
            constexpr std::uint8_t k_opcode_of_registers{ 0xDD };

            if ( instruction.meta.isa_ext != ZYDIS_ISA_EXT_X87 )
                return e_x87::none;

            const auto in_memory{ instruction.raw.modrm.mod != 3 };
            const auto ten_bytes{ instruction.opcode == k_opcode_of_80_bits && in_memory };

            switch ( instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_FLD:
                    if ( ten_bytes )
                        return e_x87::load;

                    return in_memory ? e_x87::widen : e_x87::other;
                case ZYDIS_MNEMONIC_FSTP:
                    if ( ten_bytes )
                        return e_x87::store;
                    if ( in_memory )
                        return e_x87::narrow;

                    return instruction.opcode == k_opcode_of_registers && instruction.raw.modrm.rm == 0 ? e_x87::drop
                                                                                                        : e_x87::other;
                case ZYDIS_MNEMONIC_FCHS:   return e_x87::negate;
                case ZYDIS_MNEMONIC_FLDZ:   return e_x87::load_zero;
                case ZYDIS_MNEMONIC_FLD1:   return e_x87::load_one;
                case ZYDIS_MNEMONIC_FNINIT: return e_x87::reset;
                default:                    return e_x87::other;
            }
        }

        /// @brief whether it works on 128 bits at most, which is all that is kept of a vector register
        [[nodiscard]] bool fits_xmm( const ZydisDecodedInstruction& instruction ) noexcept {
            switch ( instruction.encoding ) {
                case ZYDIS_INSTRUCTION_ENCODING_LEGACY: return true;
                case ZYDIS_INSTRUCTION_ENCODING_VEX:    return instruction.avx.vector_length <= 128;
                default:                                return false;
            }
        }

        /// @brief extensions whose instructions only compute; the few that do more show it in their operands
        [[nodiscard]] bool is_computing_extension( const ZydisISAExt extension ) noexcept {
            switch ( extension ) {
                case ZYDIS_ISA_EXT_SSE:
                case ZYDIS_ISA_EXT_SSE2:
                case ZYDIS_ISA_EXT_SSE3:
                case ZYDIS_ISA_EXT_SSSE3:
                case ZYDIS_ISA_EXT_SSE4:
                case ZYDIS_ISA_EXT_AES:
                case ZYDIS_ISA_EXT_PCLMULQDQ:
                case ZYDIS_ISA_EXT_SHA:
                case ZYDIS_ISA_EXT_AVX:
                case ZYDIS_ISA_EXT_AVX2:
                case ZYDIS_ISA_EXT_AVXAES:
                case ZYDIS_ISA_EXT_F16C:
                case ZYDIS_ISA_EXT_FMA:
                case ZYDIS_ISA_EXT_BMI1:
                case ZYDIS_ISA_EXT_BMI2:
                case ZYDIS_ISA_EXT_LZCNT:     return true;
                default:                      return false;
            }
        }

        /// @brief see instruction_t::m_computes
        [[nodiscard]] bool only_computes( const decoded_t& decoded ) noexcept {
            const auto& instruction{ decoded.m_instruction };

            // the processor answers the same each time
            if ( instruction.mnemonic == ZYDIS_MNEMONIC_CPUID || instruction.mnemonic == ZYDIS_MNEMONIC_XGETBV )
                return true;

            if ( !is_computing_extension( instruction.meta.isa_ext ) || !fits_xmm( instruction ) )
                return false;

            auto writes{ false };

            for ( const auto& operand : decoded.operands( ) ) {
                const auto read{ ( operand.actions & ZYDIS_OPERAND_ACTION_MASK_READ ) != 0 };
                const auto written{ ( operand.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ) != 0 };

                if ( operand.type == ZYDIS_OPERAND_TYPE_MEMORY
                     && ( written || operand.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN ) )
                    return false;

                if ( operand.type != ZYDIS_OPERAND_TYPE_REGISTER )
                    continue;

                switch ( operand.reg.value ) {
                    case ZYDIS_REGISTER_MXCSR: break; // it only collects exception flags, which nobody reads
                    case ZYDIS_REGISTER_RFLAGS:
                        if ( read )
                            return false;

                        break;
                    case ZYDIS_REGISTER_RSP: return false;
                    default:
                        if ( set_of( operand.reg.value ).empty( ) )
                            return false;

                        writes = writes || written;
                }
            }

            return writes || writes_of( decoded ).m_zf;
        }

        /// @brief see instruction_t::m_upper_half_of
        [[nodiscard]] c_register_set upper_half_of( const decoded_t& decoded ) noexcept {
            const auto  operands{ decoded.operands( ) };
            const auto& instruction{ decoded.m_instruction };

            if ( instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX ) {
                if ( is_scalar_fma( decoded ) )
                    return set_of( operands[ 0 ].reg.value );

                return is_vex_scalar( decoded ) ? set_of( operands[ 1 ].reg.value ) : c_register_set{ };
            }

            switch ( instruction.mnemonic ) {
                // these write 64 bits, but it is the upper half they write
                case ZYDIS_MNEMONIC_MOVHPS:
                case ZYDIS_MNEMONIC_MOVHPD:
                case ZYDIS_MNEMONIC_MOVLHPS: return { };
                default:                     break;
            }

            const auto is_written_vector{ []( const ZydisDecodedOperand& o ) {
                return o.type == ZYDIS_OPERAND_TYPE_REGISTER
                    && ( o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ) != 0
                    && register_of( o.reg.value ).m_class == e_register_class::vector;
            } };

            const auto written{ std::ranges::find_if( operands, is_written_vector ) };

            return written != operands.end( )
                        && written->size <= 64
                        && std::ranges::count_if( operands, is_written_vector ) == 1
                     ? set_of( written->reg.value )
                     : c_register_set{ };
        }

        [[nodiscard]] bool is_undefined( const ZydisMnemonic mnemonic ) noexcept {
            return mnemonic == ZYDIS_MNEMONIC_UD0 || mnemonic == ZYDIS_MNEMONIC_UD1 || mnemonic == ZYDIS_MNEMONIC_UD2;
        }

        /// @brief see instruction_t::m_moves_mode
        [[nodiscard]] bool moves_mode( const ZydisMnemonic mnemonic ) noexcept {
            switch ( mnemonic ) {
                case ZYDIS_MNEMONIC_LDMXCSR:
                case ZYDIS_MNEMONIC_STMXCSR:
                case ZYDIS_MNEMONIC_VLDMXCSR:
                case ZYDIS_MNEMONIC_VSTMXCSR:
                case ZYDIS_MNEMONIC_FLDCW:
                case ZYDIS_MNEMONIC_FNSTCW:
                case ZYDIS_MNEMONIC_FNCLEX:   return true;
                default:                      return false;
            }
        }

        [[nodiscard]] operand_t translate(
            const ZydisDecodedInstruction& instruction, const ZydisDecodedOperand& source ) noexcept {
            operand_t out{ .m_size = source.size };

            switch ( source.type ) {
                case ZYDIS_OPERAND_TYPE_REGISTER:
                    out.m_kind     = e_operand_kind::reg;
                    out.m_register = register_of( source.reg.value );
                    break;
                case ZYDIS_OPERAND_TYPE_MEMORY:
                    out.m_kind         = e_operand_kind::memory;
                    out.m_base         = register_of( source.mem.base );
                    out.m_index        = register_of( source.mem.index );
                    out.m_scale        = source.mem.scale;
                    out.m_address_bits = instruction.address_width;
                    out.m_displacement = source.mem.disp.value;
                    break;
                case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                    out.m_kind        = e_operand_kind::immediate;
                    out.m_immediate   = source.imm.value.s;
                    out.m_is_relative = source.imm.is_relative != 0;
                    break;
                default: break;
            }

            return out;
        }

        /// @brief how many operands an instruction_t gets: the ones an assembler shows, and both of a string
        ///        instruction
        [[nodiscard]] std::uint8_t kept_operands(
            const e_mnemonic mnemonic, const ZydisDecodedInstruction& instruction ) noexcept {
            switch ( mnemonic ) {
                case e_mnemonic::movs:
                case e_mnemonic::stos:
                case e_mnemonic::cmps:
                case e_mnemonic::scas: return 2;
                default:               return std::min< std::uint8_t >( instruction.operand_count_visible, k_max_operands );
            }
        }

        /// @brief a VEX prefix alone does not make it one: mxcsr moves and the bit manipulation have it too
        [[nodiscard]] bool is_avx( const ZydisDecodedInstruction& instruction ) noexcept {
            return instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX
                && !moves_mode( instruction.mnemonic )
                && instruction.meta.isa_ext != ZYDIS_ISA_EXT_BMI1
                && instruction.meta.isa_ext != ZYDIS_ISA_EXT_BMI2;
        }

        /// @brief whether the memory it goes to is exactly its visible operand: no mask, no list of addresses, no
        ///        implicit operand and no segment base
        [[nodiscard]] bool has_plain_memory( const decoded_t& decoded ) noexcept {
            switch ( decoded.m_instruction.mnemonic ) {
                case ZYDIS_MNEMONIC_VMASKMOVPS:
                case ZYDIS_MNEMONIC_VMASKMOVPD:
                case ZYDIS_MNEMONIC_VPMASKMOVD:
                case ZYDIS_MNEMONIC_VPMASKMOVQ: return false;
                default:                        break;
            }

            return std::ranges::all_of( decoded.operands( ), []( const ZydisDecodedOperand& o ) {
                return o.type != ZYDIS_OPERAND_TYPE_MEMORY
                    || ( o.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN
                         && o.mem.type == ZYDIS_MEMOP_TYPE_MEM
                         && ( o.mem.segment == ZYDIS_REGISTER_DS || o.mem.segment == ZYDIS_REGISTER_SS ) );
            } );
        }

        [[nodiscard]] bool has_memory_operand( const ZydisDecodedInstruction& instruction ) noexcept {
            return ( instruction.attributes & ZYDIS_ATTRIB_HAS_MODRM ) != 0 && instruction.raw.modrm.mod != 3;
        }

        /// @brief insertps takes the element its immediate names from a register, but the only one there is from memory
        [[nodiscard]] bool picks_from_register( const ZydisDecodedInstruction& instruction ) noexcept {
            constexpr ZyanU64 k_picked{ 0xC0 };

            return ( instruction.mnemonic == ZYDIS_MNEMONIC_INSERTPS
                     || instruction.mnemonic == ZYDIS_MNEMONIC_VINSERTPS )
                && ( instruction.raw.imm[ 0 ].value.u & k_picked ) != 0;
        }

        /// @brief the instruction at the start of @p code with another r/m operand, one without sib and displacement
        /// @param mod_rm of one of the low eight registers: the prefixes stop extending it
        [[nodiscard]] std::vector< std::uint8_t > with_operand(
            const std::span< const std::uint8_t > code,
            const ZydisDecodedInstruction&        instruction,
            const std::uint8_t                    mod_rm ) {
            constexpr std::uint8_t k_reg{ 0x38 };
            constexpr std::uint8_t k_rex_without_xb{ 0xFC };
            constexpr std::uint8_t k_vex_without_xb{ 0x60 }; // VEX has them inverted

            const auto at{ instruction.raw.modrm.offset };

            std::vector< std::uint8_t > out{ std::from_range, code.first( at ) };

            if ( ( instruction.attributes & ZYDIS_ATTRIB_HAS_REX ) != 0 )
                out[ instruction.raw.rex.offset ] &= k_rex_without_xb;

            // a two-byte VEX prefix has neither bit
            if ( instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX && instruction.raw.vex.size == 3 )
                out[ instruction.raw.vex.offset + std::size_t{ 1 } ] |= k_vex_without_xb;

            out.push_back( static_cast< std::uint8_t >( ( code[ at ] & k_reg ) | mod_rm ) );

            for ( const auto& immediate : instruction.raw.imm )
                if ( immediate.size != 0 )
                    out.append_range( code.subspan( immediate.offset, immediate.size / 8 ) );

            return out;
        }

    } // namespace

    std::optional< instruction_t > decode( const std::span< const std::uint8_t > bytes ) noexcept {
        const auto decoded{ decode_fully( bytes ) };

        if ( !decoded )
            return std::nullopt;

        const auto& instruction{ decoded->m_instruction };
        const auto  described{ !names_other_register( *decoded ) };
        const auto  mnemonic{ described ? classify( instruction ) : e_mnemonic::other };
        const auto  vector{ described ? classify_vector( instruction ) : e_vector_op::none };
        const auto  vex{ vector != e_vector_op::none && instruction.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX };
        const auto  computes{ only_computes( *decoded ) };

        instruction_t out{
            .m_mnemonic      = mnemonic,
            .m_length        = instruction.length,
            .m_operand_bits  = instruction.operand_width,
            .m_operand_count = kept_operands( mnemonic, instruction ),
            .m_flow          = classify_flow( instruction.meta.category ),
            .m_condition     = condition_of( mnemonic, instruction.opcode ),
            .m_repeat        = repeat_of( instruction ),
            .m_segment       = segment_of( instruction ),
            .m_locked        = ( instruction.attributes & ZYDIS_ATTRIB_HAS_LOCK ) != 0,
            .m_vector        = vector,
            .m_vex           = vex,
            .m_wide          = vex && instruction.avx.vector_length == 256,
            .m_zeroes_upper  = instruction.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER,
            .m_avx           = is_avx( instruction ),
            .m_x87           = classify_x87( instruction ),
            .m_computes      = computes,
            .m_upper_half_of = computes ? upper_half_of( *decoded ) : c_register_set{ },
            .m_undefined     = is_undefined( instruction.mnemonic ),
            .m_moves_mode    = moves_mode( instruction.mnemonic ),
            .m_relative      = relative_field( instruction ),
            .m_reads         = reads_of( *decoded ),
            .m_reads_upper   = upper_halves_read( *decoded ),
            .m_writes        = writes_of( *decoded ),
        };

        std::ranges::transform(
            decoded->operands( ).first( out.m_operand_count ), out.m_operands.begin( ),
            [ & ]( const ZydisDecodedOperand& operand ) { return translate( instruction, operand ); } );

        return out;
    }

    std::optional< std::vector< std::uint8_t > > with_register(
        const std::span< const std::uint8_t > bytes, const std::uint8_t reg ) {
        constexpr std::uint8_t k_direct{ 0xC0 };

        const auto was{ decode_fully( bytes ) };

        if ( !was
             || reg >= 8
             || !fits_xmm( was->m_instruction )
             || !has_memory_operand( was->m_instruction )
             || picks_from_register( was->m_instruction ) )
            return std::nullopt;

        auto       out{ with_operand( bytes, was->m_instruction, k_direct | reg ) };
        const auto now{ decode_fully( out ) };

        // the register form of some is another instruction (movlps, movhlps), or has one more operand
        if ( !now
             || now->m_instruction.length != out.size( )
             || now->m_instruction.mnemonic != was->m_instruction.mnemonic
             || now->m_instruction.operand_count_visible != was->m_instruction.operand_count_visible )
            return std::nullopt;

        return out;
    }

    std::optional< detached_t > detach( const std::span< const std::uint8_t > bytes ) {
        const auto decoded{ decode_fully( bytes ) };

        if ( !decoded || !is_avx( decoded->m_instruction ) || !has_plain_memory( *decoded ) )
            return std::nullopt;

        c_register_set used{ };
        detached_t     out{ };

        for ( const auto& o : decoded->operands( ) )
            if ( o.type == ZYDIS_OPERAND_TYPE_REGISTER )
                used |= set_of( o.reg.value );
            else if ( o.type == ZYDIS_OPERAND_TYPE_MEMORY )
                out.m_stores = ( o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE ) != 0;

        if ( used.has_gpr( k_rsp ) )
            return std::nullopt;

        if ( !has_memory_operand( decoded->m_instruction ) ) {
            out.m_code.assign_range( bytes.first( decoded->m_instruction.length ) );
            return out;
        }

        // as a base rsp stands for a sib byte and rbp for a bare displacement. there is always another one free: no AVX
        // instruction uses more than two general registers
        while ( out.m_base == k_rsp || out.m_base == k_rbp || used.has_gpr( out.m_base ) )
            ++out.m_base;

        out.m_code = with_operand( bytes, decoded->m_instruction, out.m_base );

        return out;
    }

} // namespace devmp::arch::x64
