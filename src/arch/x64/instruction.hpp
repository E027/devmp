#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include "arch/registers.hpp"

namespace devmp::arch::x64 {

    inline constexpr std::size_t k_max_length{ 15 }; ///< of an instruction

    /// @brief only those somebody looks at, all the others are @c other
    enum class e_mnemonic : std::uint8_t {
        mov,
        movzx,
        movsx,
        lea,
        jmp,
        call,
        ret,
        imul,
        test,
        add,
        sub,
        bit_and,
        bit_or,
        bit_xor,
        shl,
        shr,
        sar,
        rol,
        ror,
        neg,
        bit_not,
        inc,
        dec,
        mul,
        div,
        idiv,
        sbb,
        adc,
        xchg,
        xadd,
        bswap,
        cmp,
        push,
        pop,
        pushfq,
        popfq,
        movsxd,
        jcc, ///< the condition is in instruction_t::m_condition, for setcc and cmovcc too
        setcc,
        cmovcc,
        cpuid,
        rdtsc,
        xgetbv,
        nop,
        mfence,
        sfence,
        bt,
        bts,
        btr,
        btc,
        bsf,
        bsr,
        tzcnt,
        lzcnt,
        popcnt,
        rcl,
        rcr,
        shld,
        shrd,
        cmpxchg,
        cdqe, ///< cbw and cwde too, see instruction_t::m_operand_bits
        cqo,  ///< cwd and cdq too
        lahf,
        sahf,
        clc,
        stc,
        cmc,
        movs, ///< like the three below one element of m_operand_bits; m_repeat tells if it repeats
        stos,
        cmps,
        scas,
        other,
    };

    enum class e_control_flow : std::uint8_t {
        none,
        conditional_branch, ///< jcc, loop and jrcxz
        unconditional_branch,
        call,
        ret,       ///< iret too
        interrupt, ///< int, int3, into
    };

    /// @brief the low four bits of the opcode of jcc, setcc and cmovcc. bit 0 inverts a condition
    enum class e_condition : std::uint8_t {
        overflow,         ///< o
        no_overflow,      ///< no
        below,            ///< b, c, nae
        above_or_equal,   ///< ae, nb, nc
        equal,            ///< e, z
        not_equal,        ///< ne, nz
        below_or_equal,   ///< be, na
        above,            ///< a, nbe
        sign,             ///< s
        no_sign,          ///< ns
        parity,           ///< p, pe
        no_parity,        ///< np, po
        less,             ///< l, nge
        greater_or_equal, ///< ge, nl
        less_or_equal,    ///< le, ng
        greater,          ///< g, nle

        none, ///< not a conditional instruction
    };

    enum class e_operand_kind : std::uint8_t {
        none,
        reg,
        memory, ///< base + index * scale + displacement
        immediate,
    };

    /// @brief the modelled SSE instructions. the VEX forms are the same ones, see m_vex and m_wide
    enum class e_vector_op : std::uint8_t {
        none,
        movd,
        movq,
        movdqa,
        movdqu,
        movaps,
        movups,
        movss, ///< from memory it clears the rest of the register, from a register it keeps it; movsd too
        movsd,
        movapd,
        movupd,
        movlps, ///< movlpd too
        movhps, ///< movhpd too
        movlhps,
        movhlps,
        pxor,
        xorps,
        xorpd,
        por,
        orps,
        pand,
        andps,
        pandn,
        andnps,
        paddb,
        paddw,
        paddd,
        paddq,
        psubb,
        psubw,
        psubd,
        psubq,
        pmulld,
        pmuludq,
        pshufd,
        punpcklbw,
        punpcklwd,
        punpckldq,
        punpcklqdq,
        punpckhdq,
        punpckhqdq,
        psrldq,
        pslldq,
        psrlw,
        psrld,
        psrlq,
        psllw,
        pslld,
        psllq,
        pcmpeqb,
        pcmpeqw,
        pcmpeqd,
        pmovmskb,
        pminub,
        pshufb,
        psadbw,
    };

    /// @brief whether it does nothing but copy a whole vector
    [[nodiscard]] constexpr bool moves_whole( const e_vector_op op ) noexcept {
        using enum e_vector_op;

        return op == movdqa || op == movdqu || op == movaps || op == movups || op == movapd || op == movupd;
    }

    /// @brief x87 instructions that only move or negate one value, the rest is @c other
    enum class e_x87 : std::uint8_t {
        none,
        load,      ///< fld m80
        load_zero, ///< fldz
        load_one,  ///< fld1
        store,     ///< fstp m80
        drop,      ///< fstp st0
        negate,    ///< fchs
        widen,     ///< fld m32, fld m64
        narrow,    ///< fstp m32, fstp m64
        reset,     ///< fninit
        other,
    };

    enum class e_repeat : std::uint8_t {
        none,
        rep,   ///< while rcx is not 0; cmps and scas also stop at a difference
        repne, ///< cmps and scas stop at a match
    };

    /// @brief the segments that have a base in long mode
    enum class e_segment : std::uint8_t {
        none,
        fs,
        gs,
    };

    /// @brief a part of a general register
    struct gpr_view_t {
        std::uint8_t m_index{ };      ///< 0 = rax, 15 = r15
        std::uint8_t m_bits{ };       ///< 8, 16, 32 or 64
        std::uint8_t m_bit_offset{ }; ///< 8 for ah, ch, dh and bh

        [[nodiscard]] static constexpr gpr_view_t of( const e_gpr r, const std::uint16_t bits = 64 ) noexcept {
            return { static_cast< std::uint8_t >( r ), static_cast< std::uint8_t >( bits ), 0 };
        }
    };

    enum class e_register_class : std::uint8_t {
        none,
        general,
        vector, ///< xmm, ymm or zmm
        instruction_pointer,
        other, ///< a segment, control or mmx register and so on
    };

    struct register_t {
        e_register_class m_class{ };
        std::uint8_t     m_index{ }; ///< within its class, as encodings number them
        std::uint16_t    m_bits{ };
        std::uint8_t     m_bit_offset{ }; ///< 8 for ah, ch, dh and bh

        [[nodiscard]] constexpr bool is_valid( ) const noexcept { return m_class != e_register_class::none; }

        /// @brief none if it is not a general register
        [[nodiscard]] constexpr std::optional< gpr_view_t > gpr( ) const noexcept {
            return m_class == e_register_class::general
                     ? std::optional{ gpr_view_t{ m_index, static_cast< std::uint8_t >( m_bits ), m_bit_offset } }
                     : std::nullopt;
        }

        /// @brief its number if it is one of xmm0 to xmm15
        [[nodiscard]] constexpr std::optional< std::uint8_t > xmm( ) const noexcept {
            return m_class == e_register_class::vector && m_bits == 128 && m_index < 16 ? std::optional{ m_index }
                                                                                        : std::nullopt;
        }

        /// @brief its number if it is one of ymm0 to ymm15 or the lower half of one
        [[nodiscard]] constexpr std::optional< std::uint8_t > ymm( ) const noexcept {
            const auto is_one{ m_class == e_register_class::vector && m_bits == 256 && m_index < 16 };

            return is_one ? std::optional{ m_index } : xmm( );
        }

        [[nodiscard]] constexpr bool operator==( const register_t& ) const noexcept = default;
    };

    /// @brief one operand. @c m_kind tells which fields are set
    struct operand_t {
        e_operand_kind m_kind{ };
        std::uint16_t  m_size{ };         ///< in bits
        register_t     m_register{ };     ///< reg
        register_t     m_base{ };         ///< memory
        register_t     m_index{ };        ///< memory
        std::uint8_t   m_scale{ };        ///< memory
        std::uint8_t   m_address_bits{ }; ///< memory: the address is cut to that many bits, 64 or 32
        std::int64_t   m_displacement{ }; ///< memory: counted from the next instruction if rip_relative( )
        std::int64_t   m_immediate{ };    ///< immediate
        bool           m_is_relative{ };  ///< immediate: the distance of a branch from the next instruction

        [[nodiscard]] constexpr std::uint8_t bytes( ) const noexcept {
            return static_cast< std::uint8_t >( m_size / 8 );
        }

        [[nodiscard]] constexpr bool rip_relative( ) const noexcept {
            return m_base.m_class == e_register_class::instruction_pointer;
        }
    };

    /// @brief a part of an encoding, in bytes
    struct field_t {
        std::uint8_t m_offset{ }; ///< from the start of the instruction
        std::uint8_t m_size{ };   ///< 0 if there is no such field
    };

    /// @brief everything an instruction may change, its operands or not, even if only in part or under a condition
    struct writes_t {
        c_register_set m_registers{ }; ///< an xmm register stands for the whole ymm
        bool           m_cf{ };
        bool           m_pf{ };
        bool           m_zf{ };
        bool           m_sf{ };
        bool           m_of{ };
        bool           m_af{ };
    };

    /// @brief the few instructions with more operands lose the last ones
    inline constexpr std::size_t k_max_operands{ 4 };

    /// @brief a decoded instruction. it has no bytes on purpose: whatever the encoding says is in a field here, so only
    ///        the decoder has to know encodings
    struct instruction_t {
        e_mnemonic                              m_mnemonic{ e_mnemonic::other };
        std::uint8_t                            m_length{ };       ///< in bytes
        std::uint8_t                            m_operand_bits{ }; ///< 8, 16, 32 or 64, after prefixes
        std::uint8_t                            m_operand_count{ };
        std::array< operand_t, k_max_operands > m_operands{ };
        e_control_flow                          m_flow{ };
        e_condition                             m_condition{ e_condition::none }; ///< for jcc, setcc and cmovcc
        e_repeat                                m_repeat{ };
        e_segment                               m_segment{ };
        bool                                    m_locked{ };

        e_vector_op m_vector{ }; ///< an SSE instruction, m_mnemonic is other then
        bool        m_vex{ };    ///< m_vector in its VEX form, dst = src1 op src2
        bool        m_wide{ };   ///< with 256 bits, each half of which is computed like 128

        bool m_zeroes_upper{ }; ///< vzeroupper, a nop for a machine that only has xmm

        /// a VEX instruction on vector registers. Unicorn runs the SSE instruction it resembles instead
        bool m_avx{ };

        e_x87 m_x87{ }; ///< m_mnemonic is other then

        /// what it writes depends only on the registers and memory it reads and on the rounding mode. set for SSE and
        /// later extensions up to 128 bits, and for cpuid and xgetbv
        bool m_computes{ };

        /// only with m_computes: the register whose upper half the result has, if it is just passed on. for scalar
        /// arithmetic that is the register it writes, the rest of which stays, and in the VEX form the first source
        c_register_set m_upper_half_of{ };

        bool m_undefined{ }; ///< ud0, ud1 or ud2

        /// it loads or stores the floating-point mode: mxcsr or the x87 control word
        bool m_moves_mode{ };

        /// @brief the distance in a branch or in a rip-relative operand, counted from the end of the instruction. it
        ///        has to change when the instruction is moved, and no instruction has two of them
        field_t m_relative{ };

        /// @brief registers whose old value matters, implicit ones and those of an address included, and the target of
        ///        a conditional write. one of which only the upper half stays is not in it, see m_upper_half_of
        c_register_set m_reads{ };

        /// @brief the xmm registers whose upper half matters too, not only the lower one. if all that happens to it is
        ///        that it is passed on, see m_upper_half_of
        c_register_set m_reads_upper{ };
        writes_t       m_writes{ };

        /// @brief whether the fields say all that it reads and writes. they do not for a system call, for example
        [[nodiscard]] constexpr bool is_known( ) const noexcept {
            return m_mnemonic != e_mnemonic::other
                || m_vector != e_vector_op::none
                || m_x87 != e_x87::none
                || m_computes;
        }

        [[nodiscard]] constexpr std::span< const operand_t > operands( ) const noexcept {
            return std::span{ m_operands }.first( m_operand_count );
        }

        /// @brief a ret, or a jmp through a register or memory
        [[nodiscard]] constexpr bool jumps_to_value( ) const noexcept {
            return m_flow == e_control_flow::ret
                || ( m_flow == e_control_flow::unconditional_branch
                     && m_operand_count != 0
                     && m_operands[ 0 ].m_kind != e_operand_kind::immediate );
        }
    };

} // namespace devmp::arch::x64
