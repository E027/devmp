#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "arch/x64/execute.hpp"
#include "arch/x64/instruction.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "arch/x64/memory.hpp"
#include "arch/x64/registers.hpp"
#include "binary/address.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::arch::x64 {

    /// @brief registers, flags and stack depth of a symbolic machine. memory, the contents of the stack and control
    ///        flow are left to the class derived from it
    class c_machine_base : public c_machine {
    public:
        explicit c_machine_base( symbolic::c_arena& arena ) : m_arena{ arena } {}

        symbolic::c_arena&                 m_arena;
        const snapshot_t*                  m_memory{ }; ///< what the run saw, or null
        c_registers                        m_gpr{ };
        std::array< symbolic::id_t, 32 >   m_xmm{ }; ///< (low, high) halves of xmm0 to xmm15; k_none: unknown
        flags_t                            m_flags{ };
        std::int64_t                       m_rsp_off{ };   ///< rsp minus the rsp at the entry
        std::optional< binary::c_address > m_entry_rsp{ }; ///< none: rsp stays symbolic
        const instruction_t*               m_cur_dec{ };   ///< the one being executed

        /// @brief sets every general register to its @p initial expression, else to the constant @p fixed has for its
        ///        name, else to a symbol of that name
        void seed_registers(
            std::span< const char* const >                          names,
            const std::unordered_map< std::string, std::uint64_t >& fixed,
            const std::array< symbolic::id_t, 16 >&                 initial );

        [[nodiscard]] symbolic::id_t read_reg( const gpr_view_t view ) { return m_gpr.read( m_arena, view ); }

        void write_reg( gpr_view_t view, symbolic::id_t value );

        /// @brief none if @p op is not a general register: what that reads as is up to the caller
        [[nodiscard]] std::optional< symbolic::id_t > read_register_operand( const operand_t& op );

        [[nodiscard]] symbolic::c_arena& arena( ) override { return m_arena; }

        [[nodiscard]] flags_t& flags( ) override { return m_flags; }

        [[nodiscard]] symbolic::c_value read_register( const gpr_view_t view ) override {
            return { m_arena, read_reg( view ) };
        }

        [[nodiscard]] symbolic::c_value read_xmm( const std::uint8_t reg, const std::uint8_t half ) override {
            // an unknown becomes a fixed one when it is first read, so that xor x, x is 0
            auto& v{ m_xmm[ ( reg * 2U ) + half ] };

            if ( v == symbolic::k_none )
                v = m_arena.unknown( 8 );

            return { m_arena, v };
        }

        void write_xmm( const std::uint8_t reg, const std::uint8_t half, const symbolic::c_value value ) override {
            m_xmm[ ( reg * 2U ) + half ] = value.as( 8 ).id( );
        }

        void write_register( const gpr_view_t view, const symbolic::c_value value ) override {
            write_reg( view, value.id( ) );
        }

        /// @brief also updates the rsp register if the entry rsp is known, because the next mov or lea may read it
        void move_rsp( std::int64_t delta ) override;

        /// @brief unknown if the flags do not tell
        [[nodiscard]] symbolic::c_value condition( e_condition cond ) override;

        /// @brief makes everything @p dec may write unknown, except memory
        void unmodelled( const instruction_t& dec ) override;
    };

} // namespace devmp::arch::x64
