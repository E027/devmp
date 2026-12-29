#include "machine.hpp"

#include "arch/registers.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/instruction.hpp"

namespace devmp::arch::x64 {

    void c_machine_base::seed_registers(
        const std::span< const char* const >                    names,
        const std::unordered_map< std::string, std::uint64_t >& fixed,
        const std::array< symbolic::id_t, 16 >&                 initial ) {
        for ( std::uint8_t i{ }; i < 16; ++i ) {
            const std::string name{ names[ i ] };
            const auto        it{ fixed.find( name ) };
            m_gpr[ i ] = it != fixed.end( ) ? m_arena.constant( it->second, 8 ) : m_arena.symbol( name, 8 );

            if ( initial[ i ] != symbolic::k_none )
                m_gpr[ i ] = m_arena.extract( initial[ i ], 8 );
        }
    }

    void c_machine_base::write_reg( const gpr_view_t view, const symbolic::id_t value ) {
        m_gpr.write( m_arena, view, value );
    }

    std::optional< symbolic::id_t > c_machine_base::read_register_operand( const operand_t& op ) {
        if ( const auto r{ op.m_register.gpr( ) } )
            return read_reg( *r );

        return std::nullopt;
    }

    void c_machine_base::move_rsp( const std::int64_t delta ) {
        m_rsp_off += delta;

        if ( m_entry_rsp )
            m_gpr[ k_rsp ] =
                m_arena.constant( ( *m_entry_rsp + static_cast< std::uint64_t >( m_rsp_off ) ).value( ), 8 );
    }

    symbolic::c_value c_machine_base::condition( const e_condition cond ) {
        const auto known{ x64::condition( m_arena, m_flags, cond ) };

        return known ? *known : symbolic::c_value::unknown( m_arena, 1 );
    }

    void c_machine_base::unmodelled( const instruction_t& dec ) {
        const auto& writes{ dec.m_writes };
        auto        unknown{ writes.m_registers };

        // a partial destination like al: the rest of the register stays known
        if ( const auto& to{ dec.m_operands[ 0 ] }; dec.m_operand_count >= 1 && to.m_kind == e_operand_kind::reg )
            if ( const auto view{ to.m_register.gpr( ) }; view && unknown.has_gpr( view->m_index ) ) {
                write_reg( *view, m_arena.unknown( 8 ) );
                unknown = unknown - c_register_set::gpr( view->m_index );
            }

        for ( std::size_t i{ }; i < c_registers::k_count; ++i ) {
            if ( unknown.has_gpr( i ) )
                m_gpr[ i ] = m_arena.unknown( 8 );

            if ( unknown.has_xmm( i ) )
                m_xmm[ i * 2 ] = m_xmm[ i * 2 + 1 ] = symbolic::k_none;
        }

        if ( m_flags.m_known ) {
            const auto forget{ [ & ]( symbolic::id_t& flag, const bool written ) {
                if ( written )
                    flag = m_arena.unknown( 1 );
            } };

            forget( m_flags.m_cf, writes.m_cf );
            forget( m_flags.m_pf, writes.m_pf );
            forget( m_flags.m_zf, writes.m_zf );
            forget( m_flags.m_sf, writes.m_sf );
            forget( m_flags.m_of, writes.m_of );
            forget( m_flags.m_af, writes.m_af );
        }
    }

} // namespace devmp::arch::x64
