#include "registers.hpp"

#include "symbolic/expr/value.hpp"

namespace devmp::arch::x64 {

    using symbolic::c_value;

    /// @brief a constant at full register width
    [[nodiscard]] static c_value whole( symbolic::c_arena& arena, const std::uint64_t v ) {
        return c_value::number( arena, v, 8 );
    }

    symbolic::id_t c_registers::read( symbolic::c_arena& arena, const gpr_view_t view ) const {
        // ah, ch, dh and bh are bits 8-15 of their register
        const c_value full{ arena, m_values[ view.m_index ] };
        const auto    field{ view.m_bit_offset != 0 ? full >> whole( arena, view.m_bit_offset ) : full };

        return field.as( static_cast< std::uint8_t >( view.m_bits / 8 ) ).id( );
    }

    void c_registers::write( symbolic::c_arena& arena, const gpr_view_t view, const symbolic::id_t value ) {
        const auto    bytes{ static_cast< std::uint8_t >( view.m_bits / 8 ) };
        const c_value in{ arena, value };
        auto&         full{ m_values[ view.m_index ] };

        if ( view.m_bit_offset == 0 && bytes >= 4 ) {
            // a 4-byte expression already reads as zero above its width
            full = in.as( bytes >= 8 ? std::uint8_t{ 8 } : std::uint8_t{ 4 } ).id( );
            return;
        }

        const auto field{ symbolic::width_mask( bytes ) << view.m_bit_offset };
        const auto keep{ c_value{ arena, full } & whole( arena, ~field ) };
        const auto wide{ in.as( 8 ) };
        const auto put{ ( view.m_bit_offset != 0 ? wide << view.m_bit_offset : wide ) & field };

        full = ( keep | put ).id( );
    }

} // namespace devmp::arch::x64
