#include "memory.hpp"

#include "symbolic/expr/value.hpp"

namespace devmp::arch::x64 {

    void c_memory::store( const binary::c_address address, const symbolic::id_t value, const std::uint8_t size ) {
        for ( std::uint8_t i{ }; i < size; ++i )
            m_cells[ address + i ] = { value, i };
    }

    const byte_cell_t* c_memory::find( const binary::c_address address ) const noexcept {
        const auto it{ m_cells.find( address ) };
        return it == m_cells.end( ) ? nullptr : &it->second;
    }

    symbolic::id_t c_memory::load(
        symbolic::c_arena&                   arena,
        const binary::c_address              address,
        const std::uint8_t                   size,
        const std::optional< std::uint64_t > fill ) const {
        const auto* const at_start{ find( address ) };

        const auto first{ at_start != nullptr ? *at_start : byte_cell_t{ .m_source = symbolic::k_none } };

        std::uint8_t stored{ };
        std::uint8_t in_order{ }; // bytes n, n + 1, .. of the expression the first one is from

        for ( std::uint8_t i{ }; i < size; ++i )
            if ( const auto* const cell{ find( address + i ) }; cell != nullptr ) {
                ++stored;

                if ( cell->m_source == first.m_source && cell->m_byte == first.m_byte + i )
                    ++in_order;
            }

        if ( stored == 0 || ( stored < size && !fill ) )
            return symbolic::k_none;

        if ( in_order == size && first.m_source != symbolic::k_none ) {
            const auto width{ arena.at( first.m_source ).m_width };

            if ( first.m_byte == 0 && width == size )
                return first.m_source;

            if ( first.m_byte + size <= width ) {
                const auto wide{ symbolic::c_value{ arena, first.m_source }.as( 8 ) };

                return ( first.m_byte == 0 ? wide : wide >> first.m_byte * 8 ).as( size ).id( );
            }
        }

        // a byte is shifted down at full width and cut last: a shift takes its count modulo the operand's width
        auto result{ symbolic::c_value::number( arena, 0, 8 ) };

        for ( std::uint8_t i{ }; i < size; ++i ) {
            const auto* const cell{ find( address + i ) };

            const auto byte{ cell != nullptr
                                 ? symbolic::c_value{ arena, cell->m_source }.as( 8 ) >> cell->m_byte * 8 & 0xFF
                                 : result.same_width( *fill >> i * 8 & 0xFF ) };

            result |= byte << i * 8;
        }

        return result.as( size ).id( );
    }

} // namespace devmp::arch::x64
