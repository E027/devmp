#include "steps.hpp"

#include <bit>
#include <tuple>

#include "arch/registers.hpp"

namespace devmp::emulation {

    void c_steps::push_back( const step_t& step ) {
        // the step itself goes in last: if memory runs out on the way, everything appended so far can still be read
        packed_t packed{ step.m_address, 0, 0 };

        if ( m_steps.size( ) % k_block == 0 )
            m_blocks.push_back( { step.m_gpr, m_values.size( ) } );
        else
            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                if ( step.m_gpr[ r ] != m_last[ r ] ) {
                    m_values.push_back( step.m_gpr[ r ] );
                    packed.m_changed = static_cast< std::uint16_t >( packed.m_changed | ( 1U << r ) );
                }

        // runs for every recorded instruction, so a small direct-mapped table comes before the map
        const code_t code{ step.m_address, step.m_length, step.m_bytes };
        auto&        recent{ m_recent[ step.m_address.value( ) % m_recent.size( ) ] };

        if ( recent != 0 && m_codes[ recent - 1 ] == code ) {
            packed.m_code = recent - 1;
        }
        else if ( const auto known{ m_code_at.find( step.m_address ) };
                  known != m_code_at.end( ) && m_codes[ known->second ] == code ) {
            packed.m_code = known->second;
        }
        else {
            packed.m_code = static_cast< std::uint32_t >( m_codes.size( ) );
            m_codes.push_back( code );

            m_code_at[ step.m_address ] = packed.m_code;
        }

        recent = packed.m_code + 1;

        m_steps.push_back( packed );

        m_last = step.m_gpr;
    }

    void c_steps::copy_code( const std::size_t i, step_t& step ) const {
        const auto& code{ m_codes[ m_steps[ i ].m_code ] };

        step.m_address = code.m_address;
        step.m_length  = code.m_length;
        step.m_bytes   = code.m_bytes;
    }

    std::size_t c_steps::apply( const std::uint16_t changed, std::size_t value, arch::gprs_t& gpr ) const {
        for ( auto left{ static_cast< unsigned >( changed ) }; left != 0; left &= left - 1 )
            gpr[ static_cast< std::size_t >( std::countr_zero( left ) ) ] = m_values[ value++ ];

        return value;
    }

    std::size_t c_steps::rebuild( const std::size_t i, arch::gprs_t& gpr ) const {
        const auto& block{ m_blocks[ i / k_block ] };
        auto        value{ block.m_values };
        gpr = block.m_gpr;

        for ( auto step{ i - i % k_block + 1 }; step <= i; ++step )
            value = apply( m_steps[ step ].m_changed, value, gpr );

        return value;
    }

    std::size_t c_steps::read( const std::size_t i, step_t& step ) const {
        copy_code( i, step );
        return rebuild( i, step.m_gpr );
    }

    std::size_t c_steps::next( const std::size_t i, const std::size_t value, step_t& step ) const {
        if ( i % k_block == 0 )
            return read( i, step );

        copy_code( i, step );
        return apply( m_steps[ i ].m_changed, value, step.m_gpr );
    }

    step_t c_steps::operator[]( const std::size_t i ) const {
        step_t out{ };
        std::ignore = read( i, out );
        return out;
    }

    std::uint64_t c_steps::gpr( const std::size_t i, const std::size_t r ) const {
        arch::gprs_t out{ };
        std::ignore = rebuild( i, out );
        return out[ r ];
    }

    bool c_steps::same_instruction( const std::size_t i, const c_steps& other, const std::size_t j ) const {
        return m_codes[ code( i ) ] == other.m_codes[ other.code( j ) ];
    }

    std::size_t c_steps::bytes( ) const noexcept {
        return m_steps.capacity( ) * sizeof( packed_t )
             + m_codes.capacity( ) * sizeof( code_t )
             + m_code_at.size( ) * ( sizeof( std::uint64_t ) + sizeof( std::uint32_t ) + 2 * sizeof( void* ) )
             + m_blocks.capacity( ) * sizeof( block_t )
             + m_values.capacity( ) * sizeof( std::uint64_t );
    }

    const step_t& c_steps_cursor::at( const std::size_t i ) {
        if ( m_read && i == m_at )
            return m_step;

        const auto& whole{ m_steps.whole( ) };
        const auto  at{ m_steps.index( i ) };

        m_value = m_read && i == m_at + 1 ? whole.next( at, m_value, m_step ) : whole.read( at, m_step );
        m_at    = i;
        m_read  = true;
        return m_step;
    }

} // namespace devmp::emulation
