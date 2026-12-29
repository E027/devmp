#include "caller.hpp"

#include <cstddef>

#include "arch/calling_convention.hpp"

namespace devmp::emulation {

    c_caller::c_caller( const c_machine& machine, const binary::pe::c_image& image, const binary::c_address rsp )
        : m_machine{ machine },
          m_image{ image },
          m_gprs{ machine.gprs( ) },
          m_xmms{ machine.xmms( ) } {
        m_gprs[ arch::k_rsp ] = rsp.value( );
        pop_return_address( );
    }

    c_caller::c_caller(
        const c_machine& machine, const binary::pe::c_image& image, const std::optional< fault_frame_t >& in_vm )
        : m_machine{ machine },
          m_image{ image },
          m_place{ machine.address_in( e_register::rip ) },
          m_gprs{ machine.gprs( ) },
          m_xmms{ machine.xmms( ) } {
        if ( !in_vm )
            return;

        const auto from{ rsp( ) };
        m_is_in_vm            = leave_frame( *in_vm );
        m_place               = m_is_in_vm ? word_at( from + in_vm->m_place ) : binary::c_address{ };
        m_gprs[ arch::k_rsp ] = word_at( from + in_vm->m_rsp ).value( );
    }

    binary::c_address c_caller::word_at( const binary::c_address address ) const {
        return binary::c_address{ m_machine.get< std::uint64_t >( address ).value_or( 0 ) };
    }

    std::optional< binary::pe::frame_t > c_caller::frame_layout( ) const {
        const auto at{ m_image.rva_of( m_place ) };
        return at ? binary::pe::frame_t::read( m_image, *at ) : std::nullopt;
    }

    binary::c_address c_caller::frame( ) const {
        const auto of{ frame_layout( ) };
        return of ? begin( *of ) : rsp( );
    }

    std::optional< binary::c_address > c_caller::return_slot( ) const {
        const auto at{ m_image.rva_of( m_place ) };

        if ( !at || m_image.function_at( *at ) == nullptr )
            return std::nullopt;

        return frame_layout( ).transform(
            [ this ]( const binary::pe::frame_t& of ) { return begin( of ) + of.m_size; } );
    }

    bool c_caller::go_up( ) {
        if ( !leave_frame( ) )
            return false;

        m_is_in_vm = false;
        pop_return_address( );
        return m_place != binary::c_address{ };
    }

    bool c_caller::leave_frame( const fault_frame_t& in_vm ) {
        const auto of{ frame_layout( ) };

        if ( !of )
            return false;

        const auto start{ begin( *of ) };

        for ( const auto& [ r, at ] : of->m_gprs ) {
            const auto saved{ m_machine.get< std::uint64_t >( start + in_vm.source_of( at ) ) };

            if ( !saved )
                return false;

            m_gprs[ r ] = *saved;
        }

        for ( const auto& [ r, at ] : of->m_xmms ) {
            const auto saved{ m_machine.get< xmm_t >( start + at ) };

            if ( !saved )
                return false;

            m_xmms[ r ] = *saved;
        }

        m_gprs[ arch::k_rsp ] = ( start + of->m_size ).value( );
        return true;
    }

    void c_caller::point_into_frame( const std::size_t r, const std::uint32_t offset ) {
        m_gprs[ r ] = ( frame( ) + offset ).value( );
    }

    void c_caller::put_registers( c_machine& machine ) const {
        constexpr auto k_volatiles{ arch::k_win64.volatiles( ) };

        for ( std::size_t i{ }; i < m_gprs.size( ); ++i )
            if ( !k_volatiles.has_gpr( i ) )
                machine.set_gpr( i, m_gprs[ i ] );

        for ( std::size_t i{ }; i < m_xmms.size( ); ++i )
            if ( !k_volatiles.has_xmm( i ) )
                machine.set_xmm( i, m_xmms[ i ] );
    }

    void c_caller::pop_return_address( ) {
        m_place = word_at( rsp( ) );

        m_gprs[ arch::k_rsp ] += arch::k_word;
    }

} // namespace devmp::emulation
