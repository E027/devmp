#include "clobbers.hpp"

#include "arch/calling_convention.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/instruction.hpp"

namespace devmp::devirt::judge {

    arch::c_register_set clobbered( const std::span< const std::uint8_t > code ) {
        arch::c_register_set out{ };

        for ( std::size_t at{ }; at < code.size( ); ) {
            const auto i{ arch::x64::decode( code.subspan( at ) ) };

            if ( !i || i->m_length == 0 || i->m_flow == arch::x64::e_control_flow::call )
                return arch::k_win64.volatiles( );

            out |= i->m_writes.m_registers;
            at += i->m_length;
        }

        return out & arch::k_win64.volatiles( );
    }

} // namespace devmp::devirt::judge
