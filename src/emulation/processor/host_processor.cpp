#include "host_processor.hpp"

#include <algorithm>
#include <cstring>
#include <intrin.h>
#include <windows.h>

#include "arch/x64/encoder.hpp"

// in host_step.asm
extern "C" void devmp_host_step( devmp::emulation::host_registers_t* registers, const void* code );

namespace devmp::emulation {

    namespace {

        /// @brief host_step.asm saves and loads ymm registers, whatever the instruction is
        [[nodiscard]] bool has_ymm( ) noexcept {
            static const bool s_has{ IsProcessorFeaturePresent( PF_AVX_INSTRUCTIONS_AVAILABLE ) != FALSE };
            return s_has;
        }

        /// @brief a function of its own because __try does not go together with objects that have destructors
        /// @note no exception may get out: the callers are blocks that Unicorn has translated, and nobody can unwind
        ///       those
        [[nodiscard]] bool step( host_registers_t* const registers, const void* const code ) noexcept {
            __try {
                devmp_host_step( registers, code );
                return true;
            }
            __except ( EXCEPTION_EXECUTE_HANDLER ) {
                return false;
            }
        }

    } // namespace

    void c_host_processor::free_t::operator( )( std::uint8_t* const begin ) const noexcept {
        VirtualFree( begin, 0, MEM_RELEASE );
    }

    const std::uint8_t* c_host_processor::placed( const slot_t& code ) {
        if ( const auto known{ m_placed.find( code ) }; known != m_placed.end( ) )
            return m_memory.get( ) + known->second;

        if ( m_memory == nullptr )
            m_memory.reset(
                static_cast< std::uint8_t* >(
                    VirtualAlloc( nullptr, k_memory, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE ) ) );

        if ( m_memory == nullptr )
            return nullptr;

        if ( ( m_placed.size( ) + 1 ) * k_slot > k_memory )
            m_placed.clear( );

        const auto at{ m_placed.size( ) * k_slot };
        DWORD      before{ };

        // never writable and executable at once
        if ( VirtualProtect( m_memory.get( ), k_memory, PAGE_READWRITE, &before ) == FALSE )
            return nullptr;

        std::memcpy( m_memory.get( ) + at, code.data( ), code.size( ) );

        if ( VirtualProtect( m_memory.get( ), k_memory, PAGE_EXECUTE_READ, &before ) == FALSE
             || FlushInstructionCache( GetCurrentProcess( ), m_memory.get( ) + at, k_slot ) == FALSE )
            return nullptr;

        m_placed.emplace( code, at );

        return m_memory.get( ) + at;
    }

    bool c_host_processor::run( const std::span< const std::uint8_t > code, host_registers_t& registers ) {
        constexpr std::uint32_t k_defined{ 0xFFFF };

        if ( !has_ymm( ) || code.empty( ) || code.size( ) >= k_slot )
            return false;

        slot_t slot{ };

        std::ranges::copy( code, slot.begin( ) );
        slot[ code.size( ) ] = arch::x64::k_ret;

        const auto* const at{ placed( slot ) };

        if ( at == nullptr )
            return false;

        // an exception would hit this process, and the emulator raises none either. it also takes bits that mean
        // nothing, which the processor refuses
        registers.m_mxcsr = ( registers.m_mxcsr & k_defined ) | arch::k_mxcsr;

        // the other flags belong to this process
        const auto others{ registers.m_flags & ~arch::k_arithmetic_flags };

        registers.m_flags &= arch::k_arithmetic_flags;

        const auto mode{ _mm_getcsr( ) };
        const auto ran{ step( &registers, at ) };

        // devmp_host_step puts it back only if the instruction comes back
        if ( !ran )
            _mm_setcsr( mode );

        registers.m_flags = ( registers.m_flags & arch::k_arithmetic_flags ) | others;

        return ran;
    }

} // namespace devmp::emulation
