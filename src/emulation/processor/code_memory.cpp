#include "code_memory.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <stdexcept>
#include <windows.h>

namespace devmp::emulation {

    namespace {

        LONG CALLBACK on_fault( EXCEPTION_POINTERS* const fault ) {
            constexpr std::size_t k_at_once{ 4U << 20U }; ///< as much as Unicorn commits

            const auto& record{ *fault->ExceptionRecord };

            if ( record.ExceptionCode != EXCEPTION_ACCESS_VIOLATION )
                return EXCEPTION_CONTINUE_SEARCH;

            const auto* const at{ std::bit_cast< const void* >( record.ExceptionInformation[ 1 ] ) };

            MEMORY_BASIC_INFORMATION pages{ };

            // only Unicorn reserves memory for code and leaves it at that
            if ( VirtualQuery( at, &pages, sizeof( pages ) ) == 0
                 || pages.State != MEM_RESERVE
                 || pages.AllocationProtect != PAGE_EXECUTE_READWRITE )
                return EXCEPTION_CONTINUE_SEARCH;

            const auto size{ std::min( pages.RegionSize, k_at_once ) };

            return VirtualAlloc( pages.BaseAddress, size, MEM_COMMIT, PAGE_EXECUTE_READWRITE ) != nullptr
                     ? EXCEPTION_CONTINUE_EXECUTION
                     : EXCEPTION_CONTINUE_SEARCH;
        }

    } // namespace

    void commit_code_memory( ) {
        static const auto* const handler{ AddVectoredExceptionHandler( 1, &on_fault ) };

        if ( handler == nullptr )
            throw std::runtime_error( "cannot add an exception handler" );
    }

} // namespace devmp::emulation
