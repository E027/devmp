#include "processor.hpp"

#include <algorithm>
#include <intrin.h>

#include <unicorn/unicorn.h>

namespace devmp::emulation {

    namespace {

        int on_cpuid( uc_engine* const uc, void* const user ) {
            std::uint64_t rax{ };
            std::uint64_t rcx{ };
            uc_reg_read( uc, UC_X86_REG_RAX, &rax );
            uc_reg_read( uc, UC_X86_REG_RCX, &rcx );

            const auto processor{ reinterpret_cast< processor_t >( user ) };
            const auto answer{ processor( static_cast< std::uint32_t >( rax ), static_cast< std::uint32_t >( rcx ) ) };

            const std::array< std::uint64_t, 4 > values{ answer[ 0 ], answer[ 1 ], answer[ 2 ], answer[ 3 ] };
            uc_reg_write( uc, UC_X86_REG_RAX, values.data( ) );
            uc_reg_write( uc, UC_X86_REG_RBX, &values[ 1 ] );
            uc_reg_write( uc, UC_X86_REG_RCX, &values[ 2 ] );
            uc_reg_write( uc, UC_X86_REG_RDX, &values[ 3 ] );
            return 1; // done, Unicorn skips its own cpuid
        }

        int on_rdtsc( uc_engine* const uc, void* const user ) {
            const auto&         clock{ *static_cast< const tsc_clock_t* >( user ) };
            const std::uint64_t tsc{ clock.m_start + *clock.m_count * clock.m_cycles };
            const std::uint64_t low{ tsc & 0xFFFF'FFFF };
            const std::uint64_t high{ tsc >> 32 };
            uc_reg_write( uc, UC_X86_REG_RAX, &low );
            uc_reg_write( uc, UC_X86_REG_RDX, &high );
            return 1;
        }

        [[nodiscard]] bool hook_instruction(
            uc_engine* const uc, const int instruction, void* const f, void* const user ) {
            uc_hook h{ };
            return uc_hook_add( uc, &h, UC_HOOK_INSN, f, user, 1, 0, instruction ) == UC_ERR_OK;
        }

    } // namespace

    std::array< std::uint32_t, 4 > machine_cpuid( const std::uint32_t leaf, const std::uint32_t subleaf ) {
        constexpr std::uint32_t k_hypervisor_bit{ 1U << 31 }; // leaf 1, ecx

        if ( leaf >= 0x4000'0000 && leaf <= 0x4FFF'FFFF )
            return { };

        std::array< int, 4 > registers{ };
        __cpuidex( registers.data( ), static_cast< int >( leaf ), static_cast< int >( subleaf ) );

        std::array< std::uint32_t, 4 > out{ };
        std::ranges::transform( registers, out.begin( ), []( const int r ) {
            return static_cast< std::uint32_t >( r );
        } );

        if ( leaf == 1 )
            out[ 2 ] &= ~k_hypervisor_bit;

        return out;
    }

    std::array< std::uint32_t, 4 > another_cpuid( const std::uint32_t leaf, const std::uint32_t subleaf ) {
        constexpr std::uint32_t k_hypervisor_bit{ 1U << 31 };
        constexpr std::uint32_t k_every_x64{ 0x0780'8171 }; // leaf 1, edx: fpu, tsc, msr, pae, cx8, cmov, mmx to sse2

        constexpr std::uint32_t k_optional{ 3U << 26 }; // leaf 0x80000001, edx: pages of 1 GiB, rdtscp

        auto out{ machine_cpuid( leaf, subleaf ) };

        auto& [ a, b, c, d ]{ out };

        switch ( leaf ) {
            case 0: {
                constexpr std::array< std::uint32_t, 3 > k_intel{ 0x756E'6547, 0x6C65'746E, 0x4965'6E69 };
                constexpr std::array< std::uint32_t, 3 > k_amd{ 0x6874'7541, 0x444D'4163, 0x6974'6E65 };

                const auto& name{ b == k_intel.front( ) ? k_amd : k_intel };

                out = { a - 1, name[ 0 ], name[ 1 ], name[ 2 ] };
                break;
            }
            case 1:
                a ^= 1U << 4;  // the model
                b ^= 1U << 16; // the number of logical processors
                c = ~c & ~k_hypervisor_bit;
                d = ~d | k_every_x64;
                break;

            case 7: out = { a, ~b, ~c, ~d }; break;
            case 0x8000'0001:
                c = ~c;
                d ^= k_optional;
                break;

            case 0x8000'0002: std::ranges::reverse( out ); break; // the beginning of its full name
            default:          break;
        }

        return out;
    }

    bool hook_cpuid( uc_struct* const uc, const processor_t processor ) {
        return hook_instruction(
            uc, UC_X86_INS_CPUID, reinterpret_cast< void* >( &on_cpuid ), reinterpret_cast< void* >( processor ) );
    }

    bool hook_rdtsc( uc_struct* const uc, tsc_clock_t* const clock ) {
        return hook_instruction( uc, UC_X86_INS_RDTSC, reinterpret_cast< void* >( &on_rdtsc ), clock );
    }

} // namespace devmp::emulation
