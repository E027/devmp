#pragma once

#include <array>
#include <cstdint>

struct uc_struct; // unicorn's engine

namespace devmp::emulation {

    /// @brief answers cpuid( leaf, subleaf ) with eax, ebx, ecx, edx
    using processor_t = std::array< std::uint32_t, 4 > ( * )( std::uint32_t leaf, std::uint32_t subleaf );

    /// @brief this computer's processor, seen without a hypervisor. Unicorn itself answers with QEMU's virtual CPU,
    ///        which VMProtect's check for virtual machines rejects
    /// @note the hypervisor bit is cleared and the hypervisor leaves are empty, so the answer is the same when devmp
    ///       runs in a virtual machine itself
    [[nodiscard]] std::array< std::uint32_t, 4 > machine_cpuid( std::uint32_t leaf, std::uint32_t subleaf );

    /// @brief a processor of the other make, which has every feature that this one lacks and none that it has
    [[nodiscard]] std::array< std::uint32_t, 4 > another_cpuid( std::uint32_t leaf, std::uint32_t subleaf );

    /// @brief everything that code can know its computer by
    struct computer_t {
        processor_t   m_processor{ &machine_cpuid };
        std::uint64_t m_clock{ 0x0000'1234'5678'0000 }; ///< the time stamp counter when a run begins
        bool          m_other_windows{ };               ///< another build, with its heap somewhere else
    };

    /// @brief code that gives the same answers here does not depend on the computer
    inline constexpr computer_t k_another_computer{ .m_processor     = &another_cpuid,
                                                    .m_clock         = 0x0000'4321'8765'0000,
                                                    .m_other_windows = true };

    /// @brief false if Unicorn refuses the hook
    [[nodiscard]] bool hook_cpuid( uc_struct* uc, processor_t processor );

    /// @brief a time stamp counter that counts like a processor running the code natively: m_cycles for each block or
    ///        instruction in *m_count. Unicorn would give the clock of this computer, and since an emulator is slower
    ///        by orders of magnitude, VMProtect takes that for a debugger
    struct tsc_clock_t {
        const std::uint64_t* m_count{ };
        std::uint64_t        m_cycles{ };
        std::uint64_t        m_start{ };
    };

    /// @param clock has to outlive the hook. not const, because Unicorn keeps it as a void*
    [[nodiscard]] bool hook_rdtsc( uc_struct* uc, tsc_clock_t* clock );

} // namespace devmp::emulation
