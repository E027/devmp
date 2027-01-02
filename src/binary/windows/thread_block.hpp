#pragma once

#include <cstdint>

namespace devmp::binary::windows {

    // offsets in the TEB, which gs points to
    inline constexpr std::uint64_t k_teb_stack_base{ 0x08 };
    inline constexpr std::uint64_t k_teb_stack_limit{ 0x10 }; ///< the lowest committed address
    inline constexpr std::uint64_t k_teb_self{ 0x30 };
    inline constexpr std::uint64_t k_teb_thread_variables{ 0x58 }; ///< pointers to this thread's copies, one per image
    inline constexpr std::uint64_t k_teb_peb{ 0x60 };

    /// offset in the PEB: the build number of windows, 16 bits
    inline constexpr std::uint64_t k_peb_build{ 0x120 };

} // namespace devmp::binary::windows
