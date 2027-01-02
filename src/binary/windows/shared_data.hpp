#pragma once

#include <cstdint>

#include "binary/address.hpp"

namespace devmp::binary::windows {

    /// @brief KUSER_SHARED_DATA, which Windows maps here in every process: the time and what the processor can do
    inline constexpr c_address     k_shared_data{ 0x7FFE'0000 };
    inline constexpr std::uint64_t k_shared_data_size{ 0x1000 };
    inline constexpr std::uint64_t k_shared_data_build{ 0x260 }; ///< offset of the build number of windows

    /// @brief the system writes there at any moment, a program can only read
    [[nodiscard]] constexpr bool in_shared_data( const c_address at, const std::uint64_t size ) noexcept {
        return at >= k_shared_data && size <= k_shared_data_size && at - k_shared_data <= k_shared_data_size - size;
    }

} // namespace devmp::binary::windows
