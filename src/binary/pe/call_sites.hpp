#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devmp::binary::pe {

    /// @brief what becomes of an exception out of a call
    enum class e_passing : std::uint8_t {
        passes, ///< nothing happens here, it goes on to the caller
        lands,  ///< a landing pad of the function runs
        ends,   ///< std::terminate
    };

    /// @brief an LSDA without call sites: every exception ends the program
    inline constexpr std::array< std::uint8_t, 4 > k_no_call_sites{ 0xFF, 0xFF, 0x01, 0x00 };

    /// @brief the call sites of an LSDA, which gcc and clang give their exception handler: the calls that may throw and
    ///        where the function goes on then
    class c_call_sites {
    public:
        /// @brief @p data begins with the LSDA of a function of @p size bytes. none if it is something else or uses an
        ///        unknown encoding
        [[nodiscard]] static std::optional< c_call_sites > read(
            std::span< const std::uint8_t > data, std::uint32_t size );

        /// @brief whether the call sites are in order and inside the function
        /// @note VMProtect 3.8.1 writes only the first four bytes of the tables for its own code. what follows is
        ///       garbage, and if that names an unknown encoding the handler ends the program
        [[nodiscard]] bool is_sound( ) const noexcept { return m_sound; }

        /// @brief for a call that returns to @p distance bytes into the function
        [[nodiscard]] e_passing after( std::uint32_t distance ) const;

    private:
        struct call_site_t {
            std::uint32_t m_begin{ };
            std::uint32_t m_size{ };
            std::uint32_t m_landing{ }; ///< 0 if there is none
        };

        std::vector< call_site_t > m_sites{ };
        bool                       m_sound{ };
    };

} // namespace devmp::binary::pe
