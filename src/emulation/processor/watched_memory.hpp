#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <vector>

namespace devmp::emulation {

    /// @brief zeroed memory that knows which of its pages were written, no matter by whom
    /// @note a page nobody touches takes no physical memory, so a program with a large zeroed section can be mapped in
    ///       many emulators at once
    class c_watched_memory {
    public:
        /// @brief at least @p size bytes. throws std::bad_alloc
        explicit c_watched_memory( std::size_t size );

        [[nodiscard]] std::span< std::uint8_t > bytes( ) const noexcept { return { m_begin.get( ), m_size }; }

        /// @brief offsets of the pages written since the last forget( ), in order
        [[nodiscard]] std::vector< std::size_t > written( ) const;

        void forget( );

    private:
        struct free_t {
            void operator( )( std::uint8_t* begin ) const noexcept;
        };

        std::unique_ptr< std::uint8_t, free_t > m_begin{ };
        std::size_t                             m_size{ };
    };

} // namespace devmp::emulation
