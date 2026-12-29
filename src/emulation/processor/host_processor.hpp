#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <span>

#include "arch/registers.hpp"

namespace devmp::emulation {

    using ymm_t = std::array< std::uint64_t, 4 >;

    /// @brief the registers an instruction finds, and what it leaves in them. host_step.asm relies on the offsets
    struct host_registers_t {
        std::array< ymm_t, arch::k_xmm_count > m_vectors{ };
        arch::gprs_t                           m_gprs{ }; ///< rsp is ignored
        std::uint64_t                          m_flags{ };
        std::uint32_t                          m_mxcsr{ }; ///< only read: the rounding mode
    };

    static_assert( offsetof( host_registers_t, m_gprs ) == 0x200 );
    static_assert( offsetof( host_registers_t, m_flags ) == 0x280 );
    static_assert( offsetof( host_registers_t, m_mxcsr ) == 0x288 );

    /// @brief runs single instructions on the processor devmp itself runs on, for those Unicorn gets wrong
    class c_host_processor {
    public:
        /// @brief runs @p code, a single instruction that neither jumps nor uses rsp. memory it accesses is that of
        ///        this process. false if it raises an exception, for example because this processor does not know it
        [[nodiscard]] bool run( std::span< const std::uint8_t > code, host_registers_t& registers );

    private:
        static constexpr std::size_t k_slot{ 0x10 };      ///< the longest instruction and a ret
        static constexpr std::size_t k_memory{ 0x10000 }; ///< for all slots

        struct free_t {
            void operator( )( std::uint8_t* begin ) const noexcept;
        };

        using slot_t = std::array< std::uint8_t, k_slot >;

        /// @brief a copy of @p code that can be called, null if there is no memory for it
        [[nodiscard]] const std::uint8_t* placed( const slot_t& code );

        std::unique_ptr< std::uint8_t, free_t > m_memory{ };
        std::map< slot_t, std::size_t >         m_placed{ };
    };

} // namespace devmp::emulation
