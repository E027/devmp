#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/image.hpp"

namespace devmp::binary::pe {

    /// @brief the stack frame of a function behind its prologue, as the unwind data describes it
    struct frame_t {
        /// @brief a saved register and its offset from the start of the frame
        struct saved_t {
            std::uint8_t  m_register{ };
            std::uint32_t m_at{ };

            [[nodiscard]] bool operator==( const saved_t& ) const = default;
        };

        std::optional< std::uint8_t > m_base{ };  ///< the frame register, none if it is rsp
        std::uint32_t                 m_below{ }; ///< how far below that register the frame begins
        std::uint32_t                 m_size{ };  ///< the return address follows
        std::vector< saved_t >        m_gprs{ };
        std::vector< saved_t >        m_xmms{ };

        /// @brief the frame of the function @p at is in, all chained parts together. empty for a function without
        ///        unwind data, none if the data is broken or has something unknown
        [[nodiscard]] static std::optional< frame_t > read( const c_image& image, c_rva at );

        /// @brief where the frame is if its register holds @p holds
        [[nodiscard]] constexpr c_address begin( const std::uint64_t holds ) const noexcept {
            return c_address{ holds } - m_below;
        }

        [[nodiscard]] bool operator==( const frame_t& ) const = default;
    };

    /// @brief a prologue instruction that takes stack
    struct taking_t {
        std::uint32_t                 m_end{ }; ///< where it ends, from the start of the function
        std::uint32_t                 m_bytes{ };
        std::optional< std::uint8_t > m_pushed{ }; ///< the register, if it is a push

        [[nodiscard]] bool operator==( const taking_t& ) const = default;
    };

    /// @brief those of @p f in order, empty if there are none or the unwind data is broken
    [[nodiscard]] std::vector< taking_t > prologue_of( const c_image& image, const function_t& f );

} // namespace devmp::binary::pe
