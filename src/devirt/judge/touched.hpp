#pragma once

#include <bitset>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/function/calls.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief the bytes of one object that one call touched
    struct touched_t {
        std::size_t m_input{ };
        std::size_t m_part{ };     ///< the part of the scratch that contains the object
        bool        m_returned{ }; ///< the call returned, so this is all it touched

        std::bitset< emulation::c_emulator::k_scratch_size > m_bytes{ };

        /// @brief the first byte touched and the one past the last, relative to the start of the part
        [[nodiscard]] std::size_t begin( ) const;
        [[nodiscard]] std::size_t end( ) const;
    };

    /// @brief what the function at @p rva touches on @p inputs, as far as it returns
    /// @note a call that takes too long counts with what it touched until then. once all calls together took too long,
    ///       each remaining one of the first @p needed counts as touching nothing
    [[nodiscard]] std::vector< touched_t > touched_by(
        const emulation::c_program&          image,
        binary::c_rva                        rva,
        const function::analysis_t&          e,
        std::span< const function::input_t > inputs,
        std::size_t                          needed );

    /// @brief a range of an object, relative to its pointer
    struct extent_t {
        std::int64_t m_begin{ };
        std::int64_t m_end{ };
    };

    /// @brief for each object of @p e the range that is touched by every call of @p touched that touches the object at
    ///        all. empty if there is none
    [[nodiscard]] std::vector< extent_t > always_touched(
        const function::analysis_t& e, std::span< const touched_t > touched );

    /// @brief a page right behind or right before the part of a buffer that the protected function touched on input
    ///        @ref m_input. the object may end there, so the page may not exist
    struct edge_t {
        std::size_t  m_input{ };
        std::int64_t m_begin{ }; ///< start of the page, relative to the start of the buffers
    };

    /// @brief the edges for those calls of @p touched that returned
    [[nodiscard]] std::vector< edge_t > edges_of( std::span< const touched_t > touched );

} // namespace devmp::devirt::judge
