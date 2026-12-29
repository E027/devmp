#pragma once

#include <cstdint>
#include <functional>
#include <vector>

#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::judge {

    /// @brief finds what junk has put into the xmm registers in the memory of a frame
    class c_vectors_in_frame {
    public:
        explicit c_vectors_in_frame( const emulation::junk_t& junk );

        /// @brief whether something in the frame during @p call comes from the lower half of a register that nobody
        ///        has written, which no compiler saves, or @p call gets the address of a whole vector
        [[nodiscard]] bool are_for( const seen_run_t::call_t& call ) const;

    private:
        std::vector< std::uint32_t > m_low{ }; ///< a float is only that much
        std::vector< std::uint64_t > m_high{ };
    };

    /// runs the function with the junk it is given
    using run_with_t = std::function< seen_run_t( const emulation::junk_t& ) >;

    /// @brief whether the function takes something in an xmm register that the convention passes nothing in, see
    ///        seen_run_t::m_by_vector
    /// @param run,inverted what it does with @p junk, and with every bit of that inverted
    /// @param run_with only needed if these two differ
    [[nodiscard]] bool depends_on_vectors(
        const seen_run_t& run, const seen_run_t& inverted, const emulation::junk_t& junk, const run_with_t& run_with );

} // namespace devmp::devirt::judge
