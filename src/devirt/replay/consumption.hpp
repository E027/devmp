#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include "devirt/replay/memory.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::replay {

    /// @brief a value of the recorded run that a walk has made a part of its result, instead of only checking it
    struct consumed_t {
        enum class e_kind : std::uint8_t {
            gpr,          ///< register m_index before the step
            access_bits,  ///< some bits of the value of access m_index
            access_within ///< only that the address of access m_index lies in a range, with a certain alignment
        };

        std::uint32_t m_step{ }; ///< counted from the first step of the walk
        e_kind        m_kind{ };
        std::uint8_t  m_index{ }; ///< the register, or the access among those of the step
        std::uint8_t  m_phase{ }; ///< access_within: the distance from m_a, modulo the size of the access
        std::uint64_t m_a{ };     ///< a mask of the bits. access_within: the begin of the range
        std::uint64_t m_b{ };     ///< the value of these bits. access_within: the end of the range
    };

    /// @brief everything a walk has taken from the run, apart from the instructions, their accesses and the place where
    ///        the run went on. the result of the walk depends on nothing else but its seed
    struct consumption_t {
        std::vector< consumed_t > m_values{ };

        /// it also depends on something that walks_alike does not compare, like the answer of cpuid
        bool m_unrepeatable{ };
    };

    /// @brief notes the values that a walk takes, if there is somewhere to put them
    class c_consumption_log {
    public:
        /// @param to null if nobody needs it
        explicit c_consumption_log( consumption_t* to ) : m_to{ to } {}

        /// @param accesses those of step @p step
        void enter( const std::uint32_t step, const std::span< const emulation::access_t > accesses ) noexcept {
            m_step     = step;
            m_accesses = accesses;
        }

        [[nodiscard]] bool is_on( ) const noexcept { return m_to != nullptr; }

        void gpr( std::size_t r, std::uint64_t value );

        /// @brief the bits @p mask of the value of @p access, which is one of the current step
        void bits( const emulation::access_t& access, std::uint64_t mask );

        /// @brief of the access at @p at only that it lies in @p region, at this offset modulo @p size. false if the
        ///        step has no such access
        [[nodiscard]] bool within( const region_t& region, binary::c_address at, std::uint8_t size, bool is_write );

        void unrepeatable( ) noexcept {
            if ( m_to != nullptr )
                m_to->m_unrepeatable = true;
        }

    private:
        [[nodiscard]] std::uint8_t index_of( const emulation::access_t& access ) const noexcept {
            return static_cast< std::uint8_t >( &access - m_accesses.data( ) );
        }

        consumption_t*                         m_to{ };
        std::uint32_t                          m_step{ };
        std::span< const emulation::access_t > m_accesses{ };
    };

    /// @brief whether a walk of @p count steps of @p call from step @p first would have the same result as the one of
    ///        @p was from step @p from, which has taken @p used
    /// @note both have to be seeded alike, except for the registers before the first step. the verification of a walk
    ///       is not covered, it always belongs to its own run
    [[nodiscard]] bool walks_alike(
        const emulation::call_result_t& was,
        std::size_t                     from,
        const emulation::call_result_t& call,
        std::size_t                     first,
        std::size_t                     count,
        const consumption_t&            used );

} // namespace devmp::devirt::replay
