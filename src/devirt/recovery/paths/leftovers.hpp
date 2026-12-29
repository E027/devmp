#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <string>
#include <unordered_map>

#include "arch/registers.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/replay/effects.hpp"
#include "devirt/replay/heads.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief what replaces values that registers and the stack hold by accident
    enum class e_left : std::uint8_t {
        zero, ///< any value will do, so it is 0

        /// what they held, the same in every run. needed when a branch depends on it although both sides do the same,
        /// which happens in the VM's own code
        fixed,
    };

    class c_leftovers {
    public:
        c_leftovers( symbolic::c_arena& arena, replay::c_heads& heads, const e_left left )
            : m_arena{ arena },
              m_heads{ heads },
              m_left{ left } {}

        /// @brief leftovers have the values of this run: @p entry at the beginning, @p left after its calls. only for
        ///        e_left::fixed
        void fix( const arch::gprs_t& entry, const symbolic::bindings_t& left );

        /// @brief replaces the leftovers in @p run. arguments and words of the frame that hold nothing else are dropped
        /// @return an error if what the function does depends on a leftover
        [[nodiscard]] std::expected< void, std::string > take_out(
            model::effect_run_t& run, const recorded_run_t& recorded );

        /// @brief forgets the state of loops, before the runs are walked again
        void forget_state( );

        /// @brief whether a run failed because a branch depends on a leftover
        [[nodiscard]] bool decided( ) const noexcept { return m_decided; }

    private:
        class c_taking_out;

        /// @brief collects the symbols of everything that may be a leftover in a run with @p calls calls
        void name( std::size_t calls );

        void add( const std::string& symbol );

        symbolic::c_arena& m_arena;
        replay::c_heads&   m_heads;
        e_left             m_left{ };

        /// the symbols of leftovers and what replaces them
        std::unordered_map< std::string, symbolic::id_t >    m_clear{ };
        std::unordered_map< symbolic::id_t, symbolic::id_t > m_memo{ };
        std::size_t m_calls{ }; ///< one more than the calls that m_clear covers
        bool        m_decided{ };
    };

} // namespace devmp::devirt::recovery
