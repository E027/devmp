#pragma once

#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/replay/effects.hpp"
#include "devirt/replay/heads.hpp"
#include "devirt/replay/replay.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief what a run did, expressed in the symbols of its inputs
    struct read_run_t {
        replay::result_t     m_walk{ };
        model::effect_run_t  m_run{ };
        symbolic::bindings_t m_values{ };               ///< the value of each symbol in this run
        symbolic::bindings_t m_left{ };                 ///< the same for what called functions left in registers
        symbolic::id_t       m_end{ symbolic::k_none }; ///< the address it failed at, if that was asked for
        std::string          m_error{ };                ///< why its effects cannot be described, empty if they can
    };

    /// @brief walks recorded runs of one function
    class c_run_reader {
    public:
        c_run_reader( symbolic::c_arena& arena, const emulation::c_program& image );

        /// @brief walks @p run, which was made on @p given
        /// @param heads the places where runs are cut
        /// @param arrivals where this run arrives at such places, in order
        /// @param ends_at the address its last access failed at. m_end is then that address as an expression
        [[nodiscard]] read_run_t read(
            const emulation::c_emulator::partial_t& run,
            const scenario_t&                       given,
            replay::c_heads&                        heads,
            std::span< const replay::arrival_t >    arrivals,
            std::optional< binary::c_address >      ends_at ) const;

    private:
        symbolic::c_arena&          m_arena;
        const emulation::c_program& m_image;

        std::unordered_map< binary::c_address, symbolic::id_t > m_on_stack{ }; ///< the arguments there
        std::vector< std::string >                              m_registers{ };
    };

    /// @brief the run @p done on @p given together with what @p read found out about it. every input that points to
    ///        lent memory becomes one of its pointers
    [[nodiscard]] recorded_run_t recorded_run(
        read_run_t& read, const emulation::c_emulator::partial_t& done, const scenario_t& given );

} // namespace devmp::devirt::recovery
