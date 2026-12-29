#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "arch/x64/memory.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/recovery/paths/merge.hpp"
#include "emulation/call_spec.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief where the machine is. two calls at the same point go on alike, as far as their data lets them
    /// @note the depth of the stack belongs to it: with another rsp the registers of the VM lie somewhere else
    struct machine_point_t {
        model::position_t m_position{ };
        std::uint64_t     m_rsp{ };

        [[nodiscard]] auto operator<=>( const machine_point_t& ) const = default;
    };

    struct passed_point_t {
        machine_point_t m_point{ };
        std::size_t     m_step{ }; ///< the first one there
    };

    /// @brief a recorded call and the points it passes
    struct merge_trace_t {
        /// what is remembered about a trace goes by this number and not by its address, which the next one may get
        std::size_t m_id{ };

        emulation::call_result_t m_call{ };
        symbolic::bindings_t     m_inputs{ };
        arch::x64::snapshot_t    m_first_reads{ }; ///< memory as it was before the call

        std::vector< passed_point_t >            m_points{ }; ///< in the order of the call
        std::map< machine_point_t, std::size_t > m_counts{ }; ///< how often it passes each of them

        std::size_t m_end{ };          ///< the step it is followed to: the head of the loop or the end of the call
        bool        m_gets_to_head{ }; ///< only if a loop head was asked for

        /// the arms it takes at undecided decisions, as one condition. k_none before the first of them
        symbolic::id_t m_undecided{ symbolic::k_none };

        /// @brief the point that @p step belongs to, as an index. none if the call has not passed any yet
        [[nodiscard]] std::optional< std::size_t > point_at( std::size_t step ) const;

        [[nodiscard]] std::size_t count( const machine_point_t& point ) const;

        /// @brief how often it passes @p point after step @p from and before step @p to
        [[nodiscard]] std::size_t count_between( const machine_point_t& point, std::size_t from, std::size_t to ) const;

        /// @brief what the memory input @p in holds before @p step
        [[nodiscard]] std::uint64_t input_at( const merge_input_t& in, std::size_t step ) const;
    };

    /// @brief a call that goes one way at a decision
    struct after_decision_t {
        const merge_trace_t* m_trace{ };
        std::size_t          m_next{ }; ///< its first point after the decision
    };

    /// @brief the steps at which two calls are together again
    struct meeting_t {
        std::size_t m_first{ };
        std::size_t m_second{ };
    };

    /// @brief where two calls that went apart at a decision show the same @p window points again, one after the other.
    ///        their ends if they never do
    /// @param decision the point of the decision if they may come by it again. both must have passed it equally often
    ///        by then, otherwise one of them is a round ahead
    /// @param not_before a step of @p a that the meeting must not lie before
    [[nodiscard]] meeting_t meeting_of(
        const after_decision_t&                 a,
        const after_decision_t&                 b,
        const std::optional< machine_point_t >& decision,
        std::size_t                             window,
        std::optional< std::size_t >            not_before = std::nullopt );

    /// @brief records the calls that a merge compares
    class c_merge_recorder {
    public:
        /// all of them have to outlive the recorder
        c_merge_recorder(
            const emulation::c_program&         image,
            emulation::c_emulator&              emulator,
            const emulation::call_spec_t&       spec,
            const std::vector< merge_input_t >& inputs,
            const merge_options_t&              options )
            : m_image{ image },
              m_emulator{ emulator },
              m_spec{ spec },
              m_inputs{ inputs },
              m_options{ options } {}

        /// @brief the call with @p values as inputs. an error if it takes more than @p max_steps
        [[nodiscard]] std::expected< std::unique_ptr< merge_trace_t >, std::string > record(
            const std::vector< std::uint64_t >& values,
            std::uint64_t                       max_steps = std::numeric_limits< std::uint64_t >::max( ) );

        /// @brief lets @p first and every later trace end where it first comes to the point that @p first is at in step
        ///        @p head, which is the head of a loop
        [[nodiscard]] std::expected< void, std::string > end_at_head( merge_trace_t& first, std::size_t head );

        [[nodiscard]] bool has_head( ) const noexcept { return m_head.has_value( ); }

        [[nodiscard]] std::size_t recorded( ) const noexcept { return m_recorded; }

    private:
        void set_end( merge_trace_t& t ) const;

        const emulation::c_program&         m_image;
        emulation::c_emulator&              m_emulator;
        const emulation::call_spec_t&       m_spec;
        const std::vector< merge_input_t >& m_inputs;
        const merge_options_t&              m_options;
        std::optional< machine_point_t >    m_head{ };
        std::size_t                         m_recorded{ };
    };

} // namespace devmp::devirt::recovery
