#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "arch/x64/memory.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/recovery/loops/trace_state.hpp"
#include "devirt/replay/replay.hpp"
#include "devirt/replay/walk.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    using model::state_var_t;

    /// @brief why there is no model of a loop
    enum class e_loop_refusal : std::uint8_t {
        no_loop,     ///< the run has none, it can be taken as a straight path
        not_modelled ///< there is one, or there may be. the run must not be taken as a straight path
    };

    struct loop_refusal_t {
        e_loop_refusal m_kind{ e_loop_refusal::not_modelled };
        std::string    m_why{ };
    };

    /// @brief how a run is replayed: what is a symbol, and what belongs to the result
    struct loop_options_t {
        std::vector< std::string > m_inputs{ }; ///< registers

        const overlay_t*     m_symbolic_memory{ }; ///< inputs in memory. null if there are none
        symbolic::bindings_t m_memory_bind{ };     ///< what they are in this run

        std::vector< replay::region_t > m_regions{ }; ///< input buffers that a symbolic pointer may lead into
        std::vector< cell_t >           m_outputs{ }; ///< memory that the function may write for its caller

        /// a piece that goes the same way as an earlier one is not replayed again. only a test turns this off
        bool m_reuse_sections{ true };
    };

    struct loop_stats_t {
        std::size_t m_replay_steps{ };
        std::size_t m_sections_reused{ };
    };

    /// @brief a run that is cut wherever a loop begins again. a piece is replayed with the state at its beginning as
    ///        symbols, so it tells what one round does with any state and not only with the recorded one
    /// @note the code before the first cut is the prefix. the last piece goes on to the end of the run
    class c_cut_run {
    public:
        using state_t = std::vector< state_var_t >;

        struct piece_t {
            std::size_t m_first{ }; ///< step
            state_t*    m_state{ }; ///< at its beginning. it belongs to the model, and all rounds of a loop share it

            /// what the run has in each part of that state. none if it never looks there
            std::vector< std::optional< std::uint64_t > > m_recorded{ };

            std::shared_ptr< const replay::result_t > m_replay{ }; ///< shared by pieces that go the same way
            symbolic::id_t                            m_path{ };   ///< 0/1 over the state: the run goes this way

            /// what it leaves in the state of the next piece, k_none in a constant. empty for the last piece
            std::vector< symbolic::id_t > m_next{ };
        };

        /// @param pieces in the order of the run. only m_first and m_state have to be set
        /// @note @p options and the states are not copied
        c_cut_run(
            symbolic::c_arena&              arena,
            const emulation::c_program&     image,
            const emulation::call_result_t& run,
            const loop_options_t&           options,
            std::vector< piece_t >          pieces );

        [[nodiscard]] std::span< const piece_t > pieces( ) const noexcept { return m_pieces; }

        [[nodiscard]] const loop_stats_t& stats( ) const noexcept { return m_stats; }

        /// @brief what the inputs of the function are in this run, by name
        [[nodiscard]] symbolic::bindings_t inputs( ) const;

        /// @brief the memory that has to be in the states: what some piece reads before it writes there, and all of an
        ///        input buffer, because a symbolic pointer may lead anywhere in it
        [[nodiscard]] std::vector< cell_t > cells( ) const;

        [[nodiscard]] std::expected< replay::result_t, loop_refusal_t > replay_prefix( );

        /// @brief notes what the run has in the states, and what the first one is after @p prefix. the parts of the
        ///        states have to be complete
        /// @return the condition on the inputs that leads here
        [[nodiscard]] symbolic::id_t enter( const replay::result_t& prefix );

        /// @brief what the run has in part @p v of @p state every time it is there. none if that changes, or if it is
        ///        not always known
        [[nodiscard]] std::optional< std::uint64_t > common_value( const state_t& state, std::size_t v ) const;

        /// @brief whether the run ever looks at part @p v of @p state
        [[nodiscard]] bool is_seen( const state_t& state, std::size_t v ) const;

        /// @brief replays all pieces. a constant that does not come out of one as the same constant becomes a variable,
        ///        and then everything is replayed again
        [[nodiscard]] std::expected< void, loop_refusal_t > follow( );

        /// @brief how the function ends after the last piece. m_from is not set
        [[nodiscard]] std::expected< model::exit_t, loop_refusal_t > exit( );

        /// @brief how long a model of this run may go on. one that is right needs fewer rounds
        [[nodiscard]] std::size_t max_rounds( ) const noexcept {
            constexpr std::size_t k_spare{ 16 };

            return m_pieces.size( ) + k_spare;
        }

        /// @brief whether the pieces give the states that the run has, as far as anything depends on them
        [[nodiscard]] std::expected< void, loop_refusal_t > check( ) const;

        /// @brief whether a model answers as the function did in this run
        /// @param answer for inputs( )
        [[nodiscard]] std::expected< void, loop_refusal_t > check( const model::loop_eval_t& answer ) const;

    private:
        /// @brief a piece that was replayed, and what that took from the run
        struct kept_t {
            std::size_t           m_piece{ };
            replay::consumption_t m_used{ };
        };

        [[nodiscard]] std::size_t end_of( std::size_t piece ) const;

        /// @brief splits a cell if the run knows only a part of it at the beginning of some piece. nothing has to be
        ///        made up for the rest then
        [[nodiscard]] std::vector< cell_t > split_where_known( const std::vector< cell_t >& cells ) const;

        void record( );

        /// @brief what the symbols of its state are at the beginning of @p piece
        [[nodiscard]] static symbolic::bindings_t bindings( const piece_t& piece );

        [[nodiscard]] std::expected< void, loop_refusal_t > replay_piece( std::size_t piece );

        /// @brief the replay of a piece that goes the same way, or a new one
        [[nodiscard]] std::shared_ptr< const replay::result_t > replay_or_reuse(
            std::size_t piece, replay::options_t& options );

        /// @brief notes what @p piece leaves in the next state
        /// @param bind for the symbols at the beginning of @p piece
        void take_next_state( std::size_t piece, const symbolic::bindings_t& bind );

        /// @brief makes variables of the constants in the next state that are something else after @p piece
        /// @return whether there were none
        [[nodiscard]] bool keeps_constants( std::size_t piece );

        symbolic::c_arena&              m_arena;
        const emulation::c_program&     m_image;
        const emulation::call_result_t& m_run;
        const loop_options_t&           m_options;
        arch::x64::snapshot_t           m_first_reads{ }; ///< built once for all replays
        std::vector< piece_t >          m_pieces{ };
        std::vector< kept_t >           m_kept{ }; ///< the latest ones
        loop_stats_t                    m_stats{ };
    };

    /// @brief a register, or half of one, as a part of a state
    /// @param prefix of its name
    [[nodiscard]] state_var_t register_part( std::uint8_t reg, const std::string& prefix );

    /// @brief the same for memory
    /// @param rsp the stack pointer that the name refers to
    [[nodiscard]] state_var_t cell_part( const cell_t& cell, binary::c_address rsp, const std::string& prefix );

    /// @brief all registers but rsp, which is the same in every round
    [[nodiscard]] std::vector< state_var_t > register_parts( const std::string& prefix );

} // namespace devmp::devirt::recovery
