#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/recovery/loops/cut_run.hpp"
#include "devirt/recovery/loops/loop.hpp"
#include "devirt/recovery/loops/trace_state.hpp"
#include "devirt/recovery/paths/explore.hpp"
#include "devirt/recovery/paths/merge.hpp"
#include "devirt/recovery/paths/sampling.hpp"
#include "devirt/replay/replay.hpp"
#include "emulation/call_spec.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// how a model is tried out while it is built
    inline constexpr sampling_t k_sampling{ .m_samples = 512, .m_max_iterations = 1024 };

    /// @brief the inputs of a function in the forms that an exploration needs
    struct explored_inputs_t {
        explored_inputs_t( symbolic::c_arena& arena, const explore_options_t& options );

        /// @brief what the memory inputs are if all inputs are @p values, by name
        [[nodiscard]] symbolic::bindings_t memory_of( const inputs_t& values ) const;

        [[nodiscard]] const overlay_t* overlay( ) const noexcept { return m_overlay.empty( ) ? nullptr : &m_overlay; }

        std::vector< std::string >           m_registers{ };
        std::vector< model::memory_input_t > m_memory{ };
        symbolic::symbols_t                  m_symbols{ }; ///< the registers, then the memory
        std::vector< std::string >           m_names{ };   ///< of these symbols
        std::vector< cell_t >                m_cells{ };   ///< of the memory
        std::vector< replay::region_t >      m_regions{ }; ///< these cells joined to buffers
        overlay_t                            m_overlay{ };
    };

    struct explored_trace_t {
        inputs_t                        m_args{ };
        const emulation::call_result_t* m_run{ };

        /// it was a straight path once, and is looked at again because of a loop that was found later
        bool m_again{ };
    };

    /// @brief the model of a function while one trace after the other is added to it
    class c_growing_model {
    public:
        /// @param spec how merging and rebuilding take more traces
        /// @param search gets what is seen on the way. all parameters have to outlive this
        c_growing_model(
            symbolic::c_arena&            arena,
            const emulation::c_program&   image,
            emulation::c_emulator&        emulator,
            const emulation::call_spec_t& spec,
            const explore_options_t&      options,
            const explored_inputs_t&      inputs,
            search_t&                     search );

        [[nodiscard]] const model::function_model_t& so_far( ) const noexcept { return m_fm; }

        /// @brief adds what @p t shows, and checks that the model answers for its inputs as the call did
        /// @return whether it has a loop that was not known before
        [[nodiscard]] std::expected< bool, std::string > add( const explored_trace_t& t );

        /// @brief removes the straight paths, each only once. a loop that is known only now may have run too few times
        ///        there to be seen
        /// @return their inputs, to be traced again
        [[nodiscard]] std::vector< inputs_t > take_straight_paths( );

        /// @brief joins and shortens whatever can be, after the last trace
        /// @param complete whether the conditions of the paths cover every input
        [[nodiscard]] model::function_model_t finish( bool complete );

    private:
        [[nodiscard]] loop_options_t                loop_options_of( const inputs_t& args ) const;
        [[nodiscard]] symbolic::id_t                readable( symbolic::id_t condition );
        [[nodiscard]] std::vector< symbolic::id_t > folded( std::vector< symbolic::id_t > values );

        /// @brief a loop the function is known to have, even if @p t passes it only once
        [[nodiscard]] std::expected< found_loop_t, loop_refusal_t > known_loop(
            const explored_trace_t& t, const loop_options_t& options );

        void add_loop( const explored_trace_t& t, found_loop_t found );

        /// @param not_one why it is not a single loop
        [[nodiscard]] std::expected< void, std::string > add_loops(
            const explored_trace_t& t, const loop_options_t& options, const std::string& not_one );
        void add_machine( const explored_trace_t& t, model::machine_model_t machine );

        [[nodiscard]] std::expected< void, std::string > add_straight( const explored_trace_t& t );
        [[nodiscard]] std::expected< void, std::string > add_path(
            const explored_trace_t& t, const replay::result_t& r );

        /// @brief builds all machines again with the same layout, that of the last one or a wider one if some trace
        ///        needs that. nothing changes if one of them cannot have it
        /// @param newest the run of the last machine. the others are run again
        [[nodiscard]] std::expected< void, std::string > lay_out_alike( const emulation::call_result_t& newest );

        /// @brief one machine for each there is, up to the first that needs another layout than @p layout
        [[nodiscard]] std::expected< std::vector< model::machine_model_t >, std::string > built_like(
            const model::machine_model_t& layout, const emulation::call_result_t& newest );

        /// @brief gives the machines with the layout of the last one the transitions and exits of each other
        void pool_with_last( );

        [[nodiscard]] merge_options_t merge_options( const explored_trace_t& t, std::string_view what );
        [[nodiscard]] std::expected< merged_t, merge_refusal_t > merge(
            const explored_trace_t& t, const merge_options_t& options );

        /// @brief one model for all inputs that go without a loop, if @p r depends on its inputs at all
        [[nodiscard]] std::optional< merged_t > merged_straight( const explored_trace_t& t, const replay::result_t& r );

        /// @brief makes @p found begin for every input that leads to it, and not only for those that get there the way
        ///        @p t did
        /// @return the path of the inputs that never get there, if some may not
        [[nodiscard]] std::optional< model::path_alt_t > merge_before( const explored_trace_t& t, found_loop_t& found );

        [[nodiscard]] std::expected< merged_t, std::string > merged_to_head(
            const explored_trace_t& t, const found_loop_t& found );

        /// @brief what each part of the state of @p loop is at its head after @p merged. for the inputs of @p t that
        ///        has to be what the loop began with, and a constant has to be one for every input
        [[nodiscard]] std::expected< std::vector< symbolic::id_t >, std::string > starts_at(
            const explored_trace_t& t, const model::loop_model_t& loop, const merged_t& merged );

        [[nodiscard]] std::expected< void, std::string > check( const explored_trace_t& t ) const;

        /// @brief notes what @p t writes outside of the stack and the outputs
        void note_side_effects( const explored_trace_t& t );

        /// @brief makes one machine of all alternatives, if that gives the same answers
        void unify( );

        symbolic::c_arena&            m_arena;
        const emulation::c_program&   m_image;
        emulation::c_emulator&        m_emulator;
        const emulation::call_spec_t& m_spec;
        const explore_options_t&      m_options;
        const explored_inputs_t&      m_inputs;
        search_t&                     m_search;

        model::function_model_t       m_fm{ };
        std::uint64_t                 m_readable_work{ }; ///< see c_readable
        std::vector< inputs_t >       m_taken{ };         ///< by take_straight_paths
        std::set< model::position_t > m_not_merged{ };    ///< loops whose prefix cannot be merged

        /// merges that a loop has stopped. most likely it is on every straight path
        std::size_t m_stopped_by_loop{ };
    };

} // namespace devmp::devirt::recovery
