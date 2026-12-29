#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/recovery/paths/missing_inputs.hpp"
#include "devirt/recovery/paths/sampling.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/call_spec.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief begins the error for code that is no function to replace: a piece of the entry of the VM, or something
    ///        that needs the program around it, like main
    inline constexpr std::string_view k_not_callable{ "not callable on its own: " };

    struct explore_options_t {
        std::vector< std::uint64_t > m_call_args{ }; ///< arguments that are no input. missing ones are zero

        /// the scratch page before the memory inputs are written there. empty if no pointer is passed
        std::vector< std::uint8_t > m_scratch{ };

        /// their values follow those of the registers wherever inputs are listed
        std::vector< model::memory_input_t > m_memory_inputs{ };
        std::vector< std::string >           m_inputs{ }; ///< registers

        std::size_t m_max_traces{ 40 }; ///< without those that sampling chooses or that are taken again

        /// what tracing may cost, see recovery::work. the first trace is taken in any case. it is no time, so a slow
        /// machine gets the same model. 24e9 are about 240 s on a fast one
        std::uint64_t m_work_budget{ 24'000'000'000 };
        std::uint64_t m_max_steps{ 50'000'000 }; ///< of one call

        /// called with the complete model before its expressions are shortened. to_native needs it like this: it knows
        /// a buffer that is read by the shape the replay gave to its address
        std::function< void( const model::function_model_t& ) > m_on_built{ };

        /// whether the caller makes an input of something that was read. there is no model then, because the next
        /// exploration takes the other traces again anyway
        std::function< bool( const model::memory_input_t& ) > m_restart_on{ };

        bool m_follow{ };        ///< ends at an input that is used as a pointer to nowhere, see search_t::m_followed
        bool m_page_in_cells{ }; ///< see merge_options_t

        /// the memory inputs are whole buffers. an input that makes the function read past the end has no answer then.
        /// otherwise what lies there is followed, like the end of a string
        bool m_whole_buffers{ };

        bool m_merge_decisions{ true }; ///< one model for all paths without a loop, see merge.hpp
        bool m_merge_prefix{ true };    ///< the same for the code before a loop
        bool m_merge_debug{ };          ///< puts each step of a merge into the journal
        bool m_synthesize{ true };      ///< looks for shorter expressions
        bool m_llvm{ true };            ///< lets LLVM shorten them too
    };

    /// @brief what an exploration has seen besides the model
    struct search_t {
        missing_inputs_t m_missing{ };

        /// index of an input that is used as a pointer to nowhere. the caller has to give it memory
        std::optional< std::size_t > m_followed{ };

        /// a variable of the program that is used like this. the model knows nothing of what happens then
        std::string m_followed_variable{ };

        /// all traces in their order. an alternative that was joined with others only knows one of them
        std::vector< inputs_t > m_traced{ };

        /// the inputs that merging has solved for. many a branch is only reached by these
        std::vector< inputs_t > m_merged{ };

        std::uint64_t          m_work{ }; ///< of the traces
        double                 m_ms{ };   ///< of everything. 0 if there is no model
        diagnostics::c_journal m_log{ };
    };

    struct exploration_t {
        std::optional< model::function_model_t > m_model{ }; ///< none if explore_options_t::m_restart_on ended it
        search_t                                 m_search{ };
    };

    /// @brief how the function at @p rva gets its inputs. fails if one of the registers carries no argument
    [[nodiscard]] std::expected< emulation::call_spec_t, std::string > call_spec_of(
        binary::c_rva rva, const explore_options_t& options );

    /// @brief makes a model of the function at @p rva out of single runs
    /// @param args the inputs of the first one
    /// @note a trace shows one path and the condition on the inputs that leads there. as long as some input meets none
    ///       of these conditions, one like that is traced next. once there is none left, the model covers every input
    [[nodiscard]] std::expected< exploration_t, std::string > explore_function(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        emulation::c_emulator&      emulator,
        binary::c_rva               rva,
        inputs_t                    args,
        const explore_options_t&    options );

} // namespace devmp::devirt::recovery
