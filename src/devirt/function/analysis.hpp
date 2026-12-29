#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "devirt/function/arguments.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/native_function.hpp"
#include "devirt/recovery/memory/native_memory.hpp"
#include "devirt/recovery/paths/explore.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::function {

    using recovery::k_not_callable;

    /// @brief the error of analyze if every run calls a function outside the program before it returns
    inline constexpr std::string_view k_calls_out{ "it calls functions outside the program: " };

    /// @brief what is known of a function after its exploration
    struct analysis_t {
        std::vector< std::uint64_t >                m_arguments{ }; ///< of the call that the exploration began with
        std::vector< object_t >                     m_objects{ };   ///< what its pointers point to
        std::vector< std::uint8_t >                 m_scratch{ };   ///< the page as a call finds it
        std::vector< recovery::pointer_argument_t > m_pointers{ };
        recovery::explore_options_t                 m_options{ }; ///< with every input found

        symbolic::c_arena                                     m_arena{ };
        std::expected< model::function_model_t, std::string > m_model{ std::unexpected( std::string{ } ) };
        recovery::search_t                                    m_search{ }; ///< how m_model was found

        /// a function outside the program that some run called. the model does not cover such runs. empty if there were
        /// none
        std::string       m_calls{ };
        symbolic::c_arena m_native_arena{ };

        /// the model in the form that works on memory directly
        std::expected< model::native_function_t, std::string > m_native{ std::unexpected( std::string{ } ) };
        double                                                 m_native_ms{ };
        std::chrono::steady_clock::time_point                  m_started{ }; ///< the last exploration

        /// @brief an analysis with one more null pointer than another one
        struct null_case_t {
            std::size_t m_of{ };     ///< the other one: 0 is this analysis, k + 1 the one of m_null_cases[ k ]
            std::size_t m_object{ }; ///< index of the pointer among the objects, the same in both
            std::unique_ptr< analysis_t > m_analysis{ }; ///< none if the exploration failed
        };

        std::vector< null_case_t > m_null_cases{ }; ///< each comes after the one it refers to
    };

    /// @brief what an analysis is for
    enum class e_depth : std::uint8_t {
        inputs, ///< the inputs, and calls along different paths. enough for judging code that was made another way
        model,  ///< also the model
    };

    /// @brief explores @p f on @p emu
    /// @return an error if there was nothing to explore. if the exploration itself failed, m_model has the error
    [[nodiscard]] std::expected< std::unique_ptr< analysis_t >, std::string > analyze(
        const emulation::c_program&     image,
        emulation::c_emulator&          emu,
        const vmprotect::vm_function_t& f,
        diagnostics::c_journal&         log,
        e_depth                         depth   = e_depth::model,
        bool                            profile = false );

} // namespace devmp::devirt::function
