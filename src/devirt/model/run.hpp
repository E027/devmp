#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>

#include "arch/calling_convention.hpp"
#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::model {

    /// @brief whether @p next, what a component holds after a step, depends on what lies past an input buffer
    /// @note a run stops where such a value is missing, going on would only repeat that up to the limit. a value
    ///       missing for any other reason stays so until something needs it
    [[nodiscard]] bool may_read_past_buffer( const symbolic::c_arena& arena, symbolic::id_t next );

    /// @brief runs a loop for @p inputs (values by name), with at most @p max_iterations
    [[nodiscard]] loop_eval_t run_loop_model(
        const symbolic::c_arena&                                arena,
        const loop_model_t&                                     model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        std::uint64_t                                           max_iterations );

    /// @brief the same for several loops, with at most @p max_steps transitions
    [[nodiscard]] loop_eval_t run_machine_model(
        const symbolic::c_arena&                                arena,
        const machine_model_t&                                  model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        std::uint64_t                                           max_steps );

    /// @brief runs one model for many inputs. compiles its expressions once, and an iteration only computes what the
    ///        loop changes: most of the state often is a buffer that is only read
    /// @note arena and model must outlive it and must not change. it keeps values between steps, so it belongs to one
    ///       thread
    class c_function_runner {
    public:
        c_function_runner( const symbolic::c_arena& arena, const function_model_t& model );
        ~c_function_runner( );

        c_function_runner( const c_function_runner& )            = delete;
        c_function_runner& operator=( const c_function_runner& ) = delete;

        /// @brief see run_function_model
        [[nodiscard]] loop_eval_t run(
            const std::unordered_map< std::string, std::uint64_t >& inputs, std::uint64_t max_iterations );

    private:
        struct state_t;
        std::unique_ptr< state_t > m_state;
    };

    /// @brief runs a model for @p inputs. the first way whose condition holds and whose loops have an answer decides
    /// @note this is what the compiled code has to agree with
    [[nodiscard]] loop_eval_t run_function_model(
        const symbolic::c_arena&                                arena,
        const function_model_t&                                 model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        std::uint64_t                                           max_iterations );

    /// @brief every value in the answer @p model that differs from a call which has returned @p rax and left @p memory
    ///        in @p outputs. empty if there is none
    [[nodiscard]] std::string differences(
        const loop_eval_t&                model,
        std::uint64_t                     rax,
        std::span< const std::uint64_t >  memory,
        std::span< const memory_input_t > outputs );

} // namespace devmp::devirt::model
