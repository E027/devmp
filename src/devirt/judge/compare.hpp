#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "binary/pe/object.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/judge/live_code.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/judge/touched.hpp"
#include "devirt/judge/variants.hpp"
#include "devirt/model/function_model.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// the fallback returns this to the judge, so that a refusal can be recognised
    inline constexpr std::uint64_t k_marked{ 0xDEAD'DEAD'DEAD'DEAD };

    /// @brief the function to judge code of, and the calls to compare on
    struct trial_t {
        const emulation::c_program&          m_image;
        binary::c_rva                        m_rva{ };
        const function::analysis_t&          m_analysis;
        std::vector< model::memory_input_t > m_globals{ }; ///< globals_of( m_analysis )
        std::vector< function::input_t >     m_inputs{ };
    };

    /// @brief a variant whose code compiled, with its model's answers for every input
    struct prepared_t {
        const variant_t*            m_variant{ };
        binary::pe::object::block_t m_block{ }; ///< as it goes into the file
        c_live_code                 m_code;     ///< the same bytes, to run here
        double                      m_compile_ms{ };
        double                      m_model_ms{ };
        std::vector< answer_t >     m_answers{ };
    };

    /// @brief the protected function on one input
    struct real_t {
        bool                        m_returned{ };
        bool                        m_ran_on{ };
        std::uint64_t               m_rax{ };
        std::vector< std::uint8_t > m_page{ };
        function::data_t            m_changed{ }; ///< variables of the program that differ from the image
        arch::c_register_set        m_kept{ };
        emulation::disturbed_t      m_disturbed{ };
        bool                        m_called_out{ }; ///< it did not return because it called out of the program
    };

    /// @brief runs the protected function on each input that is needed for judging @p prepared
    [[nodiscard]] std::vector< real_t > protected_answers(
        const trial_t&                trial,
        emulation::c_emulator_pool&   oracles,
        std::span< const prepared_t > prepared,
        diagnostics::c_journal&       log );

    /// @brief the volatile registers that the protected function leaves unchanged. the compiler knew the function, so
    ///        its callers may rely on that
    [[nodiscard]] arch::c_register_set kept_in( std::span< const real_t > reals );

    /// @brief whether some call left a new value in xmm0
    [[nodiscard]] bool leaves_xmm0( std::span< const real_t > reals );

    /// @brief whether the protected function answers differently with another image base, stack, caller, thread or
    ///        processor. code made from a model of one case would be wrong in another
    /// @note found by running some inputs again (e_call_mode::elsewhere), also in a moved image, and comparing with @p
    ///       reals
    [[nodiscard]] bool depends_on_circumstances( const trial_t& trial, std::span< const real_t > reals );

    /// @brief what the code of a variant did on one input
    struct ran_t {
        bool                        m_returned{ };
        std::uint64_t               m_rax{ };
        bool                        m_inside{ }; ///< it did not write outside of the page
        std::vector< std::uint8_t > m_page{ };
        function::data_t            m_changed{ };
        double                      m_ms{ };
    };

    /// @brief runs the code of variants in this process. only one can exist at a time, because the page for the code's
    ///        memory has a fixed address (c_live_page)
    class c_code_runner {
    public:
        [[nodiscard]] static std::expected< c_code_runner, std::string > make( const trial_t& trial );

        /// @brief runs the code of @p p on @p input. pointers in the results are translated to those of the emulator
        [[nodiscard]] ran_t run( const prepared_t& p, const function::input_t& input ) const;

        /// @brief the same without memory at @p edge
        [[nodiscard]] ran_t run( const prepared_t& p, const edge_t& edge ) const;

    private:
        /// @param without the page without memory, relative to the start of the buffers
        [[nodiscard]] ran_t run(
            const prepared_t& p, const function::input_t& input, std::optional< std::int64_t > without ) const;

        c_code_runner( const trial_t& trial, c_live_page page );

        const trial_t* m_trial{ };
        c_live_page    m_page;
    };

    struct verdict_t {
        std::size_t m_judged{ };
        std::size_t m_unknown{ };
        std::size_t m_handed{ }; ///< calls with unusual pointers that the code hands over to the original body
        std::size_t m_wrong{ };
        std::string m_first_wrong{ };
        std::string m_unknown_at{ }; ///< the arguments of the first few calls it has no answer for
        double      m_code_ms{ };
    };

    /// @brief compares one variant with the protected function on every input. where the model has an answer, the code,
    ///        the model and the protected function have to agree on rax, the page and the variables. where it has none
    ///        and the protected function returns, the call counts as unknown
    /// @param edges places without memory, at which the code must not fault
    [[nodiscard]] verdict_t judge_variant(
        const trial_t&            trial,
        const prepared_t&         p,
        std::span< const real_t > reals,
        std::span< const edge_t > edges,
        const c_code_runner&      runner );

} // namespace devmp::devirt::judge
