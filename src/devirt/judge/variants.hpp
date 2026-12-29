#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "arch/calling_convention.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/judge/touched.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::judge {

    /// @brief the constant data of the image: every section that is neither writable nor executable
    [[nodiscard]] std::vector< codegen::c_constant_t > constants_of( const emulation::c_program& image );

    /// @brief what a model answers for one input: the value and the page afterwards, or no value if it refuses
    struct answer_t {
        std::optional< std::uint64_t > m_value{ };
        bool                           m_stopped{ }; ///< it ran out of its budget, so there is no answer
        bool                           m_faulted{ }; ///< the code would leave the page, so it must not be run
        bool                           m_moved{ };   ///< the answer depends on the address of the page
        bool                           m_unasked{ }; ///< the model does not cover such pointers (input_t::m_points)
        std::vector< std::uint8_t >    m_page{ };
        std::vector< std::uint64_t >   m_globals{ }; ///< the value of each variable
    };

    /// writes a function as IR with the given interface
    using write_t =
        std::function< std::expected< symbolic::llvm::c_module, std::string >( const codegen::calling_t& ) >;

    /// @brief one form of the function: its IR, and the model that shows which inputs the code has answers for
    struct variant_t {
        std::string m_name{ };
        write_t     m_ir{ };

        /// @brief runs the model on a call
        std::function< answer_t( const function::input_t& ) > m_answer{ };
    };

    /// @brief code for the case that one more pointer is null
    struct null_code_t {
        std::string          m_name{ };
        write_t              m_ir{ }; ///< contains the code for further nulls as well. none if that case is not known
        arch::c_register_set m_kept{ arch::k_win64.volatiles( ) };
    };

    /// @brief the interface of @p e, or an error if an argument is not where a call would pass it
    [[nodiscard]] std::expected< codegen::calling_t, std::string > calling_of( const function::analysis_t& e );

    /// @brief all forms the function can be written in
    struct variants_t {
        codegen::calling_t       m_calling{ };
        std::vector< variant_t > m_variants{ }; ///< at least one
    };

    /// @brief the variants of the function @p e. they refer to @p image and @p e, which have to outlive them
    /// @param name of the function in the modules
    /// @param taken its interface
    /// @param always for each object the range that is always touched
    /// @param nulls for each object the code for a null pointer, none if the function does not return then
    /// @param lifted the function as recovered from its blocks, or null. if given, it is the only variant
    /// @return an error if it cannot be written in any form
    [[nodiscard]] std::expected< variants_t, std::string > variants_of(
        const emulation::c_program&           image,
        const function::analysis_t&           e,
        const std::string&                    name,
        std::span< const null_code_t* const > nulls,
        std::span< const extent_t >           always,
        std::size_t                           taken,
        recovery::blocks::lifted_function_t*  lifted,
        diagnostics::c_journal&               log );

} // namespace devmp::devirt::judge
