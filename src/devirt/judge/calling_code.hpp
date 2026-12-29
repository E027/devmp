#pragma once

#include <expected>
#include <optional>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/seen_run.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::judge {

    struct built_program_t {
        replacement_t        m_replacement{ };
        emulation::c_program m_program; ///< the image with the new code in it
    };

    /// @brief compiles @p tree, the effects of the function at @p rva, and puts the code into a copy of @p image
    [[nodiscard]] std::expected< built_program_t, std::string > build_calling_code(
        const binary::pe::c_file&   file,
        const emulation::c_program& image,
        binary::c_rva               rva,
        symbolic::c_arena&          arena,
        const model::c_effect_tree& tree,
        const codegen::calling_t&   calling,
        bool                        can_refuse );

    /// @brief the part of @p calling that says how exceptions are handled, taken from the protected function
    void set_exception_handling( codegen::calling_t& calling, const recovery::blocks::lifted_function_t& lifted );

    /// @brief two programs whose code for @p lifted fills every undefined value with a byte, another one in each. see
    ///        left_over_shown_t
    /// @note they are only compared with each other, so it does not matter which registers the code keeps
    [[nodiscard]] std::vector< emulation::c_program > programs_showing_left_over(
        const binary::pe::c_file&            file,
        const emulation::c_program&          image,
        binary::c_rva                        rva,
        recovery::blocks::lifted_function_t& lifted,
        diagnostics::c_journal&              log );

    /// @brief the stack memory of a variable size that the function of @p tree reserves, none if it does not. if it
    ///        does so in several places, the highest one counts
    [[nodiscard]] std::optional< calling_input_t::taken_t > reserved_memory( const model::c_effect_tree& tree );

} // namespace devmp::devirt::judge
