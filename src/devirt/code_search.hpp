#pragma once

#include <expected>
#include <string>

#include "binary/pe/file.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/recovery/blocks/vm_entry.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief finds native code for the function @p f and compares it with the protected one. the error says why there
    ///        is none
    /// @param known the virtualized functions of the program. @p f may call them without leaving the VM
    [[nodiscard]] std::expected< judge::chosen_code_t, std::string > code_of(
        const binary::pe::c_file&               file,
        const emulation::c_program&             image,
        emulation::c_emulator&                  explorer,
        emulation::c_emulator_pool&             oracles,
        const recovery::blocks::c_vm_functions& known,
        const vmprotect::vm_function_t&         f,
        diagnostics::c_journal&                 log );

} // namespace devmp::devirt
