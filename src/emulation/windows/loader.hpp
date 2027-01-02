#pragma once

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/program.hpp"
#include "emulation/windows/process.hpp"

namespace devmp::emulation::windows {

    struct loader_options_t {
        /// basic blocks. a file with everything turned on (ultra, four VMs, complexity 100) takes about 840 million
        std::uint64_t                  m_max_steps{ 2'000'000'000 };
        std::optional< binary::c_rva > m_stop_rva{ }; ///< the original entry point if it is known, the run ends there

        /// its path, which decides what DLLs it gets
        std::filesystem::path m_program{ };
        computer_t            m_computer{ };
    };

    /// @brief the image after its loader has run
    struct loaded_t {
        c_program     m_image; ///< with the memory the loader has left. the imports it has resolved follow the others
        binary::c_rva m_stop_rva{ }; ///< where the run was stopped, the original entry point. 0 if the loader returned
        std::string   m_stop_why{ };
        std::uint64_t m_steps{ };        ///< basic blocks
        diagnostics::c_journal m_log{ }; ///< every call of Windows in order, and when each section was first entered
    };

    /// @brief runs the loader of a packed image (VMProtect's unpacker and import resolver) and takes the image as it is
    ///        after that: sections restored, and every resolved import bound to a stub of ours. the run starts at the
    ///        entry point, for a DLL with DLL_PROCESS_ATTACH, and ends at restored code, at the original entry point or
    ///        when the loader returns
    /// @note Windows is only simulated as far as the loader asks for it. GetProcAddress gives a stub for every
    ///       function, so an import call that VMProtect computes ends up at a stub that names the import, just like a
    ///       call through the import table
    /// @return an error if the run ends anywhere else, with the place and the reason: a function the simulation does
    ///         not have, ExitProcess, memory that is not mapped
    [[nodiscard]] std::expected< loaded_t, std::string > run_loader(
        const c_program& image, const loader_options_t& options );

} // namespace devmp::emulation::windows
