#pragma once

#include <filesystem>
#include <optional>
#include <string>

namespace devmp::binary::windows {

    /// @brief the file windows takes for a DLL that @p program imports by @p name, none if it finds nothing: the one
    ///        next to the program, or that of this computer. API sets lead to the DLL behind them, and a manifest can
    ///        ask for another version, as most programs do for comctl32.dll
    /// @param program its path. only the DLLs of this computer are searched if it is empty
    /// @note no code of a DLL is run
    [[nodiscard]] std::optional< std::filesystem::path > dll_path(
        const std::filesystem::path& program, const std::string& name );

} // namespace devmp::binary::windows
