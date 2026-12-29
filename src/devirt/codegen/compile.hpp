#pragma once

#include <cstdint>
#include <expected>
#include <string>
#include <string_view>
#include <vector>

#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::codegen {

    /// @brief moves the functions of @p other into @p into, where they become internal
    [[nodiscard]] std::expected< symbolic::llvm::c_module, std::string > link(
        symbolic::llvm::c_module into, const symbolic::llvm::c_module& other );

    /// @brief @p module after -O2, as an x64 object file (COFF)
    [[nodiscard]] std::expected< std::vector< std::uint8_t >, std::string > compile( symbolic::llvm::c_module module );

    /// @brief the module of IR text @p ir after -O2, as an x64 object file (COFF)
    [[nodiscard]] std::expected< std::vector< std::uint8_t >, std::string > compile( std::string_view ir );

} // namespace devmp::devirt::codegen
