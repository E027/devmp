#pragma once

#include <optional>

#include "binary/address.hpp"
#include "binary/pe/scope_table.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief which table of try blocks the exception handler at @p code reads, none if it is another one
    /// @note windows' own for C is known by its name where it is imported. a copy of it that was linked in, and those
    ///       of Delphi and Free Pascal, are known by what they do with a made-up exception
    [[nodiscard]] std::optional< binary::pe::e_scopes > scopes_read_by(
        const emulation::c_program& image, binary::c_rva code );

    /// @brief the handler that the one at @p code passes all its arguments to after checking a stack cookie. none if it
    ///        calls no such handler, or calls it even if its data does not ask for that
    [[nodiscard]] std::optional< binary::c_rva > handed_over_by(
        const emulation::c_program& image, binary::c_rva code );

} // namespace devmp::devirt::vmprotect
