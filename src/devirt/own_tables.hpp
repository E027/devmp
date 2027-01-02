#pragma once

#include <expected>
#include <string>

#include "binary/pe/file.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief finds what belongs in emulation::loader_t::m_tables: the table of the thread variables and that of the
    ///        delayed imports, if the headers name a copy in a section of the protector. the linker's are still in the
    ///        file, nothing was put over them
    /// @return an error if the one of the thread variables is not there. windows would go on calling the loader
    [[nodiscard]] std::expected< decltype( emulation::loader_t::m_tables ), std::string > own_tables(
        const binary::pe::c_file& file, const emulation::c_program& image );

} // namespace devmp::devirt
