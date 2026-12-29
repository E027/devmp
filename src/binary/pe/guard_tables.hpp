#pragma once

#include <vector>

#include "binary/pe/file.hpp"

namespace devmp::binary::pe {

    /// @brief the tables of control flow guard: which addresses the program may call or jump to. only the load
    ///        configuration refers to them, no data directory does
    /// @note VMProtect moves some of them into its own section. windows refuses to load an image if they are broken
    [[nodiscard]] std::vector< directory_t > guard_tables( const c_file& file );

} // namespace devmp::binary::pe
