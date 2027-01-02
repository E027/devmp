#pragma once

#include <cstddef>
#include <expected>
#include <filesystem>
#include <string>

#include "binary/pe/file.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief a file that refers to its imports as the compiler wrote it, with a slot for each of them
    struct restored_t {
        binary::pe::c_file m_file; ///< not complete: no import table names the slots yet, see rebuild

        /// as the loader leaves it. every function that the loader could have resolved is among the imports
        emulation::c_program m_image;
        std::size_t          m_references{ }; ///< places that refer to an import
    };

    /// @brief whether @p file, mapped as @p image, starts in a loader of VMProtect, which hides its imports
    [[nodiscard]] bool hides_imports( const binary::pe::c_file& file, const emulation::c_program& image );

    /// @brief runs that loader and puts ordinary references to the import table in place of the calls that compute the
    ///        address of an import
    /// @param program the path of the file, which decides what DLLs it gets
    /// @note the loader stays the entry point, because what is still virtual finds its imports in a way only the loader
    ///       knows. an error if the loader does not get to the program, or changes anything but imports, as in a packed
    ///       file
    [[nodiscard]] std::expected< restored_t, std::string > restore_imports(
        const binary::pe::c_file& file, const emulation::c_program& image, const std::filesystem::path& program );

} // namespace devmp::devirt
