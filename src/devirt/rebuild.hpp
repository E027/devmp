#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/object.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief a filter function inside the VM that only the exception tables of the new code refer to, see
    ///        codegen::filter_name
    struct filter_t {
        binary::c_rva               m_rva{ };
        binary::pe::object::block_t m_code{ }; ///< placed next to the code that uses it. empty as long as it is unknown
        std::size_t                 m_entry{ }; ///< the function's offset in m_code
    };

    /// @brief the code that takes the place of the function at @ref m_rva
    struct replacement_t {
        binary::c_rva               m_rva{ };
        binary::pe::object::block_t m_code{ };
        std::size_t                 m_entry{ }; ///< the function's offset in m_code

        /// @brief the code does not know every answer. its references to codegen::k_fallback then lead to the original
        ///        body, so that body and the VM have to stay
        bool m_can_refuse{ };

        /// the exception handler of the program, for the symbols of codegen::is_handler. none if m_code has no tables
        std::optional< binary::c_rva > m_handler{ };

        std::vector< filter_t > m_filters{ };
    };

    struct rebuilt_t {
        std::vector< std::uint8_t > m_file{ };

        /// where the new filters are (replacement_t::m_filters), by the function that uses one and its old address
        std::map< std::pair< binary::c_rva, binary::c_rva >, binary::c_rva > m_filters{ };

        std::size_t            m_code_size{ }; ///< size of the new section
        diagnostics::c_journal m_log{ };
        bool                   m_vm_wiped{ }; ///< a VM section was given, and nothing needs it any more
    };

    /// @brief a copy of @p file in which each of @p functions returns at once. whatever still enters the VM there does
    ///        so itself, not by calling one of them
    [[nodiscard]] std::vector< std::uint8_t > returning(
        const binary::pe::c_file& file, std::span< const replacement_t > functions );

    /// @brief replaces @p functions in @p file, which is mapped as @p image
    /// @param vm the section of the VM, to be filled with int3 together with the old bodies, as far as their end is
    ///        known. null if it has to stay, because something still enters it (still_virtual) or because it was never
    ///        seen running (vmprotect::protection_of)
    /// @note no other section is changed. the VM's stays as well if windows reads something in it, except for the load
    ///       configuration and the tables of control flow guard: these are left out and the rest is erased. the
    ///       exception table is written anew with entries for the new code and without those of erased functions
    /// @note if the protector's loader has to run first (c_program::loader), the import table is written anew. that
    ///       loader goes together with the VM: the program then starts at its own entry point
    [[nodiscard]] std::expected< rebuilt_t, std::string > rebuild(
        const binary::pe::c_file&        file,
        const emulation::c_program&      image,
        std::span< const replacement_t > functions,
        const binary::pe::section_t*     vm );

} // namespace devmp::devirt
