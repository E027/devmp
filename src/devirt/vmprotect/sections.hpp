#pragma once

#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief whether compilers and linkers call sections like @p s
    /// @warning only a hint, a program may name its sections as it likes. good enough to refuse something, never to
    ///          erase it
    [[nodiscard]] bool has_usual_name( const binary::pe::section_t& s );

    /// @brief whether the code in @p s is the program's own, by the name of the section
    [[nodiscard]] bool is_program_code( const binary::pe::section_t& s );
    [[nodiscard]] bool is_program_code( const emulation::c_program& image, binary::c_rva at );

    /// @brief whether the code in @p s is the protector's, by the name of the section
    [[nodiscard]] bool is_protector_code( const binary::pe::section_t& s );
    [[nodiscard]] bool is_protector_code( const emulation::c_program& image, binary::c_rva at );

    /// @brief whether @p s is one of the protector's, which come last and start with one for code
    [[nodiscard]] bool is_of_protector( const emulation::c_program& image, const binary::pe::section_t& s );

    /// @brief whether @p s is @p vm, or has the loader if the program has one. that one has code of the VM too, and
    ///        what looks like an address of the program in there is none
    [[nodiscard]] bool is_vm_or_loader(
        const emulation::c_program& image, const binary::pe::section_t& vm, const binary::pe::section_t& s );

    /// @brief whether @p s holds variables of the program. a section with an unusual name does if it comes before the
    ///        protector's
    [[nodiscard]] bool holds_variables( const emulation::c_program& image, const binary::pe::section_t& s );

    /// @brief the section that most likely has the VM and its bytecode, null if none qualifies
    /// @note VMProtect gives it a random name. protection_of tells whether a VM really runs there
    [[nodiscard]] const binary::pe::section_t* identify_vm_section( const emulation::c_program& image );

    /// @brief the sections with the program's own code, whatever their names are: all executable ones except @p vm and,
    ///        in a packed file, the one of the loader
    [[nodiscard]] std::vector< const binary::pe::section_t* > code_sections(
        const emulation::c_program& image, const binary::pe::section_t* vm );

} // namespace devmp::devirt::vmprotect
