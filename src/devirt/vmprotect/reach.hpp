#pragma once

#include <optional>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    struct reach_t {
        std::vector< binary::c_rva >   m_led_to{ };    ///< where calls, jumps and addresses lead, sorted
        std::optional< binary::c_rva > m_enters_vm{ }; ///< the first instruction found that goes on in the VM
    };

    /// @brief what the program's own code may get to, starting where the program is entered: the entry point, exports,
    ///        listed functions with what exceptions run for them, addresses in its data and @p more
    /// @param vm the section of the VM
    /// @param replaced places that lead nowhere now, sorted
    /// @note instructions are followed both ways of a branch and past calls. a jump to an unknown value may go to
    ///       anything that reads as a branch up to the end of its function. what is not reached is dead: the protector
    ///       leaves pieces of the VM in the bodies it has emptied. those in place of an exception handler are still in
    ///       the exception table, but nothing else names them
    [[nodiscard]] reach_t reach_of(
        const emulation::c_program&      image,
        const binary::pe::section_t&     vm,
        std::span< const binary::c_rva > replaced,
        std::span< const binary::c_rva > more );

    /// @brief every address of code outside @p vm that the program has in its data or takes in its code, sorted. a
    ///        function that is only called through a pointer is among them
    [[nodiscard]] std::vector< binary::c_rva > addresses_taken(
        const emulation::c_program& image, const binary::pe::section_t& vm );

} // namespace devmp::devirt::vmprotect
