#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief a place where the program uses an import. the compiler has put an instruction there that reads the import
    ///        table, and the protector a call of its own code over it, which computes the same address
    struct import_reference_t {
        enum class e_kind : std::uint8_t {
            call, ///< call [ slot ]
            jump, ///< jmp [ slot ]
            load, ///< mov register, [ slot ]
        };

        binary::c_rva m_rva{ };
        e_kind        m_kind{ };
        arch::e_gpr   m_to{ };     ///< the register of a load
        std::size_t   m_import{ }; ///< in emulation::c_program::imports

        /// @brief of the instruction that was there
        [[nodiscard]] std::uint32_t size( ) const noexcept;

        bool operator==( const import_reference_t& ) const = default;
    };

    /// @brief every such place in the code of the program, in order
    /// @param image after its loader has run
    /// @note the calls are run one by one. one is taken if it gets to an import, or comes back with the address of one,
    ///       does nothing else that the program could notice, and does so with other registers as well
    [[nodiscard]] std::vector< import_reference_t > import_references( const emulation::c_program& image );

} // namespace devmp::devirt::vmprotect
