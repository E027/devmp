#pragma once

#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>

#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief names the functions that the program's own code calls, imported ones included, as emulation::name_of does
    class c_called_names {
    public:
        explicit c_called_names( const emulation::c_program& image );

        /// @brief what the call @p i goes to, none if it goes through any pointer but an import. @p next is the address
        ///        behind it
        [[nodiscard]] std::optional< std::string > called_by(
            const arch::x64::instruction_t& i, binary::c_rva next ) const;

        /// @brief the function at @p at, or the import it is only a jump to. none outside the program's code
        [[nodiscard]] std::optional< std::string > name_of( binary::c_rva at ) const;

        /// @brief the import that the code at @p at is only a jump to
        [[nodiscard]] std::optional< std::string > jumps_to( binary::c_rva at ) const;

    private:
        const emulation::c_program&            m_image;
        std::map< binary::c_rva, std::string > m_imports{ }; ///< by the slot
    };

    /// @brief the functions of a program, imported ones included, that never come back
    /// @note a compiler that knows a function never returns puts nothing behind the call: there the calling function
    ///       ends, or only padding follows. nobody does that with a function that returns, its caller would run into
    ///       whatever comes next. a function that ends in such a call on every way is one itself. so is one that raises
    ///       an exception nobody can continue from, which not every compiler knows. virtual functions say nothing, the
    ///       protector fills their bodies with something that looks like code
    class c_no_return {
    public:
        /// the program is only searched the first time
        explicit c_no_return( const emulation::c_program& image );

        /// @brief as emulation::name_of names them
        [[nodiscard]] const std::set< std::string >& names( ) const noexcept { return m_known->m_names; }

        /// @brief whether the call @p i goes to one of them. @p next is the address behind it
        [[nodiscard]] bool ends_in( const arch::x64::instruction_t& i, binary::c_rva next ) const;

    private:
        struct known_t {
            std::set< std::string > m_names{ };
        };

        c_called_names                   m_called;
        std::shared_ptr< const known_t > m_known{ };
    };

} // namespace devmp::devirt::vmprotect
