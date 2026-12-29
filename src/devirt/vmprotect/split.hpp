#pragma once

#include <optional>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief a function cut into instructions from its first byte on
    struct split_t {
        std::vector< binary::c_rva > m_starts{ }; ///< a byte that starts no instruction counts as one

        /// every byte belongs to an instruction, and all branches into the function lead to the start of one
        bool m_sure{ };
    };

    /// @brief splits listed functions, and knows the places in them that numbers of the program name
    /// @note a program gets to code that no branch leads to by a number: an address, a distance from the start of the
    ///       image, as in tables of MSVC and of exception handlers, or a distance from the table itself, as in those of
    ///       clang. data inside of a function may put the split out of step with the code. what follows the data then
    ///       is named by such a number, or the split notices that it is wrong
    class c_splitter {
    public:
        /// @param vm not searched for numbers
        c_splitter( const emulation::c_program& image, const binary::pe::section_t& vm );

        [[nodiscard]] split_t split( const binary::pe::function_t& f ) const;

        /// @brief the named places from @p begin up to @p end, in order
        [[nodiscard]] std::span< const binary::c_rva > named_in( binary::c_rva begin, binary::c_rva end ) const;

        /// @brief whether the distance of @p at from the start of the image is anywhere outside the VM and the
        ///        exception table, aligned or not: what handlers are told is packed
        [[nodiscard]] bool is_named( binary::c_rva at ) const;

    private:
        /// @brief collects the distances from the start of the image in @p s. if there is only code in it a single one
        ///        is probably a part of an instruction, and only two in a row count
        void read_distances( const binary::pe::section_t& s );

        /// @brief collects the entries of tables that the code in @p s takes the address of
        void read_tables( const binary::pe::section_t& s );

        const emulation::c_program&  m_image;
        const binary::pe::section_t& m_vm;
        std::vector< bool >          m_unwind;   ///< marks the bytes of the exception table and of unwind data
        std::vector< binary::c_rva > m_named{ }; ///< sorted
    };

} // namespace devmp::devirt::vmprotect
