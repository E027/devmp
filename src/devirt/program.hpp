#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/rebuilt_comparison.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt {

    /// @brief the result for one function
    struct function_report_t {
        binary::c_rva m_rva{ };
        bool          m_native{ };

        /// false for a part of the VM, or for code that cannot run on its own, such as main
        bool        m_callable{ true };
        bool        m_listed{ }; ///< the exception table has it, unlike most pieces of the protector
        std::size_t m_code_size{ };
        std::size_t m_judged{ };  ///< calls compared with the protected function
        std::size_t m_unknown{ }; ///< calls that only the protected function answers
        bool        m_partial{ }; ///< some calls are known to go to the original body

        judge::reach_t m_reach{ }; ///< how much of the code these calls have reached

        /// the code can go to the original body, even if none of the compared calls did
        bool                   m_falls_back{ };
        std::string            m_why{ }; ///< why it stays virtual, or partly virtual
        double                 m_seconds{ };
        diagnostics::c_journal m_log{ }; ///< the analysis in detail
    };

    struct options_t {
        unsigned m_jobs{ 4 }; ///< number of functions to work on at the same time

        /// also replace functions whose code does not know every answer. such calls go to the original body
        bool                         m_partial{ };
        std::vector< binary::c_rva > m_only{ }; ///< if not empty, only these functions are replaced
        std::vector< binary::c_rva > m_skip{ }; ///< these are not replaced

        /// the path of the program, which decides what DLLs the loader of a protector gets
        std::filesystem::path m_program{ };
    };

    struct result_t {
        std::vector< std::uint8_t >      m_file{ };
        std::vector< function_report_t > m_functions{ };
        std::vector< binary::c_rva >     m_still_virtual{ }; ///< places from which the program still enters the VM
        bool                             m_vm_seen{ };    ///< a VM has been seen running. nothing is erased otherwise
        bool                             m_vm_kept{ };    ///< the VM stays because a new function can go back to it
        bool                             m_vm_wiped{ };   ///< see rebuilt_t::m_vm_wiped
        std::size_t                      m_compared{ };   ///< number of calls that were repeated in the rebuilt file
        std::size_t                      m_references{ }; ///< to imports the protector had hidden, now ordinary ones
        diagnostics::c_journal           m_log{ };        ///< of the rebuild: which sections were erased, or why not
    };

    /// @brief the functions of @p found that @p options does not exclude
    [[nodiscard]] std::vector< vmprotect::vm_function_t > chosen(
        std::vector< vmprotect::vm_function_t > found, const options_t& options );

    /// @brief moves @p file to the usual base of linkers if its own is a power of two. none if it is not, or if the
    ///        file cannot be moved
    /// @note functions compute with powers of two and with one less than these, for example to extend a sign. such a
    ///       number would be mistaken for an address in the image
    [[nodiscard]] std::optional< binary::pe::c_file > moved_off_a_number(
        const binary::pe::c_file& file, const emulation::c_program& image );

    /// @brief replaces the virtualized functions of @p file, which is mapped as @p image, by native code
    /// @param done called for every finished function, from the thread that has worked on it. never by two threads at
    ///        once
    [[nodiscard]] std::expected< result_t, std::string > devirtualize(
        const binary::pe::c_file&                                file,
        const emulation::c_program&                              image,
        const options_t&                                         options,
        const std::function< void( const function_report_t& ) >& done = { } );

    /// @brief rebuilds the file with new code for @p functions and compares every one of them. those that differ are
    ///        removed and the rest is rebuilt again, until all agree. an error if the file cannot be written or no
    ///        function is left
    /// @param compared the calls to compare. removed functions are removed here as well
    /// @param left called for every removed function
    [[nodiscard]] std::expected< void, std::string > keep_right(
        const binary::pe::c_file&                           file,
        const emulation::c_program&                         image,
        std::vector< replacement_t >&                       functions,
        std::vector< compared_t >&                          compared,
        const options_t&                                    options,
        result_t&                                           out,
        const std::function< void( const difference_t& ) >& left );

    /// @brief the places from which the program still enters the VM once @p functions are replaced. found in the code
    ///        (vmprotect::reach_of), and by running the functions that this code leads to
    [[nodiscard]] std::vector< binary::c_rva > still_virtual(
        const binary::pe::c_file& file, const emulation::c_program& image, std::span< const replacement_t > functions );

} // namespace devmp::devirt
