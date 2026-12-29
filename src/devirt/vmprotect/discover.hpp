#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief a direct call or jmp from the program's code into the VM. VMProtect 3.8 puts one in place of the body of
    ///        a virtualized function
    struct vm_entry_t {
        binary::c_rva m_site_rva{ };  ///< the function that has it, or the branch itself outside of listed functions
        binary::c_rva m_entry_rva{ }; ///< where it leads
    };

    /// @brief all of these by a look at the code, one per site. an optimized build often hides the branch behind a
    ///        stub, so a site may not be the start of a function: discover_vm_functions tries them out
    [[nodiscard]] std::vector< vm_entry_t > scan_vm_entries( const emulation::c_program& image );

    /// @brief a virtualized function that was run to make sure
    struct vm_function_t {
        binary::c_rva m_head_rva{ };     ///< where callers call it
        binary::c_rva m_vm_rva{ };       ///< the first address in the VM's section it got to
        std::size_t   m_prefix_steps{ }; ///< native instructions before that
        bool          m_returns{ };      ///< the run came to an end
        std::string   m_error{ };        ///< why not, if it did not

        /// what it was called with. an argument that turned out to be a pointer is one into the scratch memory
        std::vector< std::uint64_t > m_args{ };

        /// other candidates that its run went through: pieces of its stub and places where it enters the VM again
        std::vector< binary::c_rva > m_inner{ };
    };

    /// @brief how many emulators to run at once. each one records a whole call, so there is an upper limit
    [[nodiscard]] unsigned default_workers( ) noexcept;

    /// @brief the arguments candidates are called with. small enough for loops to end, and as pointers they fault at an
    ///        address that tells which one it was
    inline constexpr arch::register_arguments_t< std::uint64_t > k_markers{ 0x105, 0x307, 0x509, 0x70B };

    inline constexpr std::uint64_t k_discovery_steps{ 20'000'000 };

    /// @brief the virtualized functions of @p image. everything that may begin a function is called with @p args, and
    ///        the ones that soon get into the VM without returning or entering another function are it
    /// @note calling the branch into the VM is no use, the stub before it pushes the key the VM needs. a candidate that
    ///       the run of another one goes through is a piece of that one, unless the exception table lists it
    /// @param max_steps for each run
    /// @param workers has no influence on the result
    [[nodiscard]] std::vector< vm_function_t > discover_vm_functions(
        const emulation::c_program&      image,
        std::span< const std::uint64_t > args      = k_markers,
        std::uint64_t                    max_steps = k_discovery_steps,
        unsigned                         workers   = default_workers( ) );

    enum class e_protection : std::uint8_t {
        none,        ///< the section with the unusual name is the program's own
        virtualized, ///< a function runs in a VM
        mutated,     ///< no VM, but bodies of functions were moved out and replaced by a jump
    };

    /// @brief whether VMProtect was used on @p image at all, judged by the behaviour of the functions in @p found
    /// @note a section with an unusual name proves nothing, many files of Windows have one, .fothk for example, and so
    ///       do drivers. either a run has to save the flags and then go from handler to handler by indirect jumps, or a
    ///       listed function with a whole body has to begin with a jump out of it: no compiler writes a body that
    ///       nothing reaches. this is one answer for the whole image, because the section may only be erased if no
    ///       function needs it any more
    [[nodiscard]] e_protection protection_of(
        const emulation::c_program& image, emulation::c_emulator& emulator, std::span< const vm_function_t > found );

} // namespace devmp::devirt::vmprotect
