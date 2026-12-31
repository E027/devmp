#pragma once

#include <cstddef>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/vmprotect/no_return.hpp"
#include "devirt/vmprotect/taken_registers.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief whether a call comes back to @p at: the protector's code, or the place behind a call in the program's own
    [[nodiscard]] bool is_return_address( const emulation::c_program& image, binary::c_address at );

    /// @brief why the new code cannot call the imported function @p name as the protected one does. empty if it can
    [[nodiscard]] std::string why_not_called( std::string_view name );

    /// @brief finds the functions of the program that the VM calls the way any caller would. the new code can call them
    ///        too, without knowing what they do. all methods are safe to call from several threads
    /// @note there are functions that take something in a register the convention says nothing about, or leave rax
    ///       alone and are known for it. their code shows it, see c_taken_registers
    class c_callees {
    public:
        /// @param before the program @p image was rebuilt from, if it was. what its functions take and leave is asked
        ///        there, since new code can show what the VM has hidden. what runs for an exception there does so here
        ///        too, even if no table of @p image names it any more
        explicit c_callees( const emulation::c_program& image, const emulation::c_program* before = nullptr );

        using ranges_t = std::vector< std::pair< binary::c_address, binary::c_address > >;

        /// @brief the program's own code, all of these functions begin there
        [[nodiscard]] const ranges_t& code( ) const noexcept { return m_code; }

        [[nodiscard]] const emulation::c_program& image( ) const noexcept { return m_image; }

        /// @brief the functions that never come back, imported ones included, named as emulation::name_of does
        [[nodiscard]] const std::set< std::string >& never_return( );

        /// @brief whether @p at, which is about to run, is such a function and was called by the VM, by code that
        ///        stands for a virtual function, or by what an exception runs
        /// @note if the function that runs goes on there by a jump it is a part of that function, unless the exception
        ///       table lists it
        [[nodiscard]] bool is_called( binary::c_address at, const emulation::arrival_t& how );

        // the rest is about the function at @p at. if it is not one of the image there is nothing to say

        /// @brief the xmm registers of arguments that it uses the upper halves of too, where the convention passes
        ///        nothing
        [[nodiscard]] arch::c_register_set vectors_of( binary::c_address at );

        /// @brief how many arguments it takes at most, those in registers included. none if its code does not tell
        [[nodiscard]] std::optional< std::size_t > arguments_of( binary::c_address at );

        /// @brief the registers a callee may change but this one does not, see kept_by
        [[nodiscard]] arch::c_register_set kept_over( binary::c_address at );

        /// @brief whether it may return a second result, see c_calling_convention::second_result: it changes that
        ///        register, and either a caller reads it or the program's compiler does such things. an imported
        ///        function never does
        [[nodiscard]] bool gives_second( binary::c_address at );

        /// @brief the same for a function that is only known by a pointer
        [[nodiscard]] bool pointed_to_gives_second( ) const;

        /// @brief the general registers of arguments that it does not read, see arguments_unread. what a caller has
        ///        there is no argument
        [[nodiscard]] arch::c_register_set unread_by( binary::c_address at );

        /// @brief the xmm registers of arguments that its own code reads before writing them. it may take others that
        ///        this does not show
        [[nodiscard]] arch::c_register_set xmms_read_by( binary::c_address at );

        /// @brief whether a caller of it uses the upper half of xmm0 behind the call. a number that is returned has
        ///        nothing there
        [[nodiscard]] bool gives_vector( binary::c_address at );

    private:
        // everything from here to the members expects m_mutex to be held

        [[nodiscard]] const c_no_return& no_return( );
        [[nodiscard]] c_taken_registers& taken( );

        [[nodiscard]] arch::c_register_set kept_at( binary::c_rva at );

        /// @brief the register of the second result if there is one
        [[nodiscard]] arch::c_register_set second_at( binary::c_rva at );

        /// @brief whether the code at @p at only goes on into the VM. the protector leaves such pieces where the bodies
        ///        of virtual functions were, and calls return to them
        [[nodiscard]] bool goes_back_to_vm( binary::c_rva at );

        /// @brief whether @p at, not a listed function, is another function than the one that begins at @p entry and
        ///        jumps there as the last thing it does
        [[nodiscard]] bool is_another( binary::c_rva at, binary::c_address entry );

        /// @brief whether a call that returns to @p place belongs to the function that runs and begins at @p entry. it
        ///        may be made in the VM, by code that goes back there, by a part of the function that the compiler
        ///        moved away, or for an exception
        [[nodiscard]] bool is_of_the_function( binary::c_rva place, binary::c_address entry );

        /// @brief whether the code at @p at is just the next piece of the protector's and leads into the VM: called
        ///        directly from its code, with @p returns_to behind the call, or reached by a branch from a piece that
        ///        was. both can be in the body of a function that is virtual now
        /// @note being in the exception table proves nothing, such pieces also stand where a handler was
        [[nodiscard]] bool is_a_piece_called( binary::c_rva at, binary::c_rva returns_to );

        /// @brief whether another function than the one that runs jumped to @p at by its own code, or went on there
        ///        from what the protector left of one
        [[nodiscard]] bool is_jumped_to( binary::c_rva at, const emulation::arrival_t& how ) const;

        /// @brief whether only exceptions run the code at @p at, see is_run_by_exceptions
        [[nodiscard]] bool is_for_an_exception( binary::c_rva at ) const;

        const emulation::c_program& m_image;
        const emulation::c_program& m_known; ///< what is asked about the functions, the same one if nothing was rebuilt
        c_called_names              m_names;
        ranges_t                    m_code{ };

        std::mutex                         m_mutex{ };
        std::optional< c_no_return >       m_no_return{ }; ///< both from the first use on
        std::optional< c_taken_registers > m_taken{ };

        std::map< binary::c_rva, std::optional< std::size_t > > m_arguments{ };
        std::map< binary::c_rva, arch::c_register_set >         m_kept{ };
        std::map< binary::c_rva, arch::c_register_set >         m_second{ };
        std::map< binary::c_rva, arch::c_register_set >         m_unread{ };
        std::map< binary::c_rva, arch::c_register_set >         m_xmms_read{ };
        std::map< binary::c_rva, bool >                         m_go_back{ };
    };

} // namespace devmp::devirt::vmprotect
