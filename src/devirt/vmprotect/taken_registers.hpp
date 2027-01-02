#pragma once

#include <array>
#include <map>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/vmprotect/no_return.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief finds registers a function takes values in although the calling convention passes nothing there
    /// @note there are few such functions. a stack probe gets its size in rax, and a compiler may give a function that
    ///       only it calls a convention of its own. they are found by their code: it uses a register before writing it
    class c_taken_registers {
    public:
        /// both must outlive this object
        c_taken_registers( const emulation::c_program& image, const c_no_return& no_return ) noexcept
            : m_image{ image },
              m_no_return{ no_return } {}

        /// @brief whether the function at @p at finds everything it uses where the convention puts arguments
        [[nodiscard]] bool takes_only_arguments( binary::c_rva at );

        /// @brief the xmm registers of arguments that it uses the upper halves of too. the convention says nothing
        ///        about what is there
        [[nodiscard]] arch::c_register_set whole_vectors( binary::c_rva at );

        /// @brief whether the code at @p place uses the upper half of xmm0 too, which the call before it has left
        [[nodiscard]] bool takes_vector( binary::c_rva place );

        /// @brief whether some way through the code at @p at leads into the VM
        [[nodiscard]] bool leads_to_vm( binary::c_rva at );

    private:
        class c_walk;

        /// @brief for every xmm register the arguments whose upper halves may be in its upper half
        class c_upper_halves {
        public:
            /// @brief as a function finds them
            [[nodiscard]] static c_upper_halves of_arguments( );

            /// @brief the arguments in the upper halves of @p registers
            [[nodiscard]] arch::c_register_set in( arch::c_register_set registers ) const;

            void put( arch::c_register_set to, arch::c_register_set arguments );

            /// @brief adds those of @p o
            /// @return whether some of them are new
            bool join( const c_upper_halves& o );

            [[nodiscard]] bool empty( ) const { return in( arch::c_register_set::every( ) ).empty( ); }

        private:
            std::array< arch::c_register_set, arch::k_xmm_count > m_of{ };
        };

        /// @brief what a piece of code does itself, without the functions it calls
        struct body_t {
            struct call_t {
                binary::c_rva        m_to{ };
                arch::c_register_set m_unwritten{ }; ///< see c_walk::scenario_t
                c_upper_halves       m_halves{ };
                bool                 m_own{ }; ///< not made by a function that this one ends in a jump to
            };

            arch::c_register_set  m_taken{ };
            std::vector< call_t > m_calls{ };
            bool                  m_leads_to_vm{ };
            bool                  m_is_function{ };

            /// it calls nothing and leaves the stack as it was. a function may call such a piece to set up its frame,
            /// and then it is a part of the function
            bool m_is_helper{ };

            /// it changes the floating-point mode, which is not modeled here. a helper that does is called like a
            /// function
            bool m_moves_mode{ };

            bool m_leaves_result{ }; ///< its own code comes back and never writes rax

            /// it does so without a jump to another function. what it jumps to on other ways may change rax: a failed
            /// check of the stack cookie goes on to a report, which calls more
            bool m_comes_back_itself{ };
        };

        [[nodiscard]] const body_t& body_of( binary::c_rva at );

        /// @brief the registers whose value at @p at the function uses, or one it calls. of the xmm arguments those it
        ///        uses the whole of
        [[nodiscard]] arch::c_register_set taken_by( binary::c_rva at );

        using taken_t = std::map< binary::c_rva, arch::c_register_set >;

        /// @brief the same for @p body, going by what is known of its callees so far
        [[nodiscard]] static arch::c_register_set taken_by( const body_t& body, const taken_t& callees );

        /// @brief whether rax passes the function at @p at and everything it calls untouched
        [[nodiscard]] bool leaves_result( binary::c_rva at );

        /// @brief the function at @p at and those it calls, a few levels deep, all without registers yet
        [[nodiscard]] taken_t with_callees( binary::c_rva at );

        const emulation::c_program&       m_image;
        const c_no_return&                m_no_return;
        std::map< binary::c_rva, body_t > m_bodies{ };
        taken_t                           m_taken{ };
    };

} // namespace devmp::devirt::vmprotect
