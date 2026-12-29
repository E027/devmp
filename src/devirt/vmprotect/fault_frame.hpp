#pragma once

#include <map>
#include <mutex>
#include <optional>

#include "binary/address.hpp"
#include "binary/pe/image.hpp"
#include "emulation/caller.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief finds where a function is while the VM runs it, for an exception that an instruction of the VM raises
    /// @note for the system all code of the VM is one function, and the protector has registered a handler for it. on
    ///       its stack the VM keeps an address that a call at that point of the function would return to, the tables of
    ///       the function are made for those, and the stack pointer of the function there. the handler makes the stack
    ///       look as if the exception had come out of such a call, and the system goes on from there. it is different
    ///       in every file and hard to read, so it is run here on a stack of marked words, which shows the ones it
    ///       takes
    class c_fault_frames {
    public:
        explicit c_fault_frames( const emulation::c_program& image ) : m_image{ image } {}

        /// @brief whether the instruction at @p address belongs to the VM. what the VM cannot do itself stands next to
        ///        it as code of the function, and is listed with the tables of that
        [[nodiscard]] bool is_of_the_vm( binary::c_address address ) const {
            return handler_at( address ).has_value( );
        }

        /// @brief what the handler takes for the instruction at @p address. none outside of the VM, or if the handler
        ///        does something else. safe to call from several threads
        [[nodiscard]] std::optional< emulation::fault_frame_t > at( binary::c_address address );

    private:
        /// @brief the handler of the protector for @p address, none outside of the VM
        [[nodiscard]] std::optional< binary::pe::handler_t > handler_at( binary::c_address address ) const;

        [[nodiscard]] std::optional< emulation::fault_frame_t > find( binary::c_address address );

        const emulation::c_program&                                              m_image;
        std::mutex                                                               m_mutex{ };
        std::optional< emulation::c_emulator >                                   m_emulator{ };
        std::map< binary::c_address, std::optional< emulation::fault_frame_t > > m_known{ };
    };

} // namespace devmp::devirt::vmprotect
