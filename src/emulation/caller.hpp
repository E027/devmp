#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "binary/pe/frame.hpp"
#include "binary/pe/image.hpp"
#include "emulation/processor/machine.hpp"

namespace devmp::emulation {

    /// @brief finds the function a virtual machine runs when an instruction of the machine fails. distances are from
    ///        rsp at that instruction
    /// @note VMProtect registers a handler for the code of its machine. it makes the stack look as if the exception had
    ///       come out of a call the function made, and takes what it needs for that from the frame of the machine
    struct fault_frame_t {
        std::uint64_t m_place{ }; ///< where the return address of such a call is
        std::uint64_t m_rsp{ };   ///< where the stack pointer behind that call is

        /// the handler first copies saved registers to where the unwind data of the machine expects them: from that
        /// place to where the register is now. a place that is missing here is already right
        std::map< std::uint64_t, std::uint64_t > m_moved{ };

        /// @brief where the word is that the system is going to find at @p place
        [[nodiscard]] std::uint64_t source_of( const std::uint64_t place ) const {
            const auto from{ m_moved.find( place ) };
            return from != m_moved.end( ) ? from->second : place;
        }

        [[nodiscard]] bool operator==( const fault_frame_t& ) const = default;
    };

    /// @brief a function that waits for a call to return, with the registers it will have then. go_up moves on to the
    ///        function that called it, by the unwind data, the way the system does for an exception
    class c_caller {
    public:
        /// @param rsp where the return address is. the other registers are taken from @p machine as they are
        c_caller( const c_machine& machine, const binary::pe::c_image& image, binary::c_address rsp );

        /// @brief the function whose instruction fails, where @p machine is now
        /// @param in_vm given if the instruction belongs to a virtual machine that runs the function
        c_caller(
            const c_machine& machine, const binary::pe::c_image& image, const std::optional< fault_frame_t >& in_vm );

        /// @brief where the call returns to, or the failing instruction. null if there is no such stack
        [[nodiscard]] binary::c_address place( ) const noexcept { return m_place; }

        [[nodiscard]] binary::c_address rsp( ) const noexcept { return binary::c_address{ m_gprs[ arch::k_rsp ] }; }

        [[nodiscard]] std::uint64_t gpr( const std::size_t r ) const noexcept { return m_gprs[ r ]; }

        /// @brief start of the frame, which exception handlers get as an argument. rsp is below it if the function has
        ///        taken more stack after its prologue
        [[nodiscard]] binary::c_address frame( ) const;

        /// @brief where its own return address is. none if the function has no unwind data, or broken one
        [[nodiscard]] std::optional< binary::c_address > return_slot( ) const;

        /// @brief moves on to the function that called it. false if it is unknown who did
        [[nodiscard]] bool go_up( );

        /// @brief whether a virtual machine runs it. its registers are then known only as they were when it started
        [[nodiscard]] bool is_in_vm( ) const noexcept { return m_is_in_vm; }

        /// @brief makes register @p r point @p offset bytes into the frame
        void point_into_frame( std::size_t r, std::uint32_t offset );

        /// @brief gives @p machine its rsp and the registers a callee has to preserve
        void put_registers( c_machine& machine ) const;

    private:
        /// @brief null if nothing is mapped there
        [[nodiscard]] binary::c_address word_at( binary::c_address address ) const;

        void pop_return_address( );

        /// @brief what the unwind data says about its frame, none if that is broken
        [[nodiscard]] std::optional< binary::pe::frame_t > frame_layout( ) const;

        /// @brief brings the saved registers back and leaves rsp at the return address. false if the unwind data is
        ///        broken or the stack is not there
        [[nodiscard]] bool leave_frame( const fault_frame_t& in_vm = { } );

        [[nodiscard]] binary::c_address begin( const binary::pe::frame_t& of ) const {
            return of.begin( m_gprs[ of.m_base.value_or( arch::k_rsp ) ] );
        }

        const c_machine&           m_machine;
        const binary::pe::c_image& m_image;

        binary::c_address                      m_place{ };
        bool                                   m_is_in_vm{ };
        arch::gprs_t                           m_gprs{ };
        std::array< xmm_t, arch::k_xmm_count > m_xmms{ };
    };

} // namespace devmp::emulation
