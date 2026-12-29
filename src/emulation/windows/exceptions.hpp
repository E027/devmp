#pragma once

#include <cstdint>
#include <optional>
#include <vector>

#include "binary/address.hpp"

namespace devmp::emulation::windows {

    class c_process;

    /// @brief exceptions of an image that handles its own traps, dispatched like Windows does it on x64. the handler
    ///        named in the unwind data gets EXCEPTION_RECORD, CONTEXT and DISPATCHER_CONTEXT
    /// @note only the function that has raised the exception is looked at. if it does not handle it, the run ends
    class c_exceptions {
    public:
        explicit c_exceptions( c_process& process ) noexcept : m_process{ process } {}

        /// @brief hands exception @p code to the handler of the function at @p rip. for a trap that is the next
        ///        instruction
        void raise( std::uint32_t code, binary::c_address rip );

        /// @brief RtlUnwindEx( frame, target, record, value, context, history ), called by the running handler. the
        ///        handler of that frame is called once more, for its __finally blocks. then the program goes on at the
        ///        target with rsp = frame and rax = value, the other registers come from the CONTEXT
        void unwind( );

        /// @brief a handler has returned: the program goes on as the CONTEXT says, or at the target of the unwind
        void end( );

        [[nodiscard]] bool handling( ) const noexcept { return !m_running.empty( ); }

    private:
        /// @brief a handler that is running. exceptions can be nested, so there may be several
        struct running_t {
            binary::c_address m_context{ };    ///< CONTEXT, which the handler may change
            binary::c_address m_record{ };     ///< EXCEPTION_RECORD
            binary::c_address m_dispatcher{ }; ///< DISPATCHER_CONTEXT
            binary::c_address m_frame{ };      ///< of the function the exception came out of
            binary::c_address m_handler{ };
            bool              m_unwind{ }; ///< called to unwind, the program goes on at m_target after that
            binary::c_address m_target{ };
            std::uint64_t     m_value{ };
        };

        struct handler_t {
            binary::c_address m_function{ }; ///< RUNTIME_FUNCTION
            binary::c_address m_address{ };
            binary::c_address m_data{ };
        };

        /// @brief the handler of the function around @p rip, by the exception table as it is in memory now. none if it
        ///        has none
        [[nodiscard]] std::optional< handler_t > handler_of( binary::c_address rip ) const;

        /// @brief a CONTEXT of the registers as they are, but with @p rip and without the trap flag
        void write_context( binary::c_address at, binary::c_address rip );
        void put( binary::c_address at, const auto& value );

        /// @brief sets the registers from the CONTEXT at @p at. returns its rip, which is not set
        [[nodiscard]] binary::c_address read_context( binary::c_address at );

        /// @brief calls the handler of @p r with its stack below @p below
        void call( const running_t& r, binary::c_address below );

        c_process&               m_process;
        std::vector< running_t > m_running{ };
    };

} // namespace devmp::emulation::windows
