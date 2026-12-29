#pragma once

#include <cstdint>
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"

namespace devmp::emulation {
    class c_machine;
} // namespace devmp::emulation

namespace devmp::emulation::windows {

    class c_process;

    /// @brief a call of a function that is not run
    struct call_t {
        const c_machine&                            m_machine;
        std::string_view                            m_module{ }; ///< in lower case, "syscall" for a system call
        std::string_view                            m_name{ };
        arch::register_arguments_t< std::uint64_t > m_registers{ }; ///< arguments in registers

        /// @brief argument @p i from 0, 0 if its place on the stack is not mapped
        [[nodiscard]] std::uint64_t operator[]( std::size_t i ) const;

        /// @brief the same for an argument that is a pointer
        [[nodiscard]] binary::c_address address( const std::size_t i ) const {
            return binary::c_address{ ( *this )[ i ] };
        }

        /// @brief whether it is the UTF-16 variant of a function
        [[nodiscard]] bool wide( ) const noexcept { return m_name.ends_with( 'W' ); }
    };

    /// @brief what a function returns, and what the journal says about the call
    struct answer_t {
        std::uint64_t m_rax{ };
        std::string   m_detail{ };
    };

    /// @brief none if the handler has no answer for this call
    using handler_t = std::function< std::optional< answer_t >( c_process&, const call_t& ) >;

    /// @brief the functions of Windows a process can call, by name
    class c_api {
    public:
        /// @brief @p f answers calls of @p name from any module, instead of an earlier handler. a function is
        ///        registered as Nt..., and this one stands for Zw... and the system call as well
        void on( std::string name, handler_t f ) { m_handlers.insert_or_assign( std::move( name ), std::move( f ) ); }

        void on( const std::initializer_list< const char* > names, const handler_t& f ) {
            for ( const auto* const name : names )
                on( name, f );
        }

        /// @brief @p f answers what has no other handler. without it such a call ends the run with an error
        void on_unknown( handler_t f ) { m_unknown = std::move( f ); }

        [[nodiscard]] std::optional< answer_t > answer( c_process& process, const call_t& call ) const;

    private:
        std::map< std::string, handler_t, std::less<> > m_handlers{ };
        handler_t                                       m_unknown{ };
    };

    // functions every process gets. they do not touch this computer, but for reading files of the system directory
    void add_modules( c_api& api );     ///< LoadLibrary, GetProcAddress
    void add_memory( c_api& api );      ///< the heap, VirtualAlloc, WriteProcessMemory
    void add_files( c_api& api );       ///< handles, sections and views of system DLLs
    void add_queries( c_api& api );     ///< NtQuery..., which never show a debugger
    void add_text( c_api& api );        ///< code pages, character types
    void add_environment( c_api& api ); ///< command line, ids, thread-local storage, system information

} // namespace devmp::emulation::windows
