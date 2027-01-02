#pragma once

#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/image.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/processor/machine.hpp"
#include "emulation/windows/api.hpp"
#include "emulation/windows/exceptions.hpp"

namespace devmp::emulation::windows {

    /// @brief what a stub stands for
    struct function_t {
        std::string m_module{ }; ///< spelled like in the import table or the call that asked for it
        std::string m_name{ };   ///< or "#<ordinal>"
    };

    struct range_t {
        binary::c_address m_address{ };
        std::uint64_t     m_size{ };

        /// @brief whether all @p size bytes at @p address are in here, for any two numbers
        [[nodiscard]] constexpr bool contains(
            const binary::c_address address, const std::uint64_t size ) const noexcept {
            return address >= m_address && binary::fits( address - m_address, size, m_size );
        }
    };

    /// @brief a module's name the way the loader compares it: no directory, lower case, ".dll" if it has no extension
    [[nodiscard]] std::string module_key( std::string name );

    /// @brief the DLL with that key (see module_key) as @p program gets it, or any program if that is empty. none if
    ///        windows finds no such file
    [[nodiscard]] std::optional< binary::pe::c_image > dll_of(
        const std::filesystem::path& program, const std::string& key );

    /// @brief a Windows process around an image, as far as the code in it can tell: TEB and PEB, module lists, a heap,
    ///        exports of DLLs, system calls and exceptions
    /// @note no code of Windows runs. a module here is an image with nothing but exports, and these are stubs: whoever
    ///       gets to one is answered by api( ). a call without an answer ends the run, nothing is made up silently
    class c_process {
    public:
        /// @brief maps @p image. its imports are bound to the first stubs already, and @p bound says in this order what
        ///        they are. both references must outlive the process
        /// @param program the path of its file, which decides what DLLs it gets
        /// @param other_windows see computer_t
        /// @note throws std::runtime_error if something cannot be mapped
        c_process(
            c_machine&                 machine,
            const binary::pe::c_image& image,
            std::vector< function_t >  bound,
            std::filesystem::path      program       = { },
            bool                       other_windows = false );

        c_process( const c_process& )            = delete;
        c_process& operator=( const c_process& ) = delete;

        /// @brief registers and stack as Windows calls the entry point
        void enter( );

        [[nodiscard]] c_api& api( ) noexcept { return m_api; }

        [[nodiscard]] c_machine& machine( ) noexcept { return m_machine; }

        [[nodiscard]] const binary::pe::c_image& image( ) const noexcept { return m_image; }

        /// @brief every call and its answer, in order
        [[nodiscard]] diagnostics::c_journal& log( ) noexcept { return m_log; }

        /// @brief ends the run. error( ) keeps the first reason
        void fail( std::string why );

        [[nodiscard]] const std::string& error( ) const noexcept { return m_error; }

        /// @brief whether a handler of the image is running for an exception
        [[nodiscard]] bool handling_exception( ) const noexcept { return m_exceptions.handling( ); }

        /// @brief handle of module @p name, which is mapped when somebody first asks for it. 0 if that fails
        [[nodiscard]] std::uint64_t module_handle( const std::string& name );

        /// @brief whether it is mapped, or the image imports from it
        [[nodiscard]] bool has_module( const std::string& key ) const;

        /// @brief see dll_of
        [[nodiscard]] std::optional< binary::pe::c_image > dll( const std::string& key ) const {
            return dll_of( m_program, key );
        }

        /// @brief keys of the modules without a file, which seem to export nothing
        [[nodiscard]] const std::vector< std::string >& missing( ) const noexcept { return m_missing; }

        /// @brief key of the module with that handle
        [[nodiscard]] std::optional< std::string > module_at( std::uint64_t handle ) const;

        /// @brief address of @p function in module @p key: a stub, taken at the first request. null if there are none
        ///        left
        [[nodiscard]] binary::c_address address_of( const std::string& key, const std::string& function );

        /// @brief the function whose stub @p address is in
        [[nodiscard]] const function_t* function_at( binary::c_address address ) const;

        /// @brief functions that got their stubs during the run, in the order of these. they follow the bound ones
        [[nodiscard]] std::span< const function_t > resolved( ) const noexcept {
            return std::span{ m_functions }.subspan( m_bound );
        }

        /// @brief maps a system DLL as it is on disk
        [[nodiscard]] std::expected< range_t, std::string > map_view( const std::string& key );

        /// @brief zeroed bytes of the heap at a multiple of @p align, null if there is no room. nothing is ever reused
        [[nodiscard]] binary::c_address allocate( std::uint64_t size, std::uint64_t align );

        /// @brief a new handle for @p what
        [[nodiscard]] std::uint64_t open( std::string what );

        /// @brief false if there was no such handle
        [[nodiscard]] bool close( const std::uint64_t handle ) { return m_handles.erase( handle ) != 0; }

        /// @brief what @p handle stands for, null if it is no handle
        [[nodiscard]] const std::string* opened( std::uint64_t handle ) const;

        [[nodiscard]] std::uint64_t last_error( ) const noexcept { return m_last_error; }

        void set_last_error( const std::uint64_t code ) noexcept { m_last_error = code; }

        [[nodiscard]] static binary::c_address peb( ) noexcept;

        /// @brief memory outside the image that its code may refer to later
        [[nodiscard]] std::vector< range_t > memory( ) const;

    private:
        void map_fixed( );

        /// @brief fills TEB, PEB and the data shared with the kernel. the version of Windows is that of this computer,
        ///        like the numbers of the system calls. no debugger anywhere
        void write_environment( );

        /// @brief the three lists of modules in PEB->Ldr, all in load order with the image first
        void write_module_lists( );
        void answer( binary::c_address stub );
        void answer_system_call( );

        [[nodiscard]] std::expected< void, std::string > map_module( const std::string& key, binary::c_address base );

        c_machine&                 m_machine;
        const binary::pe::c_image& m_image;
        std::filesystem::path      m_program;
        bool                       m_other_windows;
        std::vector< function_t >  m_functions; ///< by stub
        std::size_t                m_bound;
        c_api                      m_api{ };
        c_exceptions               m_exceptions{ *this };
        diagnostics::c_journal     m_log{ };
        std::string                m_error{ };

        std::map< std::pair< std::string, std::string >, binary::c_address > m_stub_of{ }; ///< by module key and name
        std::vector< std::string >                                           m_modules{ }; ///< keys, in load order
        std::vector< std::string >                                           m_missing{ };
        std::map< std::uint32_t, std::string >                               m_system_calls{ };
        std::vector< range_t >                                               m_mapped{ }; ///< modules and views
        std::map< std::uint64_t, std::string >                               m_handles{ };
        std::uint64_t                                                        m_last_handle{ 0x100 };
        binary::c_address                                                    m_next_view;
        binary::c_address                                                    m_heap_begin;
        binary::c_address                                                    m_heap_next;
        std::uint64_t                                                        m_last_error{ };
    };

} // namespace devmp::emulation::windows
