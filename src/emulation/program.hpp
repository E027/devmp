#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "binary/pe/image.hpp"
#include "emulation/facts.hpp"
#include "emulation/processor/layout.hpp"

namespace devmp::emulation {

    /// @brief every imported function gets a stub here, k_import_stride apart, and its slot in the import table points
    ///        there. a call through the table then lands on an address that names the import. no DLL is loaded
    inline constexpr binary::c_address k_import_stubs{ layout::k_stubs };
    inline constexpr std::uint64_t     k_import_stride{ layout::k_stub_stride };

    /// @brief 256 KiB of stubs. the modules a packed program asks for export a few thousand functions each
    inline constexpr std::size_t k_max_imports{ layout::k_max_stubs };

    /// @brief one of the functions a run may get a pointer to. nothing is known of them but the address
    inline constexpr std::size_t k_max_lent_functions{ 16 };

    [[nodiscard]] constexpr binary::c_address lent_function( const std::size_t k ) noexcept {
        return layout::k_lent_functions + k * layout::k_stub_stride;
    }

    [[nodiscard]] constexpr bool is_lent_function( const binary::c_address address ) noexcept {
        return address >= lent_function( 0 )
            && address < lent_function( k_max_lent_functions )
            && ( address - lent_function( 0 ) ) % layout::k_stub_stride == 0;
    }

    struct import_t : binary::pe::import_t {
        binary::c_address m_stub{ }; ///< what the slot holds
    };

    /// @brief memory outside the image that its code refers to once a loader has run: the TEB and PEB, the heap, the
    ///        modules it was handed. mapped and reset together with the image
    struct process_region_t {
        binary::c_address           m_address{ };
        std::vector< std::uint8_t > m_bytes{ };
    };

    /// @brief a piece of a function the protector left where the compiler had put it, while the rest runs elsewhere.
    ///        what followed it is gone, so whoever gets to its end goes on at m_next
    struct left_code_t {
        binary::c_rva m_begin{ };
        binary::c_rva m_end{ };
        binary::c_rva m_next{ };
    };

    /// @brief an image as the emulator runs it: the imports bound to stubs, and the memory its loader left
    /// @note read like binary::pe::c_image and never changed. a changed image is another program
    class c_program : binary::pe::c_image {
    public:
        /// @brief maps @p file and binds its imports
        [[nodiscard]] static std::expected< c_program, std::string > load( const binary::pe::c_file& file );

        [[nodiscard]] static std::expected< c_program, std::string > load(
            const std::span< const std::uint8_t > file ) {
            return binary::pe::c_file::parse( file ).and_then(
                []( const binary::pe::c_file& f ) { return load( f ); } );
        }

        /// @brief another number for every image that is loaded or rebuilt with other memory, a copy keeps it. what is
        ///        cached for one image must not be used for another one at the same address
        [[nodiscard]] std::uint64_t serial( ) const noexcept { return m_serial; }

        /// @brief what has been worked out once for the whole program
        [[nodiscard]] c_facts& facts( ) const noexcept { return *m_facts; }

        /// @brief the image itself, its import table bound to the stubs
        [[nodiscard]] const binary::pe::c_image& pe( ) const noexcept { return *this; }

        using c_image::address_of;
        using c_image::base;
        using c_image::bytes_of;
        using c_image::contains;
        using c_image::entry;
        using c_image::export_rva;
        using c_image::exported_functions;
        using c_image::function_begin;
        using c_image::functions;
        using c_image::handler_of;
        using c_image::headers;
        using c_image::is_called_at;
        using c_image::is_code;
        using c_image::is_dll;
        using c_image::mapped;
        using c_image::may_be_moved;
        using c_image::read;
        using c_image::read_number;
        using c_image::read_table;
        using c_image::relocations;
        using c_image::rva_of;
        using c_image::section_at;
        using c_image::section_of;
        using c_image::sections;
        using c_image::size;
        using c_image::unwind_bytes;
        using c_image::whole_function_begin;

        /// @brief in the order of the import directory
        [[nodiscard]] const std::vector< import_t >& imports( ) const noexcept { return m_imports; }

        /// @brief this image with the headers of @p other, the file it was rebuilt from. a function that reads them
        ///        then finds the same in both
        [[nodiscard]] std::expected< c_program, std::string > with_headers_of( const c_program& other ) const;

        /// @brief this image with the memory a loader left, of the same size, and the imports that loader resolved by
        ///        itself behind the others. their stubs must follow the existing ones in order
        [[nodiscard]] std::expected< c_program, std::string > with_memory(
            std::vector< std::uint8_t >     mapped,
            std::vector< import_t >         resolved,
            std::vector< process_region_t > process = { } ) const;

        /// @brief this image, whose @p parts continue elsewhere
        [[nodiscard]] c_program with_left_code( std::vector< left_code_t > parts ) const;

        [[nodiscard]] const std::vector< left_code_t >& left_code( ) const noexcept { return m_left_code; }

        /// @brief see binary::pe::c_image::moved_by
        [[nodiscard]] std::optional< c_program > moved_by( std::uint64_t distance ) const;

        /// @brief only the thread variables, if there are any, for an image no loader has run on
        [[nodiscard]] const std::vector< process_region_t >& process_memory( ) const noexcept { return m_process; }

        /// @brief whether its loader has run here. what that loader computed from cpuid is in the memory it left
        [[nodiscard]] bool has_run( ) const noexcept { return m_has_run; }

        /// @brief the thread variables behind the table of pointers to them. null if the image has none
        [[nodiscard]] const process_region_t* thread_memory( ) const noexcept;

        /// @brief whether any of the @p size bytes at @p at leads the program to its thread variables. the system fills
        ///        these in before the program starts, and nobody writes them later
        [[nodiscard]] bool finds_thread_variables( binary::c_address at, std::size_t size ) const noexcept;

        /// @brief whether the function at @p address is called but not run: an imported one, a lent one, or one of the
        ///        image where those end
        [[nodiscard]] bool is_outside( const binary::c_address address ) const noexcept {
            return import_at( address ) != nullptr || is_lent_function( address ) || address == layout::k_own_function;
        }

        /// @brief the import whose stub begins at @p address
        [[nodiscard]] const import_t* import_at( const binary::c_address address ) const noexcept {
            if ( address < k_import_stubs || ( address - k_import_stubs ) % k_import_stride != 0 )
                return nullptr;

            const auto index{ ( address - k_import_stubs ) / k_import_stride };
            return index < m_imports.size( ) ? &m_imports[ static_cast< std::size_t >( index ) ] : nullptr;
        }

    private:
        explicit c_program( c_image image ) : c_image{ std::move( image ) } {}

        [[nodiscard]] static std::uint64_t next_serial( ) noexcept {
            static std::atomic< std::uint64_t > serial{ };
            return ++serial;
        }

        /// @brief for a copy with other memory
        void renew( ) {
            m_serial = next_serial( );
            m_facts  = std::make_shared< c_facts >( );
        }

        /// @brief puts the thread variables and the table of pointers to them into the memory of the process
        void add_thread_variables( );

        std::uint64_t                   m_serial{ next_serial( ) };
        std::shared_ptr< c_facts >      m_facts{ std::make_shared< c_facts >( ) };
        std::vector< import_t >         m_imports{ };
        std::vector< process_region_t > m_process{ };
        bool                            m_has_run{ };
        std::vector< left_code_t >      m_left_code{ };

        /// where the image keeps the number of its thread variables
        std::optional< binary::c_rva > m_thread_index{ };
    };

} // namespace devmp::emulation
