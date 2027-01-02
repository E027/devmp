#pragma once

#include <algorithm>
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
#include "emulation/processor/processor.hpp"

namespace devmp::emulation {

    /// @brief every imported function gets a stub here, k_import_stride apart, and its slot in the import table points
    ///        there. a call through the table then lands on an address that names the import. no DLL is loaded
    inline constexpr binary::c_address k_import_stubs{ layout::k_stubs };
    inline constexpr std::uint64_t     k_import_stride{ layout::k_stub_stride };

    /// @brief 4 MiB of stubs. the modules a loader asks for export a few thousand functions each, and there are
    ///        programs that name 50 of them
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

    /// @brief whether @p address is in a function that runs only call and do not have. what is read there, even the
    ///        variable of a DLL, is not what the program would find
    [[nodiscard]] constexpr bool is_in_missing_function( const binary::c_address address ) noexcept {
        return address >= k_import_stubs && address < lent_function( k_max_lent_functions );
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

    /// @brief what the loader of a protector does to the image before the program starts. VMProtect has one to resolve
    ///        the imports it hides
    struct loader_t {
        struct written_t {
            binary::c_rva               m_rva{ };
            std::vector< std::uint8_t > m_bytes{ };
            std::vector< std::uint8_t > m_before{ }; ///< what was there
        };

        binary::c_rva            m_entry{ }; ///< the entry point of the program, where the loader goes in the end
        std::vector< written_t > m_written{ };
        std::vector< process_region_t > m_process{ }; ///< memory outside the image that the VM reads later
        std::vector< binary::c_rva >    m_slots{ }; ///< of the imports that the program's own code and data use, sorted

        /// where the program's import table was, if windows lets the program write there although it never does. the
        /// protector has put parts of the VM in place of the table
        std::optional< binary::c_rva > m_constant{ };

        /// tables of the program that windows reads. the headers name copies of them, in which the loader is called
        /// first
        std::vector< std::pair< binary::pe::e_directory, binary::pe::directory_t > > m_tables{ };

        computer_t m_computer{ }; ///< the one it has run on

        /// what it does on another computer, where the image is loaded m_distance bytes further on
        std::shared_ptr< const loader_t > m_elsewhere{ };
        std::uint64_t                     m_distance{ };

        /// @brief a number of @p size bytes, up to 8, in the memory it left outside the image
        [[nodiscard]] std::optional< std::uint64_t > number_outside(
            binary::c_address address, std::size_t size ) const noexcept;
    };

    /// @brief a piece of a function the protector left where the compiler had put it, while the rest runs elsewhere.
    ///        what followed it is gone, so whoever gets to its end goes on at m_next
    struct left_code_t {
        binary::c_rva m_begin{ };
        binary::c_rva m_end{ };
        binary::c_rva m_next{ };
    };

    /// @brief a reference to an import that has to stay as the protector left it while anything runs in the VM: the VM
    ///        goes through its last byte, a ret, to the functions it calls
    struct hidden_reference_t {
        binary::c_rva               m_rva{ };
        std::vector< std::uint8_t > m_bytes{ }; ///< what the protector has there

        [[nodiscard]] binary::c_rva end( ) const noexcept {
            return m_rva + static_cast< std::uint32_t >( m_bytes.size( ) );
        }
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

        /// @brief @p file, a changed copy of the one this image was made from, in the same state: the same imports
        ///        bound to the same stubs, what the loader has written if the file still starts with it, and the same
        ///        headers, which a function may read. the memory outside the image is the same in any case
        [[nodiscard]] std::expected< c_program, std::string > reloaded( const binary::pe::c_file& file ) const;

        [[nodiscard]] std::expected< c_program, std::string > reloaded(
            const std::span< const std::uint8_t > file ) const {
            return binary::pe::c_file::parse( file ).and_then(
                [ this ]( const binary::pe::c_file& f ) { return reloaded( f ); } );
        }

        /// @brief this image as @p loader leaves it. @p imports take the place of its own, each with a slot
        /// @param hidden references that are ordinary in this image, but not when it runs
        [[nodiscard]] std::expected< c_program, std::string > with_loader(
            loader_t loader, std::vector< import_t > imports, std::vector< hidden_reference_t > hidden = { } ) const;

        /// @brief null if the program starts by itself
        [[nodiscard]] const loader_t* loader( ) const noexcept { return m_loader.get( ); }

        [[nodiscard]] const std::vector< hidden_reference_t >& hidden_references( ) const noexcept { return m_hidden; }

        /// @brief the one that @p rva is in, but not with its first byte. null if there is none
        [[nodiscard]] const hidden_reference_t* hidden_reference_at( binary::c_rva rva ) const noexcept;

        /// @brief the memory of the image when the program starts. only the hidden references differ from mapped( )
        [[nodiscard]] std::span< const std::uint8_t > running( ) const noexcept {
            return m_running ? std::span< const std::uint8_t >{ *m_running } : mapped( );
        }

        /// @brief the code that runs from @p rva on: that of mapped( ), unless @p rva is inside a hidden reference
        [[nodiscard]] std::span< const std::uint8_t > code_at( binary::c_rva rva ) const noexcept;

        /// @brief this image with the memory a loader left, of the same size, and the imports that loader resolved by
        ///        itself behind the others. their stubs must follow the existing ones in order
        [[nodiscard]] std::expected< c_program, std::string > with_memory(
            std::vector< std::uint8_t >     mapped,
            std::vector< import_t >         resolved,
            std::vector< process_region_t > process = { } ) const;

        /// @brief this image, whose @p parts continue elsewhere
        [[nodiscard]] c_program with_left_code( std::vector< left_code_t > parts ) const;

        [[nodiscard]] const std::vector< left_code_t >& left_code( ) const noexcept { return m_left_code; }

        /// @brief the program loaded @p distance bytes further on (binary::pe::c_image::moved_by). one with a loader
        ///        has run on another computer then, and only that if it cannot be moved
        [[nodiscard]] std::optional< c_program > elsewhere( std::uint64_t distance ) const;

        /// @brief only the thread variables, if there are any, for an image no loader has run on
        [[nodiscard]] const std::vector< process_region_t >& process_memory( ) const noexcept { return m_process; }

        /// @brief whether its loader has run here. what that loader computed from cpuid is in the memory it left
        [[nodiscard]] bool has_run( ) const noexcept { return m_has_run; }

        /// @brief the thread variables behind the table of pointers to them. null if the image has none
        [[nodiscard]] const process_region_t* thread_memory( ) const noexcept;

        /// @brief whether the system fills in any of the @p size bytes at @p at before the program starts: the slots of
        ///        imports, and what leads to the thread variables. nobody writes these later
        [[nodiscard]] bool is_set_by_system( binary::c_address at, std::size_t size ) const noexcept;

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

        /// @brief the import whose address the slot at @p rva holds
        [[nodiscard]] const import_t* import_in( const binary::c_rva rva ) const noexcept {
            const auto held{ read< binary::c_address >( rva ) };

            const auto* const import{ held ? import_at( *held ) : nullptr };

            return import != nullptr && import->m_slot_rva == rva ? import : nullptr;
        }

        /// @brief the import that the slot at @p rva is for, even if nothing has filled it
        [[nodiscard]] const import_t* import_for( const binary::c_rva rva ) const noexcept {
            const auto i{ std::ranges::find( m_imports, rva, &import_t::m_slot_rva ) };

            return i != m_imports.end( ) ? &*i : nullptr;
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

        /// @brief takes @p memory for the image, adds what m_loader has written and puts the address of its stub into
        ///        the slot of every one of @p imports
        [[nodiscard]] std::expected< void, std::string > bind(
            std::vector< std::uint8_t > memory, std::span< const import_t > imports );

        /// @brief takes @p references for the hidden ones of the memory it has now
        void hide( std::vector< hidden_reference_t > references );

        /// @brief puts the thread variables and the table of pointers to them into the memory of the process
        void add_thread_variables( );

        std::uint64_t                     m_serial{ next_serial( ) };
        std::shared_ptr< c_facts >        m_facts{ std::make_shared< c_facts >( ) };
        std::vector< import_t >           m_imports{ };
        std::shared_ptr< const loader_t > m_loader{ };
        std::vector< process_region_t >   m_process{ };
        bool                              m_has_run{ };
        std::vector< left_code_t >        m_left_code{ };
        std::vector< hidden_reference_t > m_hidden{ }; ///< in order

        /// see running( ). null if that is mapped( )
        std::shared_ptr< const std::vector< std::uint8_t > > m_running{ };

        /// where the image keeps the number of its thread variables
        std::optional< binary::c_rva > m_thread_index{ };
    };

} // namespace devmp::emulation
