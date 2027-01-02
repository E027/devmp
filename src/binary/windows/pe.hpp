#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace devmp::binary::windows {

    /// @brief 'MZ'
    inline constexpr std::uint16_t k_pe_dos_signature{ 0x5A4D };

    /// @brief 'PE\0\0'
    inline constexpr std::uint32_t k_pe_nt_signature{ 0x0000'4550 };

    inline constexpr std::uint16_t k_pe_machine_x64{ 0x8664 };
    inline constexpr std::uint16_t k_pe_magic64{ 0x20B }; ///< of an optional header, PE32+

    inline constexpr std::size_t k_pe_directory_count{ 16 };

    /// @brief images are loaded at multiples of it
    inline constexpr std::uint64_t k_pe_image_step{ 0x10000 };

    /// @brief a name that long has no terminating zero
    inline constexpr std::size_t k_pe_section_name_size{ 8 };

    /// @brief this and the structures below repeat winnt.h, so that no header brings in windows.h. only the two fields
    ///        that matter have names here
    struct pe_dos_header_t {
        std::uint16_t m_magic;      ///< 0x00
        std::uint16_t m_stub[ 29 ]; ///< 0x02
        std::int32_t  m_nt_offset;  ///< 0x3C, e_lfanew
    };

    static_assert( sizeof( pe_dos_header_t ) == 0x40 );

    /// @brief COFF file header
    struct pe_file_header_t {
        std::uint16_t m_machine;              ///< 0x00
        std::uint16_t m_section_count;        ///< 0x02
        std::uint32_t m_timestamp;            ///< 0x04
        std::uint32_t m_symbol_table;         ///< 0x08
        std::uint32_t m_symbol_count;         ///< 0x0C
        std::uint16_t m_optional_header_size; ///< 0x10
        std::uint16_t m_characteristics;      ///< 0x12
    };

    static_assert( sizeof( pe_file_header_t ) == 20 );

    /// @brief one entry of the optional header's data directory table
    struct pe_data_directory_t {
        std::uint32_t m_virtual_address; ///< 0x00
        std::uint32_t m_size;            ///< 0x04
    };

    static_assert( sizeof( pe_data_directory_t ) == 8 );

    /// @brief the 64-bit optional header
    struct pe_optional_header64_t {
        std::uint16_t       m_magic;                               ///< 0x00
        std::uint8_t        m_linker_major;                        ///< 0x02
        std::uint8_t        m_linker_minor;                        ///< 0x03
        std::uint32_t       m_code_size;                           ///< 0x04
        std::uint32_t       m_initialised_size;                    ///< 0x08
        std::uint32_t       m_uninitialised_size;                  ///< 0x0C
        std::uint32_t       m_entry_point;                         ///< 0x10
        std::uint32_t       m_code_base;                           ///< 0x14
        std::uint64_t       m_image_base;                          ///< 0x18
        std::uint32_t       m_section_alignment;                   ///< 0x20
        std::uint32_t       m_file_alignment;                      ///< 0x24
        std::uint16_t       m_os_major;                            ///< 0x28
        std::uint16_t       m_os_minor;                            ///< 0x2A
        std::uint16_t       m_image_major;                         ///< 0x2C
        std::uint16_t       m_image_minor;                         ///< 0x2E
        std::uint16_t       m_subsystem_major;                     ///< 0x30
        std::uint16_t       m_subsystem_minor;                     ///< 0x32
        std::uint32_t       m_win32_version;                       ///< 0x34
        std::uint32_t       m_image_size;                          ///< 0x38
        std::uint32_t       m_headers_size;                        ///< 0x3C
        std::uint32_t       m_checksum;                            ///< 0x40
        std::uint16_t       m_subsystem;                           ///< 0x44
        std::uint16_t       m_dll_characteristics;                 ///< 0x46
        std::uint64_t       m_stack_reserve;                       ///< 0x48
        std::uint64_t       m_stack_commit;                        ///< 0x50
        std::uint64_t       m_heap_reserve;                        ///< 0x58
        std::uint64_t       m_heap_commit;                         ///< 0x60
        std::uint32_t       m_loader_flags;                        ///< 0x68
        std::uint32_t       m_directory_count;                     ///< 0x6C
        pe_data_directory_t m_directories[ k_pe_directory_count ]; ///< 0x70
    };

    static_assert( sizeof( pe_optional_header64_t ) == 240 );
    static_assert( offsetof( pe_optional_header64_t, m_image_base ) == 0x18 );
    static_assert( offsetof( pe_optional_header64_t, m_image_size ) == 0x38 );
    static_assert( offsetof( pe_optional_header64_t, m_directories ) == 0x70 );

    /// @brief the NT headers of a 64-bit image
    struct pe_nt_headers64_t {
        std::uint32_t          m_signature; ///< 0x00
        pe_file_header_t       m_file;      ///< 0x04
        pe_optional_header64_t m_optional;  ///< 0x18
    };

    static_assert( sizeof( pe_nt_headers64_t ) == 264 );
    static_assert( offsetof( pe_nt_headers64_t, m_optional ) == 0x18 );

    /// @brief m_virtual_size shares its place with a physical address, which means nothing in an image
    struct pe_section_header_t {
        char          m_name[ k_pe_section_name_size ]; ///< 0x00
        std::uint32_t m_virtual_size;                   ///< 0x08
        std::uint32_t m_virtual_address;                ///< 0x0C
        std::uint32_t m_raw_size;                       ///< 0x10
        std::uint32_t m_raw_pointer;                    ///< 0x14
        std::uint32_t m_relocations;                    ///< 0x18
        std::uint32_t m_line_numbers;                   ///< 0x1C
        std::uint16_t m_relocation_count;               ///< 0x20
        std::uint16_t m_line_number_count;              ///< 0x22
        std::uint32_t m_characteristics;                ///< 0x24

        [[nodiscard]] std::string_view name( ) const noexcept {
            return { m_name, strnlen( m_name, sizeof( m_name ) ) };
        }
    };

    static_assert( sizeof( pe_section_header_t ) == 40 );

    // of object files. winnt.h packs these two as well, they follow each other without gaps
#pragma pack( push, 2 )

    struct pe_symbol_t {
        std::array< std::uint32_t, 2 > m_name;    ///< 0x00, eight characters, or 0 and an offset in the string table
        std::uint32_t                  m_value;   ///< 0x08
        std::int16_t                   m_section; ///< 0x0C, counted from 1
        std::uint16_t                  m_type;    ///< 0x0E
        std::uint8_t                   m_storage_class;   ///< 0x10
        std::uint8_t                   m_auxiliary_count; ///< 0x11, records of another kind that follow
    };

    struct pe_relocation_t {
        std::uint32_t m_offset; ///< 0x00, in the section
        std::uint32_t m_symbol; ///< 0x04
        std::uint16_t m_type;   ///< 0x08
    };

#pragma pack( pop )

    static_assert( sizeof( pe_symbol_t ) == 18 );
    static_assert( sizeof( pe_relocation_t ) == 10 );

    /// @brief one entry of the debug directory
    struct pe_debug_entry_t {
        std::uint32_t m_characteristics; ///< 0x00
        std::uint32_t m_timestamp;       ///< 0x04
        std::uint16_t m_major;           ///< 0x08
        std::uint16_t m_minor;           ///< 0x0A
        std::uint32_t m_type;            ///< 0x0C
        std::uint32_t m_size;            ///< 0x10
        std::uint32_t m_virtual_address; ///< 0x14, 0 if the data is not mapped
        std::uint32_t m_raw_pointer;     ///< 0x18
    };

    static_assert( sizeof( pe_debug_entry_t ) == 28 );

    struct pe_export_directory_t {
        std::uint32_t m_characteristics; ///< 0x00
        std::uint32_t m_timestamp;       ///< 0x04
        std::uint16_t m_major;           ///< 0x08
        std::uint16_t m_minor;           ///< 0x0A
        std::uint32_t m_name;            ///< 0x0C
        std::uint32_t m_ordinal_base;    ///< 0x10
        std::uint32_t m_function_count;  ///< 0x14
        std::uint32_t m_name_count;      ///< 0x18
        std::uint32_t m_functions;       ///< 0x1C, RVA of the function address table
        std::uint32_t m_names;           ///< 0x20, RVA of the name pointer table
        std::uint32_t m_name_ordinals;   ///< 0x24, RVA of the ordinal table
    };

    static_assert( sizeof( pe_export_directory_t ) == 40 );

    /// @brief thread-local storage. its fields are addresses, not rvas
    struct pe_thread_directory64_t {
        std::uint64_t m_begin;           ///< 0x00, of the initial contents
        std::uint64_t m_end;             ///< 0x08
        std::uint64_t m_index;           ///< 0x10, where the loader writes the index of this image's copy
        std::uint64_t m_callbacks;       ///< 0x18
        std::uint32_t m_zeroes;          ///< 0x20, zeroed bytes behind the initial contents
        std::uint32_t m_characteristics; ///< 0x24
    };

    static_assert( sizeof( pe_thread_directory64_t ) == 40 );

    /// @brief a DLL that the program loads when it first calls it
    struct pe_delayed_import_t {
        std::uint32_t m_attributes;   ///< 0x00
        std::uint32_t m_name;         ///< 0x04, all of these are rvas
        std::uint32_t m_handle;       ///< 0x08, where the program keeps the handle of the DLL
        std::uint32_t m_slots;        ///< 0x0C
        std::uint32_t m_lookup;       ///< 0x10
        std::uint32_t m_bound_slots;  ///< 0x14
        std::uint32_t m_unload_slots; ///< 0x18
        std::uint32_t m_time_stamp;   ///< 0x1C
    };

    static_assert( sizeof( pe_delayed_import_t ) == 32 );

    /// @brief a table of control flow guard. its entries are rvas, each may have a few more bytes behind it
    struct pe_guard_table64_t {
        std::uint64_t m_address; ///< 0x00, not an rva
        std::uint64_t m_count;   ///< 0x08
    };

    /// @brief how many bytes follow every rva is in the upper four bits of the guard flags
    inline constexpr std::uint32_t k_guard_extra_shift{ 28 };

    /// @brief the load configuration, as far as it is used here. older programs have a shorter one, see m_size
    struct pe_load_config64_t {
        std::uint32_t      m_size;           ///< 0x00
        std::uint32_t      m_skipped[ 31 ];  ///< 0x04
        pe_guard_table64_t m_functions;      ///< 0x80, may be called through a pointer
        std::uint32_t      m_guard_flags;    ///< 0x90
        std::uint32_t      m_integrity[ 3 ]; ///< 0x94
        pe_guard_table64_t m_imports;        ///< 0xA0, entries of the import table whose address is taken
        pe_guard_table64_t m_long_jumps;     ///< 0xB0, targets of longjmp
        std::uint64_t      m_more[ 9 ];      ///< 0xC0
        pe_guard_table64_t m_continuations;  ///< 0x108, where an exception handler may continue
    };

    static_assert( offsetof( pe_load_config64_t, m_functions ) == 0x80 );
    static_assert( offsetof( pe_load_config64_t, m_imports ) == 0xA0 );
    static_assert( offsetof( pe_load_config64_t, m_continuations ) == 0x108 );

    /// @brief a zeroed one ends the table
    struct pe_import_descriptor_t {
        std::uint32_t m_lookup; ///< RVA of the import lookup table (names / ordinals)
        std::uint32_t m_time_stamp;
        std::uint32_t m_forwarder_chain;
        std::uint32_t m_name;          ///< RVA of the DLL's name
        std::uint32_t m_address_table; ///< RVA of the import address table the loader fills
    };

} // namespace devmp::binary::windows
