#include "process.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <format>
#include <fstream>
#include <iterator>
#include <ranges>
#include <span>
#include <stdexcept>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/windows/dll_search.hpp"
#include "binary/windows/pe.hpp"
#include "binary/windows/shared_data.hpp"
#include "binary/windows/thread_block.hpp"
#include "emulation/processor/layout.hpp"

namespace devmp::emulation::windows {

    using namespace binary::windows;
    using namespace layout;

    namespace {

        constexpr auto k_data{ k_read | k_write };

        // what belongs to the process itself follows the TEB
        constexpr binary::c_address k_peb{ k_teb + k_page };
        constexpr binary::c_address k_ldr{ k_teb + 2 * k_page };
        constexpr binary::c_address k_ldr_entries{ k_ldr + 0x100 };

        /// of an entry in the module lists. its full name is at +0x100, the short one at +0x200
        constexpr std::uint64_t k_ldr_entry_size{ 0x300 };

        constexpr std::uint64_t k_module_stride{ 0x400000 };
        constexpr std::size_t   k_max_modules{ k_modules_size / k_module_stride };

        /// the image itself is in the lists too
        constexpr std::uint64_t k_process_size{
            page_up( ( k_ldr_entries - k_teb ) + ( k_max_modules + 1 ) * k_ldr_entry_size ) };

        constexpr binary::c_address k_other_heap{ k_heap + k_heap_size / 2 };

        constexpr std::uint64_t k_stubs_size{ page_up( k_max_stubs * k_stub_stride ) };

        [[nodiscard]] constexpr binary::c_address ldr_entry( const std::size_t i ) noexcept {
            return k_ldr_entries + i * k_ldr_entry_size;
        }

        void require( const bool done, const char* what ) {
            if ( !done )
                throw std::runtime_error( std::format( "the process could not {}", what ) );
        }

        [[nodiscard]] std::string lower( std::string s ) {
            std::ranges::transform( s, s.begin( ), []( const unsigned char c ) {
                return static_cast< char >( std::tolower( c ) );
            } );
            return s;
        }

        void put(
            c_machine& machine, const binary::c_address at, const std::uint64_t value, const std::size_t size = 8 ) {
            require(
                machine.write( at, { reinterpret_cast< const std::uint8_t* >( &value ), size } ),
                "write its environment" );
        }

        void put( c_machine& machine, const binary::c_address at, const binary::c_address value ) {
            put( machine, at, value.value( ) );
        }

        /// @brief a UNICODE_STRING at @p at, with its characters at @p buffer
        void put_name(
            c_machine& machine, const binary::c_address at, const binary::c_address buffer, const std::string& text ) {
            for ( std::size_t i{ }; i <= text.size( ); ++i )
                put( machine, buffer + ( i * 2 ), i < text.size( ) ? static_cast< std::uint8_t >( text[ i ] ) : 0, 2 );

            put( machine, at, ( text.size( ) * 2 ) | ( ( text.size( ) * 2 + 2 ) << 16 ), 4 );
            put( machine, at + 8, buffer );
        }

        /// @brief numbers of the system calls in this computer's ntdll, where every Nt function begins with mov r10,
        ///        rcx; mov eax, number
        [[nodiscard]] std::map< std::uint32_t, std::string > system_calls( ) {
            constexpr std::uint64_t k_head{ 0xB8D1'8B4C };

            std::map< std::uint32_t, std::string > out{ };
            const auto                             ntdll{ dll_of( { }, "ntdll.dll" ) };

            if ( !ntdll )
                return out;

            for ( const auto& [ name, ordinal, rva ] : ntdll->exports( ) ) {
                if ( !rva || !name.starts_with( "Nt" ) )
                    continue;

                const auto head{ ntdll->read< std::uint32_t >( *rva ) };
                const auto number{ ntdll->read< std::uint32_t >( *rva + 4 ) };

                if ( head == k_head && number )
                    out.emplace( *number, name );
            }

            return out;
        }

        void put( std::vector< std::uint8_t >& bytes, const std::uint64_t at, const auto& value ) {
            require( binary::write( std::span{ bytes }, at, value ), "build a page" );
        }

        /// @brief the number of a windows that is not the one of @p shared
        [[nodiscard]] std::uint32_t other_build( const std::span< const std::uint8_t > shared ) {
            constexpr std::uint32_t k_windows10{ 19'045 };
            constexpr std::uint32_t k_windows11{ 22'631 };

            return binary::read< std::uint32_t >( shared, k_shared_data_build ) == k_windows10 ? k_windows11
                                                                                               : k_windows10;
        }

        /// @brief writes the headers of an x64 DLL at the beginning of its @p image
        /// @param exports rva of the export directory, which takes up the rest of the image
        void write_headers(
            std::vector< std::uint8_t >& image, const binary::c_address base, const std::uint32_t exports ) {
            constexpr std::uint16_t k_dll{ 0x2022 }; // executable, large address aware, a DLL

            const auto size{ static_cast< std::uint32_t >( image.size( ) ) };

            pe_nt_headers64_t nt{
                .m_signature = k_pe_nt_signature,
                .m_file      = { .m_machine              = k_pe_machine_x64,
                                 .m_optional_header_size = sizeof( pe_optional_header64_t ),
                                 .m_characteristics      = k_dll },
                .m_optional  = { .m_magic             = k_pe_magic64,
                                 .m_image_base        = base.value( ),
                                 .m_section_alignment = k_page,
                                 .m_file_alignment    = 0x200,
                                 .m_image_size        = size,
                                 .m_headers_size      = k_page,
                                 .m_directory_count   = k_pe_directory_count },
            };

            nt.m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exports ) ] = {
                .m_virtual_address = exports, .m_size = size - exports };

            put( image, 0, pe_dos_header_t{ .m_magic = k_pe_dos_signature, .m_nt_offset = sizeof( pe_dos_header_t ) } );
            put( image, sizeof( pe_dos_header_t ), nt );
        }

    } // namespace

    std::string module_key( std::string name ) {
        if ( const auto slash{ name.find_last_of( "\\/" ) }; slash != std::string::npos )
            name.erase( 0, slash + 1 );

        name = lower( std::move( name ) );

        if ( !name.contains( '.' ) )
            name += ".dll";

        return name;
    }

    std::optional< binary::pe::c_image > dll_of( const std::filesystem::path& program, const std::string& key ) {
        const auto path{ dll_path( program, key ) };

        if ( !path )
            return std::nullopt;

        std::ifstream in{ *path, std::ios::binary };
        const auto    file{
            binary::pe::c_file::parse( std::vector< std::uint8_t >{ std::istreambuf_iterator< char >{ in }, { } } ) };

        return file ? std::optional{ binary::pe::c_image::map( *file ) } : std::nullopt;
    }

    c_process::c_process(
        c_machine&                 machine,
        const binary::pe::c_image& image,
        std::vector< function_t >  bound,
        std::filesystem::path      program,
        const bool                 other_windows )
        : m_machine{ machine },
          m_image{ image },
          m_program{ std::move( program ) },
          m_other_windows{ other_windows },
          m_functions{ std::move( bound ) },
          m_bound{ m_functions.size( ) },
          m_next_view{ k_views },
          m_heap_begin{ other_windows ? k_other_heap : k_heap },
          m_heap_next{ m_heap_begin } {
        map_fixed( );
        write_environment( );

        for ( std::size_t i{ }; i < m_functions.size( ); ++i )
            m_stub_of.emplace(
                std::pair{ lower( m_functions[ i ].m_module ), m_functions[ i ].m_name }, k_stubs + i * k_stub_stride );

        for ( const auto add : { &add_modules, &add_memory, &add_files, &add_queries, &add_text, &add_environment } )
            add( m_api );

        // the ones every process has, in the usual order
        for ( const auto* const name : { "ntdll.dll", "kernel32.dll", "kernelbase.dll" } )
            if ( module_handle( name ) == 0 )
                throw std::runtime_error(
                    std::format( "{}: {}", name, m_log.empty( ) ? "not mapped" : m_log.lines( ).back( ).m_text ) );

        m_system_calls = system_calls( );

        machine.on_run_at( k_stubs, k_stubs + k_stubs_size, [ this ]( const binary::c_address at ) { answer( at ); } );
        machine.on_run_at( k_handler_return, [ this ]( binary::c_address ) { m_exceptions.end( ); } );
        machine.on_system_call( [ this ] { answer_system_call( ); } );
        machine.on_interrupt( [ this ]( const std::uint32_t number ) {
            constexpr std::uint32_t k_single_step{ 0x8000'0004 };
            const auto              rip{ m_machine.address_in( e_register::rip ) };

            if ( number == 1 )
                m_exceptions.raise( k_single_step, rip );
            else
                fail( std::format( "interrupt {} at 0x{:X} (only a single step is dispatched)", number, rip ) );
        } );
    }

    void c_process::map_fixed( ) {
        require( m_machine.map( m_image.base( ), m_image.mapped( ), k_data | k_execute ), "map the image" );
        require( m_machine.map( k_stack_base, k_stack_size, k_data ), "map the stack" );
        require( m_machine.map( k_teb, k_process_size, k_data ), "map the TEB" );
        require( m_machine.map( k_heap, k_heap_size, k_data ), "map the heap" );
        require(
            m_machine.map_filled( k_stubs, k_stubs_size, arch::x64::k_ret, k_read | k_execute ), "map the functions" );
        require(
            m_machine.map_filled( k_return, k_page, arch::x64::k_hlt, k_read | k_execute ), "map the return page" );
    }

    void c_process::write_environment( ) {
        put( m_machine, k_teb + k_teb_stack_base, k_stack_base + k_stack_size );
        put( m_machine, k_teb + k_teb_stack_limit, k_stack_base );
        put( m_machine, k_teb + k_teb_self, k_teb );
        put( m_machine, k_teb + k_teb_peb, k_peb );
        put( m_machine, k_peb + 0x10, m_image.base( ) );
        put( m_machine, k_peb + 0x18, k_ldr );

        // a copy of what this process sees itself
        std::vector< std::uint8_t > shared( k_shared_data_size );

        std::memcpy( shared.data( ), reinterpret_cast< const void* >( k_shared_data.value( ) ), shared.size( ) );

        if ( m_other_windows )
            put( shared, k_shared_data_build, other_build( shared ) );

        require(
            m_machine.map( k_shared_data, k_shared_data_size, k_read ) && m_machine.write( k_shared_data, shared ),
            "map the shared page" );

        const auto number{ [ & ]( const std::uint64_t offset ) {
            return binary::read< std::uint32_t >( shared, offset ).value_or( 0 );
        } };

        put( m_machine, k_peb + 0x118, number( 0x26C ), 4 ); // major
        put( m_machine, k_peb + 0x11C, number( 0x270 ), 4 ); // minor
        put( m_machine, k_peb + k_peb_build, number( k_shared_data_build ), 2 );
        put( m_machine, k_peb + 0x124, 2, 4 ); // VER_PLATFORM_WIN32_NT

        m_machine.set( e_register::gs_base, k_teb );
    }

    void c_process::enter( ) {
        constexpr auto k_rsp{ k_stack_base + ( k_stack_size - 0x100 - 8 ) };

        put( m_machine, k_rsp, k_return );

        m_machine.set( e_register::rsp, k_rsp );

        // DllMain( base, DLL_PROCESS_ATTACH, null ). the entry of an EXE gets nothing
        if ( m_image.is_dll( ) ) {
            m_machine.set( e_register::rcx, m_image.base( ) );
            m_machine.set( e_register::rdx, 1 );
            m_machine.set( e_register::r8, 0 );
        }
    }

    void c_process::fail( std::string why ) {
        if ( m_error.empty( ) )
            m_error = std::move( why );

        m_machine.stop( );
    }

    binary::c_address c_process::peb( ) noexcept {
        return k_peb;
    }

    void c_process::write_module_lists( ) {
        struct entry_t {
            binary::c_address m_base;
            binary::c_address m_entry;
            std::uint64_t     m_size;
            std::string       m_name;
        };

        std::vector< entry_t > entries{ { m_image.base( ), m_image.address_of( m_image.entry( ) ), m_image.size( ),
                                          m_image.is_dll( ) ? "image.dll" : "image.exe" } };

        for ( std::size_t i{ }; i < m_modules.size( ); ++i )
            entries.push_back(
                { k_modules + i * k_module_stride, binary::c_address{ }, k_module_stride, m_modules[ i ] } );

        const auto count{ entries.size( ) };

        put( m_machine, k_ldr, 0x58, 4 );  // length
        put( m_machine, k_ldr + 4, 1, 1 ); // initialized

        // the head of a list is at k_ldr + 0x10 * ( 1 + list ), its links in an entry at 0x10 * list
        for ( std::uint64_t list{ }; list < 3; ++list ) {
            const auto head{ k_ldr + 0x10 + list * 0x10 };
            const auto link{
                [ = ]( const std::size_t i ) { return i == count ? head : ldr_entry( i ) + list * 0x10; } };

            put( m_machine, head, link( 0 ) );
            put( m_machine, head + 8, link( count - 1 ) );

            for ( std::size_t i{ }; i < count; ++i ) {
                put( m_machine, link( i ), link( i + 1 ) );
                put( m_machine, link( i ) + 8, i == 0 ? head : link( i - 1 ) );
            }
        }

        for ( auto e{ ldr_entry( 0 ) }; const auto& [ base, entry, size, name ] : entries ) {
            put( m_machine, e + 0x30, base );
            put( m_machine, e + 0x38, entry );
            put( m_machine, e + 0x40, size, 4 );
            put_name( m_machine, e + 0x48, e + 0x100, R"(C:\Windows\System32\)" + name );
            put_name( m_machine, e + 0x58, e + 0x200, name );

            e += k_ldr_entry_size;
        }
    }

    std::expected< void, std::string > c_process::map_module( const std::string& key, const binary::c_address base ) {
        constexpr std::uint32_t k_directory{ k_page };

        const auto file{ dll( key ) };
        auto       exports{ file ? file->exports( ) : std::vector< binary::pe::export_t >{ } };

        if ( !file )
            m_missing.push_back( key );

        // whoever looks up a name expects them in order
        const auto unnamed{ std::ranges::stable_partition( exports, []( const binary::pe::export_t& e ) {
            return !e.m_name.starts_with( '#' );
        } ) };

        std::ranges::sort( exports.begin( ), unnamed.begin( ), { }, &binary::pe::export_t::m_name );

        const auto    names{ static_cast< std::uint32_t >( unnamed.begin( ) - exports.begin( ) ) };
        std::uint32_t first{ };
        std::uint32_t functions{ };

        if ( !exports.empty( ) ) {
            const auto [ lowest, highest ]{
                std::ranges::minmax( exports | std::views::transform( &binary::pe::export_t::m_ordinal ) ) };

            first     = lowest;
            functions = highest - lowest + 1;
        }

        pe_export_directory_t directory{ .m_ordinal_base   = first,
                                         .m_function_count = functions,
                                         .m_name_count     = names };

        directory.m_functions     = k_directory + sizeof( directory );
        directory.m_names         = directory.m_functions + functions * sizeof( std::uint32_t );
        directory.m_name_ordinals = directory.m_names + names * sizeof( std::uint32_t );

        std::vector< std::uint8_t > image( directory.m_name_ordinals + names * sizeof( std::uint16_t ) );

        // the strings go behind the tables. returns the rva
        const auto add{ [ & ]( const std::string& text ) {
            const auto rva{ static_cast< std::uint32_t >( image.size( ) ) };

            image.append_range( text );
            image.push_back( 0 );

            return rva;
        } };

        directory.m_name = add( key );

        for ( std::uint32_t i{ }; i < exports.size( ); ++i ) {
            const auto& [ name, ordinal, rva ]{ exports[ i ] };
            const auto index{ ordinal - first };
            const auto stub{ address_of( key, name ) };

            if ( stub <= base || stub - base > 0xFFFF'FFFFULL )
                return std::unexpected( std::format( "{}: no stub for its export {}", key, name ) );

            put( image, directory.m_functions + index * sizeof( std::uint32_t ),
                 static_cast< std::uint32_t >( stub - base ) );

            if ( i < names ) {
                put( image, directory.m_names + i * sizeof( std::uint32_t ), add( name ) );
                put( image, directory.m_name_ordinals + i * sizeof( std::uint16_t ),
                     static_cast< std::uint16_t >( index ) );
            }
        }

        image.resize( page_up( image.size( ) ) );

        put( image, k_directory, directory );
        write_headers( image, base, k_directory );

        const auto size{ image.size( ) };

        if ( size > k_module_stride )
            return std::unexpected( std::format( "{}: 0x{:X} bytes of headers and exports", key, size ) );

        if ( !m_machine.map( base, size, k_read ) || !m_machine.write( base, image ) )
            return std::unexpected( std::format( "{}: mapping at 0x{:X} failed", key, base ) );

        m_mapped.emplace_back( base, size );

        return { };
    }

    std::uint64_t c_process::module_handle( const std::string& name ) {
        const auto key{ module_key( name ) };

        if ( const auto it{ std::ranges::find( m_modules, key ) }; it != m_modules.end( ) )
            return ( k_modules + static_cast< std::uint64_t >( it - m_modules.begin( ) ) * k_module_stride ).value( );

        if ( m_modules.size( ) >= k_max_modules ) {
            m_log.debug( "{}: too many modules", key );
            return 0;
        }

        const auto base{ k_modules + m_modules.size( ) * k_module_stride };

        if ( const auto mapped{ map_module( key, base ) }; !mapped ) {
            m_log.debug( "{}", mapped.error( ) );
            return 0;
        }

        m_modules.push_back( key );

        write_module_lists( );

        return base.value( );
    }

    bool c_process::has_module( const std::string& key ) const {
        return std::ranges::contains( m_modules, key )
            || std::ranges::any_of( std::span{ m_functions }.first( m_bound ), [ & ]( const function_t& f ) {
                   return module_key( f.m_module ) == key;
               } );
    }

    std::optional< std::string > c_process::module_at( const std::uint64_t handle ) const {
        const binary::c_address base{ handle };
        const auto              index{ ( base - k_modules ) / k_module_stride };

        if ( base < k_modules || ( base - k_modules ) % k_module_stride != 0 || index >= m_modules.size( ) )
            return std::nullopt;

        return m_modules[ static_cast< std::size_t >( index ) ];
    }

    binary::c_address c_process::address_of( const std::string& key, const std::string& function ) {
        if ( const auto it{ m_stub_of.find( { key, function } ) }; it != m_stub_of.end( ) )
            return it->second;

        if ( m_functions.size( ) >= k_max_stubs )
            return { };

        const auto stub{ k_stubs + m_functions.size( ) * k_stub_stride };

        m_functions.push_back( { key, function } );
        m_stub_of.emplace( std::pair{ key, function }, stub );

        return stub;
    }

    const function_t* c_process::function_at( const binary::c_address address ) const {
        const auto index{ ( address - k_stubs ) / k_stub_stride };

        return address >= k_stubs && index < m_functions.size( ) ? &m_functions[ static_cast< std::size_t >( index ) ]
                                                                 : nullptr;
    }

    std::expected< range_t, std::string > c_process::map_view( const std::string& key ) {
        const auto file{ dll( key ) };

        if ( !file )
            return std::unexpected( "no such system DLL" );

        const range_t view{ m_next_view, page_up( file->size( ) ) };

        if ( !m_machine.map( view.m_address, view.m_size, k_read )
             || !m_machine.write( view.m_address, file->mapped( ) ) )
            return std::unexpected( "mapping failed" );

        m_mapped.push_back( view );
        m_next_view += view.m_size + k_page;

        return view;
    }

    binary::c_address c_process::allocate( const std::uint64_t size, const std::uint64_t align ) {
        const auto at{ ( m_heap_next + ( align - 1 ) ).align_down( align ) };

        if ( size > k_heap_size || at + size > k_heap + k_heap_size )
            return { };

        m_heap_next = at + std::max< std::uint64_t >( size, 1 );

        return at;
    }

    std::uint64_t c_process::open( std::string what ) {
        m_last_handle += 4;
        m_handles.emplace( m_last_handle, std::move( what ) );

        return m_last_handle;
    }

    const std::string* c_process::opened( const std::uint64_t handle ) const {
        const auto it{ m_handles.find( handle ) };

        return it != m_handles.end( ) ? &it->second : nullptr;
    }

    std::vector< range_t > c_process::memory( ) const {
        std::vector< range_t > out{ { k_teb, k_process_size },
                                    { m_heap_begin, page_up( m_heap_next - m_heap_begin ) },
                                    { k_shared_data, k_shared_data_size } };

        out.append_range( m_mapped );

        return out;
    }

    void c_process::answer( const binary::c_address stub ) {
        const auto* const function{ function_at( stub ) };

        if ( function == nullptr ) {
            fail( std::format( "a call to the unbound stub 0x{:X}", stub ) );
            return;
        }

        if ( function->m_name == "RtlUnwindEx" ) {
            m_exceptions.unwind( );
            return;
        }

        // a handler may take new stubs, and that moves the functions, so these are copies
        const auto module{ lower( function->m_module ) };
        const auto name{ function->m_name };
        const auto a{ api( ).answer(
            *this, { .m_machine   = m_machine,
                     .m_module    = module,
                     .m_name      = name,
                     .m_registers = m_machine.register_arguments( arch::k_win64 ) } ) };

        if ( a )
            m_machine.set( e_register::rax, a->m_rax );
    }

    void c_process::answer_system_call( ) {
        const auto number{ static_cast< std::uint32_t >( m_machine.reg( e_register::rax ) ) };
        const auto it{ m_system_calls.find( number ) };

        if ( it == m_system_calls.end( ) ) {
            fail( std::format( "system call 0x{:X}, which this machine's ntdll does not have", number ) );
            return;
        }

        const auto a{ api( ).answer(
            *this, { .m_machine   = m_machine,
                     .m_module    = "syscall",
                     .m_name      = it->second,
                     .m_registers = m_machine.register_arguments( arch::k_windows_syscall ) } ) };

        if ( a )
            m_machine.set( e_register::rax, a->m_rax );
    }

} // namespace devmp::emulation::windows
