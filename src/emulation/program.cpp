#include "program.hpp"

#include <format>
#include <tuple>
#include <utility>

#include "arch/registers.hpp"

namespace devmp::emulation {

    namespace {

        using arch::k_word;
        constexpr std::size_t k_thread_table_size{ std::size_t{ layout::k_max_thread_modules } * k_word };

    } // namespace

    std::expected< c_program, std::string > c_program::load( const binary::pe::c_file& file ) {
        c_program out{ binary::pe::c_image::map( file ) };
        auto      imports{ out.c_image::imports( ) };

        if ( !imports )
            return std::unexpected( imports.error( ) );

        if ( imports->size( ) > k_max_imports )
            return std::unexpected( std::format( "more than {} imports", k_max_imports ) );

        for ( auto& i : *imports ) {
            const auto stub{ k_import_stubs + out.m_imports.size( ) * k_import_stride };

            if ( !out.write( i.m_slot_rva, stub.value( ) ) )
                return std::unexpected( std::format( "{}!{}: its slot is outside the image", i.m_dll, i.m_name ) );

            out.m_imports.push_back( { std::move( i ), stub } );
        }

        // the loader numbers the variables of the image, whatever the file says. Delphi writes -1 there
        if ( const auto own{ out.thread_variables( ) };
             own && own->m_index >= layout::k_max_thread_modules && !out.write( own->m_index_at, std::uint32_t{ } ) )
            return std::unexpected( "the number of its thread variables is outside the image" );

        out.add_thread_variables( );

        return out;
    }

    c_program c_program::with_left_code( std::vector< left_code_t > parts ) const {
        auto out{ *this };

        out.renew( );
        out.m_left_code = std::move( parts );

        return out;
    }

    std::optional< c_program > c_program::moved_by( const std::uint64_t distance ) const {
        auto moved{ c_image::moved_by( distance ) };

        if ( !moved )
            return std::nullopt;

        auto out{ *this };

        out.renew( );
        out.c_image::operator=( std::move( *moved ) );
        out.add_thread_variables( );

        return out;
    }

    std::expected< c_program, std::string > c_program::with_headers_of( const c_program& other ) const {
        std::vector< std::uint8_t > memory{ std::from_range, mapped( ) };
        const auto                  headers{ other.headers( ) };

        std::ranges::copy( headers.first( std::min( headers.size( ), memory.size( ) ) ), memory.begin( ) );

        return with_memory( std::move( memory ), { }, { } );
    }

    std::expected< c_program, std::string > c_program::with_memory(
        std::vector< std::uint8_t >     mapped,
        std::vector< import_t >         resolved,
        std::vector< process_region_t > process ) const {
        if ( m_imports.size( ) + resolved.size( ) > k_max_imports )
            return std::unexpected(
                std::format( "{} imports, at most {}", m_imports.size( ) + resolved.size( ), k_max_imports ) );

        auto out{ *this };

        if ( const auto r{ out.set_memory( std::move( mapped ) ) }; !r )
            return std::unexpected( r.error( ) );

        out.renew( );
        out.m_has_run = m_has_run || !process.empty( );
        out.m_process = std::move( process );
        out.add_thread_variables( );

        for ( auto& import : resolved ) {
            if ( import.m_stub != k_import_stubs + out.m_imports.size( ) * k_import_stride )
                return std::unexpected(
                    std::format( "{}!{}: stub 0x{:X} is out of order", import.m_dll, import.m_name, import.m_stub ) );

            out.m_imports.push_back( std::move( import ) );
        }

        return out;
    }

    const process_region_t* c_program::thread_memory( ) const noexcept {
        const auto own{ std::ranges::find( m_process, layout::k_thread_table, &process_region_t::m_address ) };

        return own != m_process.end( ) ? &*own : nullptr;
    }

    bool c_program::finds_thread_variables( const binary::c_address at, const std::size_t size ) const noexcept {
        return m_thread_index
            && ( binary::overlaps( at, size, address_of( *m_thread_index ), sizeof( std::uint32_t ) )
                 || binary::overlaps( at, size, layout::k_thread_table, k_thread_table_size ) );
    }

    void c_program::add_thread_variables( ) {
        m_thread_index.reset( );

        std::erase_if( m_process, []( const auto& region ) { return region.m_address == layout::k_thread_table; } );

        auto own{ thread_variables( ) };

        if ( !own || own->m_index >= layout::k_max_thread_modules )
            return;

        process_region_t region{ .m_address = layout::k_thread_table,
                                 .m_bytes   = std::vector< std::uint8_t >( k_thread_table_size ) };

        // the index has been checked above
        std::ignore = binary::write(
            std::span{ region.m_bytes }, std::size_t{ own->m_index } * k_word,
            ( region.m_address + k_thread_table_size ).value( ) );

        region.m_bytes.append_range( std::move( own->m_bytes ) );

        m_thread_index = own->m_index_at;

        m_process.push_back( std::move( region ) );
    }

} // namespace devmp::emulation
