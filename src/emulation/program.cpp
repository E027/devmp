#include "program.hpp"

#include <algorithm>
#include <format>
#include <iterator>
#include <tuple>
#include <utility>

#include "arch/registers.hpp"

namespace devmp::emulation {

    namespace {

        using arch::k_word;
        constexpr std::size_t k_thread_table_size{ std::size_t{ layout::k_max_thread_modules } * k_word };

    } // namespace

    std::optional< std::uint64_t > loader_t::number_outside(
        const binary::c_address address, const std::size_t size ) const noexcept {
        for ( const auto& [ begin, bytes ] : m_process )
            if ( address >= begin )
                if ( const auto held{ binary::read_number( bytes, address - begin, size ) } )
                    return held;

        return std::nullopt;
    }

    std::expected< c_program, std::string > c_program::load( const binary::pe::c_file& file ) {
        c_program out{ binary::pe::c_image::map( file ) };
        auto      imports{ out.c_image::imports( ) };

        if ( !imports )
            return std::unexpected( imports.error( ) );

        if ( imports->size( ) > k_max_imports )
            return std::unexpected( std::format( "more than {} imports", k_max_imports ) );

        for ( auto& i : *imports )
            out.m_imports.push_back( { std::move( i ), k_import_stubs + out.m_imports.size( ) * k_import_stride } );

        if ( const auto bound{ out.bind( { std::from_range, out.mapped( ) }, out.m_imports ) }; !bound )
            return std::unexpected( bound.error( ) );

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

    std::optional< c_program > c_program::elsewhere( const std::uint64_t distance ) const {
        auto out{ *this };

        out.renew( );

        if ( !m_loader ) {
            auto moved{ c_image::moved_by( distance ) };

            if ( !moved )
                return std::nullopt;

            out.c_image::operator=( std::move( *moved ) );
            out.add_thread_variables( );

            return out;
        }

        const auto there{ m_loader->m_elsewhere };

        if ( !there )
            return std::nullopt;

        // its loader finds the image as it was before this one's has run
        std::vector< std::uint8_t > memory{ std::from_range, mapped( ) };

        for ( const auto& w : m_loader->m_written )
            std::ranges::copy( w.m_before, memory.begin( ) + w.m_rva.value( ) );

        if ( !out.set_memory( std::move( memory ) ) )
            return std::nullopt;

        if ( there->m_distance != 0 ) {
            auto moved{ out.c_image::moved_by( there->m_distance ) };

            if ( there->m_distance != distance || !moved )
                return std::nullopt;

            out.c_image::operator=( std::move( *moved ) );
        }

        out.m_loader = there;

        if ( !out.bind( { std::from_range, out.mapped( ) }, { } ) )
            return std::nullopt;

        out.hide( m_hidden );
        out.add_thread_variables( );

        return out;
    }

    std::expected< c_program, std::string > c_program::reloaded( const binary::pe::c_file& file ) const {
        auto out{ load( file ) };

        if ( !out )
            return out;

        if ( m_loader && file.entry( ) == entry( ) )
            out->m_loader = m_loader;

        // without the loader too: the input of a run may have pointers there, which the VM had left on the stack
        out->m_process = m_process;

        // what of them the table in the file names, in another order
        std::vector< import_t > named{ };

        for ( const auto& i : out->m_imports )
            if ( const auto* const ours{ import_for( i.m_slot_rva ) }; ours != nullptr )
                named.push_back( *ours );
            else if ( !out->m_loader )
                return std::unexpected( std::format( "{}!{}: no such import before", i.m_dll, i.m_name ) );

        out->m_imports = m_imports;

        std::vector< std::uint8_t > memory{ std::from_range, out->mapped( ) };
        const auto                  before{ headers( ) };

        std::ranges::copy( before.first( std::min( before.size( ), memory.size( ) ) ), memory.begin( ) );

        if ( const auto bound{ out->bind( std::move( memory ), named ) }; !bound )
            return std::unexpected( bound.error( ) );

        if ( out->m_loader ) {
            auto hidden{ m_hidden };

            for ( auto& [ rva, bytes ] : hidden ) {
                const auto now{ out->mapped( ).subspan( rva.value( ), bytes.size( ) ) };

                // the jump to new code covers the beginning of this one. the VM only needs the last byte
                if ( !std::ranges::equal( now, mapped( ).subspan( rva.value( ), bytes.size( ) ) ) )
                    std::ranges::copy( now.first( now.size( ) - 1 ), bytes.begin( ) );
            }

            out->hide( std::move( hidden ) );
        }

        out->add_thread_variables( );

        return out;
    }

    std::expected< c_program, std::string > c_program::with_loader(
        loader_t loader, std::vector< import_t > imports, std::vector< hidden_reference_t > hidden ) const {
        auto out{ *this };

        out.renew( );
        out.m_loader  = std::make_shared< const loader_t >( std::move( loader ) );
        out.m_imports = std::move( imports );

        // the other slots are there for new code. a table read past its end must not find anything in them
        std::vector< import_t > used{ };

        std::ranges::copy_if( out.m_imports, std::back_inserter( used ), [ & ]( const import_t& i ) {
            return std::ranges::binary_search( out.m_loader->m_slots, i.m_slot_rva );
        } );

        if ( const auto bound{ out.bind( { std::from_range, mapped( ) }, used ) }; !bound )
            return std::unexpected( bound.error( ) );

        out.hide( std::move( hidden ) );
        out.add_thread_variables( );

        return out;
    }

    void c_program::hide( std::vector< hidden_reference_t > references ) {
        m_hidden = std::move( references );

        std::ranges::sort( m_hidden, { }, &hidden_reference_t::m_rva );

        if ( m_hidden.empty( ) ) {
            m_running = nullptr;
            return;
        }

        std::vector< std::uint8_t > memory{ std::from_range, mapped( ) };

        for ( const auto& r : m_hidden )
            std::ranges::copy( r.m_bytes, memory.begin( ) + r.m_rva.value( ) );

        m_running = std::make_shared< const std::vector< std::uint8_t > >( std::move( memory ) );
    }

    const hidden_reference_t* c_program::hidden_reference_at( const binary::c_rva rva ) const noexcept {
        const auto behind{ std::ranges::lower_bound( m_hidden, rva, { }, &hidden_reference_t::m_rva ) };

        return behind != m_hidden.begin( ) && rva < std::prev( behind )->end( ) ? &*std::prev( behind ) : nullptr;
    }

    std::span< const std::uint8_t > c_program::code_at( const binary::c_rva rva ) const noexcept {
        const auto memory{ hidden_reference_at( rva ) != nullptr ? running( ) : mapped( ) };

        return memory.subspan( std::min< std::size_t >( rva.value( ), memory.size( ) ) );
    }

    std::expected< void, std::string > c_program::bind(
        std::vector< std::uint8_t > memory, const std::span< const import_t > imports ) {
        if ( m_loader ) {
            for ( const auto& [ rva, bytes, before ] : m_loader->m_written ) {
                if ( !binary::fits( rva.value( ), bytes.size( ), memory.size( ) ) )
                    return std::unexpected( std::format( "its loader writes outside the image at {:#x}", rva ) );

                std::ranges::copy( bytes, memory.begin( ) + rva.value( ) );
            }

            if ( m_loader->m_constant )
                make_constant( *m_loader->m_constant );

            m_has_run = true;
            m_process = m_loader->m_process;
        }

        for ( const auto& i : imports )
            if ( !binary::write( std::span{ memory }, i.m_slot_rva.value( ), i.m_stub.value( ) ) )
                return std::unexpected( std::format( "{}!{}: its slot is outside the image", i.m_dll, i.m_name ) );

        return set_memory( std::move( memory ) );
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

    bool c_program::is_set_by_system( const binary::c_address at, const std::size_t size ) const noexcept {
        // slots need not be aligned
        for ( auto slot{ at - ( k_word - 1 ) }; slot < at + size; slot += 1 )
            if ( const auto rva{ rva_of( slot ) }; rva && import_in( *rva ) != nullptr )
                return true;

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
