#include "watched_memory.hpp"

#include <new>
#include <stdexcept>
#include <windows.h>

namespace devmp::emulation {

    void c_watched_memory::free_t::operator( )( std::uint8_t* const begin ) const noexcept {
        VirtualFree( begin, 0, MEM_RELEASE );
    }

    c_watched_memory::c_watched_memory( const std::size_t size )
        : m_begin{ static_cast< std::uint8_t* >(
              VirtualAlloc( nullptr, size, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE ) ) },
          m_size{ size } {
        if ( m_begin == nullptr )
            throw std::bad_alloc{ };
    }

    std::vector< std::size_t > c_watched_memory::written( ) const {
        std::vector< void* > pages( 64 );
        ULONG_PTR            count{ };
        DWORD                page_size{ };

        // a full buffer means there may be more
        while ( true ) {
            count = pages.size( );

            if ( GetWriteWatch( 0, m_begin.get( ), m_size, pages.data( ), &count, &page_size ) != 0 )
                throw std::runtime_error( "cannot find out which pages were written" );

            if ( count < pages.size( ) )
                break;

            pages.resize( pages.size( ) * 4 );
        }

        std::vector< std::size_t > out{ };

        out.reserve( count );

        for ( const auto* const page : std::span{ pages }.first( count ) )
            out.push_back( static_cast< std::size_t >( static_cast< const std::uint8_t* >( page ) - m_begin.get( ) ) );

        return out;
    }

    void c_watched_memory::forget( ) {
        if ( ResetWriteWatch( m_begin.get( ), m_size ) != 0 )
            throw std::runtime_error( "cannot start watching the pages again" );
    }

} // namespace devmp::emulation
