#include "split.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

#include "arch/x64/branches.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/bytes.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        constexpr std::uint32_t k_entry_size{ sizeof( std::uint32_t ) }; ///< of a table, which is aligned to it too

    } // namespace

    c_splitter::c_splitter( const emulation::c_program& image, const binary::pe::section_t& vm )
        : m_image{ image },
          m_vm{ vm },
          m_unwind{ image.unwind_bytes( ) } {
        for ( const auto& s : image.sections( ) ) {
            if ( is_vm_or_loader( image, vm, s ) )
                continue;

            read_distances( s );

            if ( s.executable( ) )
                read_tables( s );
        }

        std::ranges::sort( m_named );
        m_named.erase( std::ranges::unique( m_named ).begin( ), m_named.end( ) );
    }

    void c_splitter::read_distances( const binary::pe::section_t& s ) {
        const auto read{ [ & ]( const binary::c_rva at ) -> std::optional< binary::c_rva > {
            const auto to{ s.contains( at, k_entry_size ) && !m_unwind[ at.value( ) ]
                               ? m_image.read< binary::c_rva >( at )
                               : std::nullopt };

            return to && m_image.is_code( *to ) ? to : std::nullopt;
        } };

        // what a handler is told follows the unwind data and may well be a single number. the unwind data of the VM
        // does not count, the protector puts it into the bodies it has emptied
        const auto is_only_code{ s.executable( ) && std::ranges::none_of( m_image.functions( ), [ & ]( const auto& f ) {
                                     return s.contains( f.m_unwind ) && !m_vm.contains( f.m_begin );
                                 } ) };
        auto       follows_another{ false };

        for ( auto at{ s.m_rva }; s.contains( at, k_entry_size ); at += k_entry_size ) {
            const auto to{ read( at ) };

            if ( to && ( !is_only_code || follows_another || read( at + k_entry_size ) ) )
                m_named.push_back( *to );

            follows_another = to.has_value( );
        }
    }

    void c_splitter::read_tables( const binary::pe::section_t& s ) {
        // any byte position counts, not only instructions: whether those are found right is the question here
        for ( const auto table : arch::x64::addresses_taken_in( m_image.bytes_of( s ), s.m_rva ) ) {
            if ( !table )
                continue;

            const std::int64_t base{ table->value( ) };

            for ( auto at{ table }; at; at = *at + k_entry_size ) {
                const auto distance{ m_image.read< binary::distance_t >( *at ) };
                const auto to{ distance ? binary::c_rva::from( base + *distance ) : std::nullopt };

                if ( !to || !m_image.is_code( *to ) )
                    break;

                m_named.push_back( *to );
            }
        }
    }

    std::span< const binary::c_rva > c_splitter::named_in( const binary::c_rva begin, const binary::c_rva end ) const {
        return { std::ranges::lower_bound( m_named, begin ), std::ranges::lower_bound( m_named, end ) };
    }

    bool c_splitter::is_named( const binary::c_rva at ) const {
        const auto distance{ std::bit_cast< std::array< std::uint8_t, sizeof( at ) > >( at ) };

        return std::ranges::any_of( m_image.sections( ), [ & ]( const binary::pe::section_t& s ) {
            if ( is_vm_or_loader( m_image, m_vm, s ) )
                return false;

            const auto bytes{ m_image.bytes_of( s ) };

            for ( auto left{ bytes }; !left.empty( ); ) {
                const auto found{ std::ranges::search( left, distance ) };

                if ( found.empty( ) )
                    return false;

                const auto place{ static_cast< std::size_t >( found.data( ) - bytes.data( ) ) };

                if ( !m_unwind[ s.m_rva.value( ) + place ] )
                    return true;

                left = bytes.subspan( place + 1 );
            }

            return false;
        } );
    }

    split_t c_splitter::split( const binary::pe::function_t& f ) const {
        split_t                      out{ .m_sure = true };
        std::vector< binary::c_rva > targets{ };
        auto                         at{ f.m_begin };

        while ( at < f.m_end ) {
            const auto i{ instruction_at( m_image, at ) };

            out.m_starts.push_back( at );

            if ( !i ) {
                out.m_sure = false;
                at += 1;
                continue;
            }

            const auto next{ at + i->m_length };

            // the slot of a jump through memory counts too: with data inside of the function nothing is sure
            if ( i->m_flow != arch::x64::e_control_flow::none )
                if ( const auto to{ place_named_by( *i, next ) }; to && *to >= f.m_begin && *to < f.m_end )
                    targets.push_back( *to );

            at = next;
        }

        out.m_sure = out.m_sure && at == f.m_end && std::ranges::all_of( targets, [ & ]( const binary::c_rva to ) {
                         return std::ranges::binary_search( out.m_starts, to );
                     } );

        return out;
    }

} // namespace devmp::devirt::vmprotect
