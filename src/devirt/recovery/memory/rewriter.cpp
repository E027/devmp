#include "rewriter.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <iterator>
#include <ranges>
#include <utility>

#include "arch/registers.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    using emulation::c_emulator;
    using symbolic::e_kind;
    using symbolic::id_t;
    using symbolic::k_none;

    c_rewriter::c_rewriter(
        const symbolic::c_arena&                    from,
        symbolic::c_arena&                          to,
        const cells_t&                              cells,
        const std::span< const pointer_argument_t > pointers )
        : m_from{ from },
          m_to{ to },
          m_cells{ cells },
          m_pointers{ pointers } {}

    id_t c_rewriter::of( const id_t e ) {
        if ( e == k_none )
            return k_none;

        symbolic::post_order(
            e, [ this ]( const id_t x ) { return m_done.contains( x ); },
            [ this ]( const id_t x ) { return needed_for( x ) | std::views::reverse; },
            [ this ]( const id_t x ) { m_done.emplace( x, rewritten( x ) ); } );

        return m_done.at( e );
    }

    std::vector< model::native_store_t > c_rewriter::of( const std::vector< store_t >& stores ) {
        std::vector< model::native_store_t > out{ };

        for ( const auto& s : stores ) {
            const auto to{ s.m_pointer ? of( *s.m_pointer ) : address( s.m_address ) };

            out.push_back( { to, of( s.m_value ) } );
        }

        return out;
    }

    const pointer_argument_t& c_rewriter::nearest( const binary::c_address at ) const {
        // objects are pages apart, so one in the same page is the right one, however far away it begins
        const auto distance{ [ at ]( const pointer_argument_t& p ) {
            constexpr std::uint64_t k_page{ c_emulator::k_scratch_size };

            return std::pair{ p.m_address.align_down( k_page ) != at.align_down( k_page ),
                              p.m_address > at ? p.m_address - at : at - p.m_address };
        } };

        return *std::ranges::min_element( m_pointers, { }, distance );
    }

    id_t c_rewriter::address( const binary::c_address at ) {
        if ( m_pointers.empty( ) ) {
            m_error = "an address of the page with no pointer argument";
            return m_to.constant( at.value( ), arch::k_word );
        }

        // a pointer may lie in memory itself. from the object back to the argument that leads to it
        std::vector< std::pair< const pointer_argument_t*, std::uint64_t > > steps{ };

        for ( std::optional next{ at }; next; next = steps.back( ).first->m_cell ) {
            if ( steps.size( ) == m_pointers.size( ) ) {
                m_error = "a pointer that is found through itself";
                return m_to.constant( at.value( ), arch::k_word );
            }

            const auto& object{ nearest( *next ) };

            steps.emplace_back( &object, *next - object.m_address );
        }

        auto out{ m_to.symbol( steps.back( ).first->m_register, arch::k_word ) };

        for ( const auto& [ object, offset ] : steps | std::views::reverse ) {
            if ( object != steps.back( ).first )
                out = m_to.load( out, arch::k_word );

            out = m_to.binary( e_kind::add, out, m_to.constant( offset, arch::k_word ) );
        }

        return out;
    }

    const std::optional< c_rewriter::read_t >& c_rewriter::read_of( const id_t e ) {
        if ( const auto found{ m_reads.find( e ) }; found != m_reads.end( ) )
            return found->second;

        return m_reads.emplace( e, find_read( e ) ).first->second;
    }

    std::optional< c_rewriter::read_t > c_rewriter::find_read( const id_t e ) const {
        const auto width{ m_from.at( e ).m_width };
        const auto is_cell{ [ & ]( const binary::c_address at ) {
            const auto cell{ m_cells.m_symbols.find( at ) };

            return cell != m_cells.m_symbols.end( ) && m_from.at( cell->second ).m_width == width;
        } };

        contents_t held{ };
        auto       pointer{ k_none };
        auto       rest{ e };

        while ( const auto choice{ pointer_choice( m_from, rest ) } ) {
            if ( !m_cells.m_symbols.contains( choice->m_address )
                 || ( pointer != k_none && choice->m_pointer != pointer ) )
                break;

            if ( m_from.at( choice->m_yes ).m_width != width
                 || !is_cell( choice->m_address )
                 || !held.emplace( choice->m_address, choice->m_yes ).second )
                return std::nullopt;

            pointer = choice->m_pointer;
            rest    = choice->m_no;
        }

        if ( pointer == k_none || m_from.at( rest ).m_width != width )
            return std::nullopt;

        // the last cell is known by its symbol. if something was stored there, it is the one after the others
        const auto* const own{ m_cells.cell_of( m_from.at( rest ) ) };

        const auto last{ own != nullptr ? own->m_address : held.rbegin( )->first + width };

        if ( !is_cell( last ) || !held.emplace( last, rest ).second )
            return std::nullopt;

        return stores_to( m_from, m_cells, std::move( held ), false )
            .transform(
                [ pointer ]( std::vector< store_t >&& stores ) { return read_t{ pointer, std::move( stores ) }; } );
    }

    bool c_rewriter::is_outside( const id_t e ) const {
        const auto& n{ m_from.at( e ) };

        return n.m_kind == e_kind::symbol
            && ( n.m_symbol == symbolic::k_past_buffer || n.m_symbol == symbolic::k_across_cells );
    }

    std::vector< id_t > c_rewriter::needed_for( const id_t e ) {
        const auto& n{ m_from.at( e ) };

        if ( n.m_kind == e_kind::select ) {
            if ( is_outside( n.m_c ) )
                return { n.m_b };

            if ( const auto& read{ read_of( e ) } ) {
                std::vector< id_t > out{ read->m_pointer };

                for ( const auto& s : read->m_stores ) {
                    out.push_back( s.m_value );

                    if ( s.m_pointer )
                        out.push_back( *s.m_pointer );
                }

                return out;
            }
        }

        std::vector< id_t > out{ std::from_range, symbolic::operands( n ) };

        std::erase( out, k_none );

        return out;
    }

    id_t c_rewriter::rewritten( const id_t e ) {
        const auto& n{ m_from.at( e ) };

        switch ( n.m_kind ) {
            case e_kind::constant: {
                const binary::c_address at{ n.m_value };
                const binary::c_address negated{ 0 - n.m_value };

                if ( n.m_width == arch::k_word && c_emulator::in_scratch( at ) )
                    return address( at );

                if ( n.m_width == arch::k_word && c_emulator::in_scratch( negated ) )
                    return m_to.binary( e_kind::sub, m_to.constant( 0, arch::k_word ), address( negated ) );

                return m_to.constant( n.m_value, n.m_width );
            }
            case e_kind::symbol:
                if ( const auto* const cell{ m_cells.cell_of( n ) } )
                    return m_to.load( address( cell->m_address ), cell->m_size );

                if ( n.m_symbol.starts_with( symbolic::k_unmodeled_prefix ) )
                    m_error = std::format( "a value the model does not have ({})", n.m_symbol );

                return m_to.symbol( n.m_symbol, n.m_width );
            case e_kind::unknown: m_error = "an unknown value"; return m_to.unknown( n.m_width );
            case e_kind::load:
                if ( reads_image( n.m_a ) )
                    m_error = "it also reads constant data of the image";

                break;
            case e_kind::select:
                if ( is_outside( n.m_c ) )
                    return m_to.extract( m_done.at( n.m_b ), n.m_width );

                if ( const auto& read{ read_of( e ) } )
                    return rewritten( *read, n.m_width );

                break;
            default: break;
        }

        auto to{ symbolic::operands( n ) };

        for ( auto& o : to )
            if ( o != k_none )
                o = m_done.at( o );

        return m_to.with_operands( n, to );
    }

    id_t c_rewriter::rewritten( const read_t& read, const std::uint8_t width ) {
        m_read_through.insert( read.m_pointer );

        const auto pointer{ m_done.at( read.m_pointer ) };
        auto       out{ m_to.load( pointer, width ) };

        for ( const auto& s : read.m_stores ) {
            const auto to{ s.m_pointer ? m_done.at( *s.m_pointer ) : address( s.m_address ) };

            out = m_to.select( m_to.compare( e_kind::cmp_eq, pointer, to ), m_done.at( s.m_value ), out );
        }

        return out;
    }

    bool c_rewriter::reads_image( const id_t e ) {
        symbolic::c_walk nodes{ e };

        while ( const auto x{ nodes.next( ) } ) {
            if ( const auto value{ m_from.constant_of( *x ) } )
                for ( const auto& [ begin, size ] : m_from.constant_ranges( ) )
                    if ( *value - begin < size )
                        return true;

            nodes.add_range( needed_for( *x ) );
        }

        return false;
    }

} // namespace devmp::devirt::recovery
