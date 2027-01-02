#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/stack_pointer.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using emulation::c_emulator;
        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        using arch::k_word;

        /// @brief exactly the address @p at
        [[nodiscard]] lowest_place_t place_at( const binary::c_address at ) noexcept {
            return { .m_at = at, .m_in_arguments = at >= c_emulator::k_home };
        }

        /// @brief an address that may be either of the two
        [[nodiscard]] lowest_place_t either( const lowest_place_t& a, const lowest_place_t& b ) noexcept {
            return { .m_at = std::min( a.m_at, b.m_at ), .m_in_arguments = a.m_in_arguments || b.m_in_arguments };
        }

    } // namespace

    bool c_static_machine::is_shared( const binary::c_address at ) const noexcept {
        return m_now.m_shared.has( at ) && !is_in_no_memory( at ) && !is_kept_for( m_now.m_handling, at );
    }

    arch::x64::byte_cell_t c_static_machine::in_whole( const arch::x64::byte_cell_t& cell ) {
        constexpr std::uint64_t k_bits{ 8 };
        constexpr std::uint64_t k_byte{ 0xFF };

        auto e{ m_demanded.in( cell.m_source, k_byte << cell.m_byte * k_bits ) };
        auto at{ std::uint64_t{ cell.m_byte } * k_bits };

        while ( true ) {
            const auto& n{ m_arena.at( e ) };

            if ( n.m_kind == e_kind::extract ) {
                e = n.m_a;
                continue;
            }

            const auto by{ n.m_kind == e_kind::shl || n.m_kind == e_kind::shr ? number( n.m_b ) : std::nullopt };

            if ( !by )
                break;

            e = n.m_a;
            at += n.m_kind == e_kind::shr ? *by : 0 - *by;
        }

        if ( at % k_bits != 0 || at / k_bits >= m_arena.at( e ).m_width )
            return cell;

        return { .m_source = e, .m_byte = static_cast< std::uint8_t >( at / k_bits ) };
    }

    bool c_static_machine::is_saved( const binary::c_address at ) {
        const auto* const cell{ m_now.m_stack.find( at ) };

        if ( cell == nullptr )
            return false;

        if ( is_saved( cell->m_source, m_now.m_saved ) || is_saved( in_whole( *cell ).m_source, m_now.m_saved ) )
            return true;

        // a join may have left the halves of a return address, each as a number of its own
        const auto word{ number_at( at.align_down( k_word ) ) };

        return word && vmprotect::is_return_address( m_image, binary::c_address{ *word } );
    }

    bool c_static_machine::is_saved( const id_t value, const std::set< std::string >& saved ) const {
        const auto& n{ m_arena.at( value ) };

        if ( is_callers( m_arena, value ) || ( n.m_kind == e_kind::symbol && saved.contains( n.m_symbol ) ) )
            return true;

        // a return address inside of the VM, or in the middle of a function
        return n.m_kind == e_kind::constant
            && n.m_width == k_word
            && vmprotect::is_return_address( m_image, binary::c_address{ n.m_value } );
    }

    void c_static_machine::write_shared( const binary::c_address at, const id_t value, const std::uint8_t size ) {
        if ( !is_shared( at )
             || !is_shared( at + ( size - 1U ) )
             || unless_garbage( value ) == k_none
             || is_saved( at ) )
            return;

        // no variable lies behind all the arguments. the VM adds something to rsp here and subtracts it later
        if ( const auto to{ number( value ) };
             to
             && c_emulator::in_stack( binary::c_address{ *to } )
             && binary::c_address{ *to } >= c_emulator::stack_argument_address( c_emulator::k_max_arguments ) )
            return;

        append_change(
            { .m_kind     = model::effect_t::e_kind::store,
              .m_address  = m_arena.constant( at.value( ), k_word ),
              .m_at       = at,
              .m_size     = size,
              .m_in_frame = at < c_emulator::k_stack_arguments,
              .m_value    = value } );
    }

    void c_static_machine::share( const lowest_place_t& place ) {
        if ( place.m_at == binary::c_address{ } ) {
            fail( "it gives away its stack from an address that depends on the input" );
            return;
        }

        const auto before{ m_now.m_shared };

        // an address below the frame is only a base. the index that is added to it is never small
        const auto from{ std::max( place.m_at, frame( ) ).align_down( k_word ) };

        m_now.m_shared = before.with(
            { from < c_emulator::k_stack_arguments ? from : binary::c_address{ }, place.m_in_arguments } );

        if ( m_now.m_shared.m_from != before.m_from )
            write_known(
                m_now.m_shared.m_from,
                before.m_from != binary::c_address{ } ? before.m_from : c_emulator::k_stack_arguments );

        if ( m_now.m_shared.m_arguments != before.m_arguments )
            write_known(
                c_emulator::k_stack_arguments, c_emulator::stack_argument_address( c_emulator::k_max_arguments ) );
    }

    void c_static_machine::write_known( const binary::c_address from, const binary::c_address to ) {
        // an argument that nobody has changed since the caller put it there
        const auto is_there{ [ this ]( const binary::c_address at, const id_t value ) {
            return c_emulator::is_stack_argument( at )
                && value == m_arena.symbol( arch::k_win64.name_of( c_emulator::stack_argument( at ) ), k_word );
        } };

        // a word is written as a whole if it is one value, otherwise in halves, down to single bytes
        std::vector< binary::cell_t > left{ };

        for ( auto at{ from }; at < to; at += k_word )
            left.push_back( { at, k_word } );

        while ( !left.empty( ) ) {
            const auto [ at, size ]{ left.back( ) };

            left.pop_back( );

            auto held{ 0 };
            auto alike{ true };

            const auto* const first{ m_now.m_stack.find( at ) };

            for ( std::uint8_t i{ }; i < size; ++i ) {
                const auto* const cell{ m_now.m_stack.find( at + i ) };

                held += cell != nullptr ? 1 : 0;

                alike = alike && first != nullptr && cell != nullptr && cell->m_source == first->m_source;
            }

            if ( alike ) {
                if ( const auto value{ m_arena.extract( m_now.m_stack.load( m_arena, at, size ), size ) };
                     !is_there( at, value ) )
                    write_shared( at, value, size );
            }
            else if ( held != 0 && size > 1 ) {
                const auto half{ static_cast< std::uint8_t >( size / 2 ) };

                left.push_back( { at + half, half } );
                left.push_back( { at, half } );
            }
        }
    }

    void c_static_machine::raise_shared( const binary::c_address rsp ) {
        m_now.m_stack_pointers.leave( rsp );

        auto& from{ m_now.m_shared.m_from };

        if ( from == binary::c_address{ } || rsp <= from )
            return;

        m_now.m_stack.forget( from, rsp );

        from = std::min( rsp, c_emulator::k_stack_arguments );
    }

    bool c_static_machine::holds_address( const binary::c_address at ) {
        const auto value{ number_at( at ) };

        return value && c_emulator::in_stack( binary::c_address{ *value } );
    }

    std::optional< emulation::taken_frame_t > c_static_machine::taken_here(
        const vmprotect::c_stack_pointers::range_t& taken ) {
        const auto [ from, to ]{ taken };

        // the size of a reserve is made up
        if ( const auto end{ m_now.m_reserve.m_from }; from < end && to > end - model::k_reserved_below )
            return std::nullopt;

        std::optional< std::size_t > base{ };
        emulation::taken_frame_t     out{ .m_at = m_now.m_rip, .m_size = static_cast< std::uint64_t >( to - from ) };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
            const auto value{ r != arch::k_rsp ? number( m_gpr[ r ] ) : std::nullopt };

            if ( !value )
                continue;

            if ( *value == from.value( ) )
                base = r;

            // the VM reads its bytecode through this one, and has gone on since by no more than it read
            if ( *value - ( m_now.m_bytecode.value( ) - k_word ) <= 2UZ * k_word )
                out.m_registers.emplace_back( r, *value );
        }

        if ( !base || out.m_registers.empty( ) )
            return std::nullopt;

        out.m_base = *base;

        return out;
    }

    void c_static_machine::empty_frame( const vmprotect::c_stack_pointers::range_t& taken ) {
        const auto [ from, to ]{ taken };

        if ( !m_keeps_addresses )
            m_taken_frame = taken_here( taken );

        std::set< binary::c_address > addresses{ };

        for ( auto at{ from }; at + k_word <= to; at += k_word )
            if ( holds_address( at ) )
                addresses.insert( at );

        m_forgets_addresses = m_forgets_addresses || ( !m_keeps_addresses && !addresses.empty( ) );

        m_now.m_stack.forget( from, to, [ & ]( const binary::c_address at ) {
            return m_keeps_addresses && addresses.contains( at - ( at - from ) % k_word );
        } );

        if ( const auto early{ m_shares_early.m_from };
             m_now.m_shared.m_from == binary::c_address{ } && early >= taken.first && early < taken.second )
            share( { .m_at = early } );
    }

    void c_static_machine::follow_stack_pointer( const arch::x64::instruction_t& dec ) {
        const auto value_of{ [ this ]( const std::size_t r ) { return number( m_gpr[ r ] ); } };
        const auto word_at{ [ this ]( const binary::c_address at ) { return number_at( at ); } };

        const auto set{ m_now.m_stack_pointers.follow( dec, value_of, word_at ) };
        const auto change{ set ? vmprotect::stack_change( m_image, m_now.m_rip, *set ) : std::nullopt };

        if ( change && change->m_is_taken )
            m_now.m_stack_pointers.take( change->m_memory );
    }

    void c_static_machine::lose_shared( const std::span< const id_t > given ) {
        const auto is_kept{ [ & ]( const binary::c_address at ) {
            // the return address is in no buffer, whatever a register happens to hold
            if ( ( at >= c_emulator::k_entry_rsp && at < c_emulator::k_entry_rsp + k_word )
                 || is_kept_for( m_now.m_handling, at ) )
                return true;

            const auto is_in_word{ [ & ]( const id_t e ) {
                const auto to{ e != k_none ? number( e ) : std::nullopt };

                return to && *to - ( at.value( ) - in_whole( *m_now.m_stack.find( at ) ).m_byte ) < k_word;
            } };

            return is_saved( at )
                && ( m_save_slots.contains( at.align_down( k_word ) ) || std::ranges::none_of( given, is_in_word ) );
        } };

        if ( m_now.m_shared.m_from != binary::c_address{ } )
            m_now.m_stack.forget( m_now.m_shared.m_from, c_emulator::k_stack_arguments, is_kept );

        if ( m_now.m_shared.m_arguments )
            m_now.m_stack.forget( c_emulator::k_stack_arguments, c_emulator::k_stack_end, is_kept );
    }

    std::optional< lowest_place_t > c_static_machine::stack_place_in( const id_t e ) {
        if ( const auto known{ m_stack_places.find( e ) }; known != m_stack_places.end( ) )
            return known->second;

        std::optional< lowest_place_t > out{ };
        symbolic::c_walk                walk{ e };

        const auto found{ [ &out ]( const lowest_place_t& at ) { out = either( out.value_or( at ), at ); } };

        while ( const auto part{ walk.next( ) } ) {
            const auto& n{ m_arena.at( *part ) };

            if ( n.m_kind == e_kind::constant && n.m_width == k_word ) {
                if ( const binary::c_address at{ n.m_value }; c_emulator::in_stack( at ) )
                    found( place_at( at ) );
            }
            else if ( n.m_kind == e_kind::symbol ) {
                if ( const auto known{ m_now.m_pointers.find( n.m_symbol ) }; known != m_now.m_pointers.end( ) )
                    found( known->second );
            }

            walk.add_range( symbolic::operands( n ) );
        }

        m_stack_places.emplace( e, out );

        return out;
    }

    void c_static_machine::set_pointers( const std::map< std::string, lowest_place_t >& pointers ) {
        if ( m_now.m_pointers == pointers )
            return;

        m_now.m_pointers = pointers;
        m_stack_places.clear( );
    }

    std::optional< lowest_place_t > c_static_machine::lowest_place( const id_t e, const state_t& s ) {
        set_pointers( s.m_pointers );

        return lowest_place( e, frame_in( s ) );
    }

    std::optional< lowest_place_t > c_static_machine::lowest_place( const id_t e, const binary::c_address frame ) {
        if ( const auto from{ indexed_from( e ) } )
            return from;

        auto place{ stack_place_in( e ) };

        if ( !place || place->m_at == binary::c_address{ } || !from_the_stack( e ) )
            return place;

        // it may go down from there. how far is not known, but it stays in the frame
        place->m_in_frame = frame != binary::c_address{ } && place->m_at >= frame;
        place->m_at       = place->m_in_frame ? frame : binary::c_address{ };

        return place;
    }

    binary::c_address c_static_machine::frame_in( const state_t& s ) const {
        return frame_at( s, s.m_gpr[ arch::k_rsp ] );
    }

    binary::c_address c_static_machine::frame_at( const context_t& of, const id_t rsp ) const {
        const auto* const at{ section_at( of.m_rip.value( ), 1 ) };

        // inside of the VM rsp is below its own data, so only the pointer it keeps for the function tells
        const auto lowest{ at != nullptr && at->m_protector ? of.m_stack_pointers.frame( )
                                                            : binary::c_address{ number( rsp ).value_or( 0 ) } };

        // reserved memory is below everything else in the frame
        return lowest != binary::c_address{ } && of.m_reserve.m_from != binary::c_address{ }
                 ? std::min( lowest, of.m_reserve.m_from - model::k_reserved_below )
                 : lowest;
    }

    bool c_static_machine::may_be_shared( const id_t address ) const {
        if ( number( address ) )
            return false;

        std::set< std::string > names{ };

        m_arena.collect_symbols( address, names );

        // what the function was given is older than its frame
        return !std::ranges::all_of( names, is_of_entry );
    }

    bool c_static_machine::is_in_frame( const id_t address ) const {
        std::set< std::string > names{ };

        m_arena.collect_symbols( address, names );

        return std::ranges::none_of( names, [ this ]( const auto& name ) {
            return m_now.m_pointers.contains( name );
        } );
    }

    std::optional< lowest_place_t > c_static_machine::indexed_from( const id_t address ) const {
        std::optional< lowest_place_t > out{ };
        std::uint64_t                   further{ };
        std::vector< id_t >             look{ address };

        const auto found{ [ &out ]( const lowest_place_t& at ) { out = either( out.value_or( at ), at ); } };

        while ( !look.empty( ) ) {
            const auto  top{ look.back( ) };
            const auto& n{ m_arena.at( top ) };

            look.pop_back( );

            if ( n.m_kind == e_kind::add ) {
                look.push_back( n.m_a );
                look.push_back( n.m_b );
            }
            else if ( n.m_kind == e_kind::constant ) {
                if ( const binary::c_address at{ n.m_value }; c_emulator::in_stack( at ) )
                    found( place_at( at ) );
                else
                    further += n.m_value;
            }
            else if ( const auto known{ m_now.m_pointers.find( n.m_symbol ) };
                      n.m_kind == e_kind::symbol && known != m_now.m_pointers.end( ) ) {
                if ( known->second.m_in_frame )
                    return known->second;

                if ( known->second.m_at == binary::c_address{ } )
                    return std::nullopt;

                found( known->second );
            }
            // it counts down from an address, or was computed from it in some other way, so there is no limit to it
            else if ( from_the_stack( n.m_kind == e_kind::sub ? n.m_a : top ) ) {
                return std::nullopt;
            }
        }

        if ( out && c_emulator::in_stack( out->m_at + further ) ) {
            const auto at{ place_at( out->m_at + further ) };

            out->m_at           = at.m_at;
            out->m_in_arguments = out->m_in_arguments || at.m_in_arguments;
        }

        return out;
    }

} // namespace devmp::devirt::recovery::blocks
