#include <algorithm>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "devirt/recovery/blocks/vm_entry.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using emulation::c_emulator;
        using model::effect_t;
        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        /// @brief the name of the function that @p call goes to, in the form that emulation::name_of gives
        [[nodiscard]] std::string name_of( const effect_t& call ) {
            return call.m_own ? std::format( "{}{:x}", emulation::k_own_prefix, *call.m_own ) : call.m_import;
        }

    } // namespace

    std::optional< effect_t > c_static_machine::callee( const id_t target ) {
        if ( m_callees == nullptr )
            return std::nullopt;

        const auto back{ plain_word_at( rsp( ) ) };
        const auto returns_to{ number( back ) };

        effect_t out{ .m_kind = effect_t::e_kind::call, .m_rsp = rsp( ) };

        if ( const auto at{ number( target ) } ) {
            const binary::c_address function{ *at };

            if ( const auto* const import{ m_image.import_at( function ) } ) {
                out.m_import = import->m_name;
                out.m_slot   = import->m_slot_rva;

                return out;
            }

            // a jump back to its beginning is a loop and not a call
            const auto is_last{ ends_with_call( back ) && function != m_entry };

            if ( !returns_to && !is_last )
                return std::nullopt;

            if ( !m_callees->is_called(
                     function,
                     { .m_returns_to = returns_to.transform( []( const auto to ) { return binary::c_address{ to }; } ),
                       .m_from       = m_now.m_rip,
                       .m_entry      = m_entry } ) )
                return std::nullopt;

            out.m_own    = m_image.rva_of( function );
            out.m_import = std::format( "{:#x}", *out.m_own );

            return out;
        }

        const auto* const back_to{ returns_to ? section_at( *returns_to, 1 ) : nullptr };

        const auto is_call{ back_to != nullptr ? back_to->m_code : ends_with_call( back ) };

        if ( !is_call || !is_foreign( target, m_now.m_foreign ) )
            return std::nullopt;

        out.m_import = "a function it has a pointer to";
        out.m_target = target;

        return out;
    }

    bool c_static_machine::is_foreign( const id_t e, const std::set< std::string >& foreign ) const {
        symbolic::c_walk walk{ e };

        while ( const auto part{ walk.next( ) } ) {
            const auto& n{ m_arena.at( *part ) };

            const auto is_address{ n.m_kind == e_kind::constant && section_at( n.m_value, 1 ) != nullptr };
            const auto is_of_the_vm{ n.m_kind == e_kind::symbol
                                     && ( m_chosen.contains( n.m_symbol )
                                          || ( model::state_part( n.m_symbol ) && !foreign.contains( n.m_symbol ) ) ) };

            if ( n.m_kind == e_kind::unknown || is_address || is_of_the_vm )
                return false;

            walk.add_range( symbolic::operands( n ) );
        }

        return true;
    }

    bool c_static_machine::ends_with_call( const id_t back ) const {
        return is_own_return_address( m_arena, back ) || ( is_in_step( ) && is_handler_return( m_arena, back ) );
    }

    id_t c_static_machine::unless_garbage( const id_t v ) const {
        const auto& n{ m_arena.at( v ) };

        return n.m_kind == e_kind::unknown || ( n.m_kind == e_kind::symbol && is_garbage( n.m_symbol ) ) ? k_none : v;
    }

    std::vector< id_t > c_static_machine::arguments( const effect_t& call, const binary::c_address end ) {
        constexpr auto k_registers{ arch::c_calling_convention::k_registers };

        const auto rsp{ call.m_rsp };
        const auto own{ call.m_own.transform( [ this ]( const auto f ) { return m_image.address_of( f ); } ) };
        const auto taken{ own ? m_callees->arguments_of( *own ) : std::nullopt };
        const auto unread{ own ? m_callees->unread_by( *own ) : arch::c_register_set{ } };

        std::vector< id_t > out{ };

        for ( std::size_t k{ }; k < k_registers; ++k ) {
            const auto r{ arch::k_win64.register_of( k ) };

            out.push_back( unread.has_gpr( r ) ? k_none : unless_garbage( m_gpr[ r ] ) );
        }

        const auto most{
            taken.value_or( c_emulator::max_passed( rsp, out | std::views::transform( [ & ]( const id_t a ) {
                                                             return a != k_none ? number( a ).value_or( 0 ) : 0;
                                                         } ) | std::ranges::to< std::vector >( ) ) ) };

        for ( auto k{ k_registers }; k < std::min( most, c_emulator::k_max_passed ); ++k ) {
            const auto at{ rsp + arch::k_win64.stack_place( k ) };

            if ( at + k_word > end )
                break;

            auto value{ k_none };

            // only a part of the word may have been written
            for ( auto size{ k_word }; size != 0 && value == k_none; size /= 2 )
                value = read_stack( m_arena, m_now.m_stack, at, size );

            // or its first bytes were not
            if ( value == k_none )
                value = m_now.m_stack.load( m_arena, at, k_word, 0 );

            if ( value == k_none && is_shared( at ) )
                value = load_stack( at, k_word );

            out.push_back( value != k_none && !is_saved( at ) ? unless_garbage( m_demanded.whole( value ) ) : k_none );
        }

        while ( !out.empty( ) && out.back( ) == k_none )
            out.pop_back( );

        return out;
    }

    void c_static_machine::pass_xmms( effect_t& call ) {
        // callers do not pass anything in the upper halves, but a function of the program may read them all the same
        const auto vectors{ call.m_own ? m_callees->vectors_of( m_image.address_of( *call.m_own ) )
                                       : arch::c_register_set{ } };

        for ( std::size_t k{ }; k < call.m_xmms.size( ); ++k ) {
            const auto low{ unless_garbage( read_xmm( static_cast< std::uint8_t >( k ), 0 ).id( ) ) };
            const auto high{ unless_garbage( read_xmm( static_cast< std::uint8_t >( k ), 1 ).id( ) ) };

            if ( low == k_none )
                continue;

            if ( vectors.has_xmm( k )
                 && high != k_none
                 && number( high ) != 0
                 && high != m_arena.symbol( model::xmm_name( k, 1 ), k_word ) )
                fail( std::format( "it passes a vector in xmm{}", k ), high );

            call.m_xmms[ k ] = low;
        }
    }

    bool c_static_machine::is_last( const effect_t& call, const binary::c_address returns_to ) {
        call_site_t site{ call.m_target == k_none ? name_of( call ) : std::string{ }, returns_to };

        const auto never_returns{ m_no_return.m_names.contains( name_of( call ) )
                                  || m_no_return.m_sites.contains( site ) };

        while ( !m_now.m_last_calls.empty( ) && m_now.m_last_calls.back( ).first <= call.m_rsp )
            m_now.m_last_calls.pop_back( );

        m_now.m_last_calls.emplace_back( call.m_rsp, std::move( site ) );

        return never_returns;
    }

    void c_static_machine::give_frame(
        effect_t& call, const binary::c_address frame, const std::span< const caller_t > made_by ) {
        // what an exception runs is given the frame
        auto           given_away{ m_now.m_shared.is_any( ) || !call.m_unwinding.empty( ) };
        lowest_place_t from{ .m_at = frame, .m_in_arguments = call.m_unwinds_arguments };

        auto lowest{ m_now.m_shared.m_from != binary::c_address{ } ? m_now.m_shared.m_from : c_emulator::k_stack_end };

        if ( !call.m_unwinding.empty( ) )
            lowest = std::min( lowest, call.m_frame );

        for ( const auto a : call.m_arguments )
            if ( const auto place{ a != k_none ? stack_place_in( a ) : std::nullopt } ) {
                given_away = true;

                from.m_in_arguments = from.m_in_arguments || place->m_in_arguments;

                lowest = std::min( lowest, place->m_at );
            }

        // one variable is enough to reach all of its frame, since they may be parts of one object. the frame of another
        // function is out of reach: those that are followed here keep saved registers and a return address in between
        for ( const auto& by : made_by.first( made_by.empty( ) ? 0 : made_by.size( ) - 1 ) ) {
            if ( lowest <= by.m_end )
                break;

            from.m_at = by.m_end + k_word;
        }

        if ( !given_away || call.m_rsp >= c_emulator::k_entry_rsp )
            return;

        raise_shared( frame );
        share( from );
        lose_shared(
            std::span{ call.m_arguments }.first(
                std::min( call.m_arguments.size( ), arch::c_calling_convention::k_registers ) ) );
    }

    void c_static_machine::make_call( effect_t call ) {
        const auto at{ call.m_rsp };
        const auto frame{ at + k_word };
        const auto back{ load_stack( at, k_word ) };
        const auto is_end{ is_own_return_address( m_arena, back ) };
        const auto ends_step{ !is_end && ends_with_call( back ) };
        const auto made_by{ is_end ? std::vector< caller_t >{ } : callers( ) };

        // nobody passes anything from outside of its frame. a function that is jumped to finds the arguments of this
        // one, and nothing at the end of a cleanup step
        auto end{ is_end ? c_emulator::k_stack_end : c_emulator::k_entry_rsp };

        if ( !made_by.empty( ) )
            end = made_by.front( ).m_end;
        else if ( ends_step )
            end = frame;

        call.m_arguments = arguments( call, end );

        if ( call.m_slot != binary::c_rva{ } )
            if ( auto why{ vmprotect::why_not_called( call.m_import ) }; !why.empty( ) ) {
                m_refuses_call = true;

                fail( std::move( why ) );
            }

        pass_xmms( call );

        // what a function throws that was jumped to is up to the caller
        if ( !is_end )
            find_unwinding( call, made_by, binary::e_exception::thrown );

        give_frame( call, frame, made_by );

        // the home of its arguments belongs to the called function
        m_now.m_stack.forget( at, frame + arch::k_win64.home_slots( ) * k_word );

        take_results( call, is_end );

        const auto returns_to{ number( back ) };

        call.m_is_end = is_end;

        // calls inside of a handler are not listed, the calls of the function itself lead there
        if ( !is_end && returns_to && m_now.m_handling.empty( ) )
            m_returns.insert( made_by.empty( ) ? binary::c_address{ *returns_to } : made_by.back( ).m_place );

        const auto never_returns{ is_last( call, binary::c_address{ returns_to.value_or( 0 ) } ) };

        append_change( std::move( call ) );

        if ( const auto& made{ m_effects->back( ) }; m_error.empty( ) && !made.m_unwinding.empty( ) ) {
            auto by{ made_by.back( ) };

            by.m_frame = made.m_frame;

            note_handlers( std::vector{ made.m_unwinding }, by );
        }

        if ( never_returns ) {
            m_ended_by = arch::e_trap::no_return;
            return;
        }

        move_rsp( k_word );

        if ( is_end )
            m_returned = true;
        else if ( ends_step )
            leave_step( );
        else if ( returns_to )
            m_next = binary::c_address{ *returns_to };
        else
            fail( "it is not known where a call returns to", back );
    }

    void c_static_machine::take_results( effect_t& call, const bool is_end ) {
        const auto n{ m_calls_made++ };

        call.m_value = m_arena.symbol( std::format( "call{}", n ), k_word );

        for ( std::size_t half{ }; half < call.m_xmm0.size( ); ++half )
            call.m_xmm0[ half ] = m_arena.symbol( model::answer_name( n, half ), k_word );

        if ( call.m_own )
            call.m_kept = m_callees->kept_over( m_image.address_of( *call.m_own ) );

        lose_volatiles( arch::k_win64.volatiles( ) - call.m_kept );

        m_gpr[ arch::k_win64.result( ) ] = call.m_value;

        if ( ( is_end ? m_gives_second : may_give_second( call ) )
             && !call.m_kept.has_gpr( arch::k_win64.second_result( ) ) )
            m_gpr[ arch::k_win64.second_result( ) ] = call.m_second = m_arena.symbol( model::second_name( n ), k_word );

        std::ranges::copy( call.m_xmm0, m_xmm.begin( ) );
    }

    bool c_static_machine::may_give_second( const effect_t& call ) const {
        if ( call.m_target != k_none )
            return m_callees->pointed_to_gives_second( );

        return call.m_own && m_callees->gives_second( m_image.address_of( *call.m_own ) );
    }

    void c_static_machine::call_inside( const binary::c_address function, const arch::x64::c_registers& gpr ) {
        m_gpr = gpr;

        m_now.m_bytecode = { };

        m_jumped = true;

        effect_t call{ .m_kind = effect_t::e_kind::call, .m_rsp = rsp( ) };

        call.m_own    = m_image.rva_of( function );
        call.m_import = std::format( "{:#x}", *call.m_own );

        make_call( std::move( call ) );

        m_now.m_rip = m_next;
    }

    bool c_static_machine::handles_exceptions( const binary::c_rva function ) {
        const auto [ at, is_new ]{ m_handles_exceptions.try_emplace( m_image.address_of( function ), false ) };

        if ( is_new )
            at->second = vmprotect::handling_of( m_image, function ) != vmprotect::e_handling::none;

        return at->second;
    }

    void c_static_machine::detect_fall_through( ) {
        const auto* const s{ section_at( m_next.value( ), 1 ) };

        const auto next{ m_image.rva_of( m_next ) };

        if ( s == nullptr
             || !s->m_code
             || s->m_protector
             || !m_image.is_called_at( *next )
             || m_effects->empty( )
             || m_effects->back( ).m_kind != effect_t::e_kind::call )
            return;

        std::ignore = learn_no_return( rsp( ) );
    }

    bool c_static_machine::is_lost_behind_call( const binary::c_rva to ) const {
        const auto function{ m_image.whole_function_begin( to ) };
        const auto enters_vm{ [ this ]( const binary::c_rva at ) {
            symbolic::c_arena arena{ };
            c_static_machine  trial{ arena, m_image, nullptr, { } };

            return path_to_vm( trial, m_image.address_of( at ) ).has_value( );
        } };

        return !m_effects->empty( )
            && m_effects->back( ).m_kind == effect_t::e_kind::call
            && function
            && *function != to
            && vmprotect::leads_to_vm( m_image, to )
            && enters_vm( *function )
            && !enters_vm( to );
    }

    bool c_static_machine::learn_no_return( const binary::c_address rsp ) {
        const auto made{
            std::ranges::find( m_now.m_last_calls, rsp - k_word, &decltype( m_now.m_last_calls )::value_type::first ) };

        return rsp < c_emulator::k_entry_rsp && made != m_now.m_last_calls.end( ) && learn_no_return( made->second );
    }

    bool c_static_machine::learn_no_return( const emulation::call_site_t& call ) {
        // a pointer may lead to another function in the next run
        if ( call.m_name.empty( ) )
            return false;

        m_learned = call;

        fail( m_learned->m_name + " does not return" );

        return true;
    }

    bool c_static_machine::runs_into_another( const binary::c_address place ) {
        const auto at{ m_image.rva_of( place ) };
        const auto function{ at ? m_image.whole_function_begin( *at ) : std::nullopt };

        return function
            && function != m_image.whole_function_begin( *m_image.rva_of( m_entry ) )
            && vmprotect::leads_to_vm( m_image, *function )
            && !m_now.m_last_calls.empty( )
            && learn_no_return( m_now.m_last_calls.back( ).second );
    }

} // namespace devmp::devirt::recovery::blocks
