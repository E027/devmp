#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/pe/frame.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "emulation/emulator.hpp"
#include "emulation/thrown.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using emulation::c_emulator;
        using model::effect_t;
        using symbolic::id_t;
        using symbolic::k_none;

        using arch::k_word;
        constexpr auto k_volatiles{ arch::k_win64.volatiles( ) };

        /// what enter_handler puts on the stack: the registers that calls preserve, and the way out of the handler
        constexpr std::uint64_t k_kept_size{ [] {
            std::uint64_t words{ 1 };

            for ( std::uint8_t r{ }; r < arch::k_gpr_count; ++r )
                words += r != arch::k_rsp && !k_volatiles.has_gpr( r ) ? 1 : 0;

            for ( std::uint8_t r{ }; r < arch::k_xmm_count; ++r )
                words += !k_volatiles.has_xmm( r ) ? 2 : 0;

            return words * k_word;
        }( ) };

        static_assert( k_kept_size == emulation::k_handler_depth );

        /// @brief whether @p step calls a function of the program with something from the frame
        [[nodiscard]] constexpr bool is_direct( const binary::unwinding_t& step ) noexcept {
            return step.m_destructor.m_code != binary::c_rva{ } && !step.m_destructor.is_part( );
        }

        /// @brief whether @p step destroys something, by such a function or in the exception handler itself
        [[nodiscard]] constexpr bool destroys( const binary::unwinding_t& step ) noexcept {
            return step.m_destructor.is_there( ) && !step.m_destructor.is_part( );
        }

        /// @brief whether @p step asks a function of the program first if one of its handlers is meant
        [[nodiscard]] constexpr bool asks_a_filter( const binary::unwinding_t& step ) noexcept {
            return std::ranges::any_of( step.m_catches, []( const binary::catch_t& by ) {
                return by.m_filter != binary::c_rva{ };
            } );
        }

    } // namespace

    void c_static_machine::lose_volatiles( const arch::c_register_set& changed ) {
        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( changed.has_gpr( r ) )
                m_gpr[ r ] = garbage( k_word );

        for ( std::size_t half{ }; half < m_xmm.size( ); ++half )
            if ( changed.has_xmm( half / 2 ) )
                m_xmm[ half ] = garbage( k_word );

        m_now.m_upper.fill( k_none );

        m_flags = any_flags( );
    }

    std::vector< caller_t > c_static_machine::callers( ) {
        const auto top{ number( m_gpr[ arch::k_rsp ] ) };
        const auto place{ top ? number_at( binary::c_address{ *top } ) : std::nullopt };

        if ( !place )
            return { };

        caller_t by{ .m_place = binary::c_address{ *place }, .m_gpr = m_gpr, .m_xmm = m_xmm };

        by.m_gpr[ arch::k_rsp ] = m_arena.constant( *top + k_word, k_word ); // without the return address

        return callers_of( by );
    }

    std::vector< caller_t > c_static_machine::callers_of( caller_t of ) {
        constexpr std::size_t k_max{ 32 };

        for ( std::vector< caller_t > out{ }; out.size( ) < k_max; ) {
            const auto at{ m_image.rva_of( of.m_place ) };
            const auto kept{ at ? binary::pe::frame_t::read( m_image.pe( ), *at ) : std::nullopt };
            const auto base{ kept ? number( of.m_gpr[ kept->m_base.value_or( arch::k_rsp ) ] ) : std::nullopt };

            if ( !kept || !base )
                break;

            of.m_frame = kept->begin( *base );
            of.m_end   = of.m_frame + kept->m_size;

            out.push_back( of );

            const auto back{ plain_word_at( of.m_end ) };

            if ( is_own_return_address( m_arena, back ) || is_handler_return( m_arena, back ) )
                return out;

            const auto place{ number( back ) };

            if ( !place )
                break;

            for ( const auto& [ r, from ] : kept->m_gprs )
                of.m_gpr[ r ] = plain_word_at( of.m_frame + from );

            for ( const auto& [ r, from ] : kept->m_xmms )
                for ( std::size_t half{ }; half < 2; ++half )
                    of.m_xmm[ ( 2UZ * r ) + half ] = plain_word_at( of.m_frame + from + half * k_word );

            of.m_place              = binary::c_address{ *place };
            of.m_gpr[ arch::k_rsp ] = m_arena.constant( of.m_end.value( ) + k_word, k_word );
        }

        return { };
    }

    std::optional< caller_t > c_static_machine::failing( ) {
        caller_t out{ .m_place = m_now.m_rip, .m_gpr = m_before, .m_xmm = m_xmm };

        if ( !m_fault_frames.is_of_the_vm( m_now.m_rip ) )
            return out;

        const auto at{ m_image.rva_of( m_now.m_rip ) };
        const auto kept{ at ? binary::pe::frame_t::read( m_image.pe( ), *at ) : std::nullopt };
        const auto registers{ m_fault_frames.at( m_now.m_rip ) };
        const auto rsp{ number( m_before[ arch::k_rsp ] ) };

        if ( !kept || kept->m_base || !registers || !rsp )
            return std::nullopt;

        const auto from{ kept->begin( *rsp ) };
        const auto place{ number_at( from + registers->m_place ) };

        if ( !place )
            return std::nullopt;

        // the VM keeps the registers of the function that its own unwind data names. the others hold data of the VM
        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( !k_volatiles.has_gpr( r ) )
                out.m_gpr[ r ] = k_none;

        for ( const auto& [ r, where ] : kept->m_gprs )
            out.m_gpr[ r ] = plain_word_at( from + registers->source_of( where ) );

        out.m_place              = binary::c_address{ *place };
        out.m_gpr[ arch::k_rsp ] = plain_word_at( from + registers->m_rsp );

        return out;
    }

    bool c_static_machine::finds_destroyed(
        effect_t& effect, const binary::destructor_t& destructor, const binary::c_address frame ) {
        if ( destructor.m_code == binary::c_rva{ } || destructor.is_part( ) )
            return true;

        const auto at{ frame + destructor.m_offset };

        if ( at + k_word > c_emulator::k_stack_end ) {
            fail( std::format( "an exception destroys something outside of its stack, by {:#x}", destructor.m_code ) );
            return false;
        }

        // an object in the home may reach into the arguments behind it
        const auto from{ destructor.m_given == binary::destructor_t::e_given::object ? c_emulator::k_home
                                                                                     : c_emulator::k_stack_arguments };

        effect.m_unwinds_arguments = effect.m_unwinds_arguments || at >= from;

        return true;
    }

    void c_static_machine::find_unwinding(
        effect_t& effect, const std::span< const caller_t > callers, const binary::e_exception what ) {
        if ( callers.empty( ) && !is_in_step( ) ) {
            if ( m_unwinds )
                fail(
                    std::format(
                        "it is not known which function makes a call that may throw, with the stack at {:#x}",
                        effect.m_rsp ) );

            return;
        }

        // no exception gets out of a cleanup step, so its own unwind data is looked at like that of any other function
        for ( const auto& by : callers.first( callers.size( ) - ( is_in_step( ) ? 0 : 1 ) ) )
            if ( const auto passage{ vmprotect::passage_at( m_image, by.m_place, what ) };
                 !passage || !passage->does_nothing( ) ) {
                fail( std::format( "a part of it, with {:#x}, handles exceptions", by.m_place ) );
                return;
            }

        if ( !m_unwinds || is_in_step( ) )
            return;

        const auto& own{ callers.back( ) };
        const auto  inside{
            m_now.m_handling | std::views::transform( &handling_t::m_try ) | std::ranges::to< std::vector >( ) };

        auto steps{ vmprotect::unwinding_after( m_image, own.m_place, inside, what ) };

        if ( !steps ) {
            fail( std::format( "it is not known what an exception does that is thrown at {:#x}", own.m_place ) );
            return;
        }

        if ( steps->empty( ) )
            return;

        // a handler works on the frame of the function
        const auto frame{ m_now.m_handling.empty( ) ? own.m_frame : m_now.m_handling.front( ).m_frame };
        const auto end{ c_emulator::k_stack_arguments - frame };

        for ( const auto& [ destructor, block, catches, depth ] : *steps ) {
            if ( std::ranges::any_of( catches, [ end ]( const auto& by ) { return by.m_object >= end; } ) ) {
                fail( "it catches an object outside of its stack" );
                return;
            }

            if ( !finds_destroyed( effect, destructor, frame ) )
                return;
        }

        const auto held{ own.m_gpr[ arch::k_rbp ] };
        const auto is{ number( held ) };

        if ( const auto rbp{ frame_register( own ) }; rbp && is && *is != rbp->value( ) ) {
            fail( "rbp is not where its unwind data says", held );
            return;
        }

        effect.m_unwinding = *std::move( steps );
        effect.m_frame     = frame;
    }

    std::optional< binary::c_address > c_static_machine::frame_register( const caller_t& in ) const {
        const auto at{ m_image.rva_of( in.m_place ) };
        const auto in_frame{ at ? vmprotect::frame_register_of( m_image, *at ) : std::nullopt };

        return in_frame ? std::optional{ in.m_frame + *in_frame } : std::nullopt;
    }

    std::optional< caller_t > c_static_machine::find_unwinding_of_failed( effect_t& effect ) {
        // a cleanup step has no handlers of its own
        if ( !m_unwinds_any || is_in_step( ) )
            return std::nullopt;

        const auto from{ failing( ) };
        auto       by{ from ? callers_of( *from ) : std::vector< caller_t >{ } };

        if ( by.empty( ) && from && runs_into_another( from->m_place ) )
            return std::nullopt;

        if ( by.empty( ) ) {
            // this may be the VM reading its bytecode, and that cannot fail. but after a join it may not show any more
            fail( "it is not known where it is when an instruction of it fails", effect.m_address );
            return std::nullopt;
        }

        find_unwinding( effect, by, binary::e_exception::raised );

        if ( effect.m_unwinding.empty( ) )
            return std::nullopt;

        if ( m_now.m_handling.empty( ) )
            m_returns.insert( by.back( ).m_place );

        // a destructor is given an address in the frame, and a filter the frame itself
        if ( std::ranges::any_of( effect.m_unwinding, is_direct )
             || std::ranges::any_of( effect.m_unwinding, asks_a_filter ) )
            share( { .m_at = effect.m_frame, .m_in_arguments = effect.m_unwinds_arguments } );

        auto& own{ by.back( ) };

        own.m_frame = effect.m_frame;

        // the VM drops the ones that its unwind data does not name. the function does not read them after an exception,
        // but its caller expects them unchanged
        for ( std::size_t r{ }; m_fault_frames.is_of_the_vm( m_now.m_rip ) && r < arch::k_gpr_count; ++r )
            if ( own.m_gpr[ r ] == k_none && !k_volatiles.has_gpr( r ) )
                own.m_gpr[ r ] = m_arena.symbol( entry_name( r ), k_word );

        if ( const auto rbp{ frame_register( own ) } )
            own.m_gpr[ arch::k_rbp ] = m_arena.constant( rbp->value( ), k_word );

        return own;
    }

    void c_static_machine::append_access( effect_t effect ) {
        const auto by{ find_unwinding_of_failed( effect ) };
        const auto unwinding{ effect.m_unwinding };

        m_effects->push_back( std::move( effect ) );

        if ( by && m_error.empty( ) )
            note_handlers( unwinding, *by );
    }

    void c_static_machine::raise( const arch::e_trap trap ) {
        // this one ends the program without asking any handler
        if ( effect_t raised{ .m_kind = effect_t::e_kind::raise }; trap != arch::e_trap::fail_fast )
            if ( const auto by{ find_unwinding_of_failed( raised ) } ) {
                const auto unwinding{ raised.m_unwinding };

                m_effects->push_back( std::move( raised ) );

                if ( m_error.empty( ) )
                    note_handlers( unwinding, *by );
            }

        m_ended_by = trap;
    }

    void c_static_machine::note_handlers( const std::span< const binary::unwinding_t > unwinding, const caller_t& by ) {
        const auto before{ state( ) };
        const auto jumped{ m_jumped };
        auto&      effects{ *m_effects };
        const auto out_of{ effects.size( ) - 1 };
        auto       is_changed{ false }; ///< the memory, by a destructor or a filter before

        const auto come_to{ [ & ]( const binary::unwinding_t& step, handling_t what, const binary::c_rva code ) {
            m_gpr = by.m_gpr;
            m_xmm = by.m_xmm;

            m_now.m_upper.fill( k_none );

            for_each_kept( [ this ]( id_t& held ) { held = held != k_none ? held : garbage( k_word ); } );
            unwind_to( step.m_depth );

            what.m_rsp   = rsp( );
            what.m_frame = by.m_frame;

            m_now.m_handling.push_back( std::move( what ) );

            lose_volatiles( k_volatiles );

            if ( is_changed ) {
                m_now.m_memory.clear( );

                if ( m_now.m_shared.is_any( ) )
                    lose_shared( );
            }

            m_now.m_rip = m_image.address_of( code );

            using enum binary::destructor_t::e_given;

            auto&      first{ m_gpr[ arch::k_win64.register_of( 0 ) ] };
            const auto given{ step.m_destructor.m_given };

            if ( !m_now.m_handling.back( ).is_in_function( ) )
                enter_handler( );

            if ( given == frame_register )
                first = m_gpr[ arch::k_rbp ];
            else if ( !m_now.m_handling.back( ).is_in_function( ) )
                m_gpr[ arch::k_win64.register_of( 1 ) ] = m_arena.constant( by.m_frame.value( ), k_word );

            if ( given == one_and_frame )
                first = m_arena.constant( 1, k_word );

            m_caught.push_back( { out_of, state( ) } );

            resume( before, effects );
        } };

        for ( auto left{ unwinding }; !left.empty( ); left = left.subspan( 1 ) ) {
            const auto& step{ left.front( ) };

            // whatever comes after it follows at its end
            if ( step.m_destructor.is_part( ) ) {
                come_to( step, { .m_after = { std::from_range, left.subspan( 1 ) } }, step.m_destructor.m_code );
                break;
            }

            is_changed = is_changed || asks_a_filter( step );

            for ( const auto& handler : step.m_catches )
                come_to( step, { .m_try = step.m_try, .m_by = handler }, handler.m_code );

            is_changed = is_changed || destroys( step );
        }

        m_jumped = jumped;
    }

    void c_static_machine::go_on_in_function( ) {
        constexpr std::uint64_t k_code{ UINT32_MAX };

        if ( m_now.m_handling.empty( ) || !m_now.m_handling.back( ).is_in_function( ) )
            return;

        const auto gives_object{ m_now.m_handling.back( ).m_by.m_gives_object };

        m_now.m_handling.pop_back( );

        const auto given{ m_arena.symbol( std::format( "caught{}", m_loads++ ), k_word ) };

        append_change( { .m_kind = effect_t::e_kind::leave, .m_value = given } );

        m_gpr[ arch::k_win64.result( ) ] =
            gives_object ? given
                         : m_arena.binary( symbolic::e_kind::bit_and, given, m_arena.constant( k_code, k_word ) );
    }

    void c_static_machine::unwind_to( const std::size_t depth ) {
        if ( depth < m_now.m_handling.size( ) ) {
            const auto at{ m_now.m_handling[ depth ].m_rsp };

            take_kept( at );

            m_gpr[ arch::k_rsp ] = m_arena.constant( at.value( ), k_word );

            m_now.m_handling.resize( depth );
        }

        const auto top{ rsp( ) };

        raise_shared( top );

        m_now.m_stack.forget( { }, top );

        // the function itself goes on, and the calls it was in are left
        m_now.m_calls.clear( );

        m_now.m_x87.fill( k_none );
        m_now.m_last_calls.clear( );
        m_now.m_open.clear( );

        m_now.m_bytecode       = { };
        m_now.m_stack_pointers = m_now.m_stack_pointers.of_a_part( );
    }

    void c_static_machine::for_each_kept( const auto& f ) {
        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( r != arch::k_rsp && !k_volatiles.has_gpr( r ) )
                f( m_gpr[ r ] );

        for ( std::size_t half{ }; half < m_xmm.size( ); ++half )
            if ( !k_volatiles.has_xmm( half / 2 ) )
                f( m_xmm[ half ] );
    }

    void c_static_machine::enter_handler( ) {
        const auto put{ [ this ]( const id_t value ) {
            move_rsp( -k_word );

            if ( value != k_none )
                m_now.m_stack.store( rsp( ), value, k_word );
        } };

        for_each_kept( put );

        put( m_arena.symbol( std::string{ k_out_of_handler }, k_word ) );
    }

    bool is_kept_for( const std::span< const handling_t > inside, const binary::c_address at ) noexcept {
        return std::ranges::any_of( inside, [ at ]( const handling_t& in ) {
            return at < in.m_rsp && at + k_kept_size >= in.m_rsp;
        } );
    }

    void c_static_machine::take_kept( binary::c_address rsp ) {
        for_each_kept( [ & ]( id_t& held ) {
            rsp -= k_word;

            held = load_stack( rsp, k_word );
        } );
    }

    void c_static_machine::leave_step( ) {
        const auto step{ m_now.m_handling.back( ) };

        unwind_to( m_now.m_handling.size( ) - 1 );
        lose_volatiles( k_volatiles );

        // the next steps may write there, and the caught object is put there
        if ( m_now.m_shared.is_any( ) )
            lose_shared( );

        append_change( { .m_kind = effect_t::e_kind::leave, .m_unwinding = step.m_after, .m_frame = step.m_frame } );

        note_handlers( step.m_after, { .m_frame = step.m_frame, .m_gpr = m_gpr, .m_xmm = m_xmm } );

        m_ended_by = arch::e_trap::thrown;
    }

    void c_static_machine::leave_handler( ) {
        if ( is_in_step( ) ) {
            leave_step( );
            return;
        }

        const auto returned{ decided( m_gpr[ arch::k_win64.result( ) ] ) };
        const auto value{ m_now.m_handling.empty( ) ? std::nullopt : number( returned ) };
        const auto to{ value ? m_now.m_handling.back( ).m_by.goes_on_at( *value, m_image.address_of( { } ) )
                             : std::nullopt };

        if ( !to || !is_code( *to ) ) {
            fail( "it is not known where it goes on after a handler", returned );
            return;
        }

        unwind_to( m_now.m_handling.size( ) - 1 );
        lose_volatiles( k_volatiles );

        // the thrown object is destroyed there, by a function of the program
        if ( m_now.m_shared.is_any( ) )
            lose_shared( );

        append_change( { .m_kind = effect_t::e_kind::leave } );

        m_next = *to;
    }

} // namespace devmp::devirt::recovery::blocks
