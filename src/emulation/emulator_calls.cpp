#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "emulation/answers.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/layout.hpp"

namespace devmp::emulation {

    using namespace layout;

    namespace {

        constexpr std::string_view k_unknown_function{ "a function it has a pointer to" };

        /// @brief set by every answer, even if the function itself would leave them alone
        constexpr auto k_results{ arch::c_register_set::gpr( arch::k_win64.result( ) )
                                  | arch::c_register_set::xmm( 0 ) };

    } // namespace

    std::string name_of( const outside_call_t& call ) {
        if ( call.m_import != nullptr )
            return call.m_import->m_name;

        return call.m_own ? std::format( "{}{:x}", k_own_prefix, *call.m_own ) : std::string{ k_unknown_function };
    }

    call_site_t site_of( const outside_call_t& call ) {
        return { name_of( call ), call.m_returns_to };
    }

    void c_emulator::end_own_calls( const own_calls_t* const calls ) {
        m_own_calls = calls;

        if ( calls == nullptr || std::exchange( m_watches_own, true ) )
            return;

        for ( const auto& [ begin, end ] : calls->m_code )
            m_machine.on_jump_into( begin, end, [ this ]( const auto at, const auto before ) {
                return on_own( at, before );
            } );

        m_machine.on_run_at( k_own_function, [ this ]( const binary::c_address address ) { on_outside( address ); } );
    }

    std::optional< binary::c_address > c_emulator::on_own(
        const binary::c_address address, const std::optional< binary::c_address > before ) {
        if ( m_own_calls == nullptr || m_run.m_followed_from != binary::c_address{ } )
            return std::nullopt;

        const auto word{ m_machine.get< std::uint64_t >( m_machine.address_in( e_register::rsp ) ) };

        if ( !word )
            return std::nullopt;

        const binary::c_address back{ *word };

        // what is run for an exception is taken for called where the exception came out
        const auto& thrown{ m_run.m_thrown };
        const auto  returns_to{ thrown && back == k_step_done ? thrown->place( ) : back };
        const auto  is_tail_call{ returns_to == return_address( m_mode ) };

        // recursive calls are run, because the protected function may make them without getting here
        if ( address == m_run.m_entry
             || std::ranges::contains( m_inner_entries, address, &inner_entry_t::m_function )
             || !m_own_calls->m_is(
                 address, { .m_returns_to = is_tail_call ? std::nullopt : std::optional{ returns_to },
                            .m_from       = before,
                            .m_entry      = m_run.m_entry } ) )
            return std::nullopt;

        if ( m_followed == m_run.m_outside.size( ) ) {
            follow( back );
            return std::nullopt;
        }

        m_run.m_going_to = m_image.rva_of( address );

        return k_own_function;
    }

    void c_emulator::follow( const binary::c_address returns_to ) {
        m_run.m_followed_from = m_machine.address_in( e_register::rsp );

        if ( m_followed_other )
            give( *m_followed_other );

        m_machine.record_now( );

        // k_step_done has a callback of its own, which asks ends_followed( ) as well
        if ( returns_to == k_step_done || !m_come_back.insert( returns_to ).second )
            return;

        m_machine.on_run_at( returns_to, [ this ]( const binary::c_address ) { std::ignore = ends_followed( ); } );
    }

    void c_emulator::give( const given_bytes_t& other ) {
        const auto replaced_in{
            [ & ]( const std::uint64_t word ) { return ( word & ~other.m_mask ) | ( other.m_value & other.m_mask ); } };

        if ( const auto r{ other.m_register } )
            m_machine.set_gpr( *r, replaced_in( m_machine.gpr( *r ) ) );
        else if ( const auto word{ m_machine.get< std::uint64_t >( other.m_at ) } )
            require( m_machine.put( other.m_at, replaced_in( *word ) ), "change a word a function is given" );
    }

    bool c_emulator::ends_followed( ) {
        if ( m_run.m_followed_from == binary::c_address{ }
             || m_machine.address_in( e_register::rsp ) <= m_run.m_followed_from )
            return false;

        m_run.m_left = arch::e_trap::cut;

        m_machine.stop( );

        return true;
    }

    void c_emulator::set_inner_entries( const std::span< const inner_entry_t > entries ) {
        m_inner_entries = entries;

        for ( const auto& entry : entries )
            if ( m_entered_at.insert( entry.m_at ).second )
                m_machine.on_run_at( entry.m_at, [ this ]( const binary::c_address at ) {
                    for ( const auto& e : m_inner_entries )
                        if ( e.m_at == at && m_junk.m_inside )
                            on_inner_entry( e );
                } );
    }

    void c_emulator::set_taken_frames( const std::span< const taken_frame_t > frames ) {
        m_taken_frames = frames;

        for ( const auto& frame : frames )
            if ( m_taken_at.insert( frame.m_at ).second )
                m_machine.on_run_at( frame.m_at, [ this ]( const binary::c_address at ) {
                    for ( const auto& f : m_taken_frames )
                        if ( f.m_at == at && m_junk.m_inside )
                            on_taken_frame( f );
                } );
    }

    bool c_emulator::holds( const std::span< const std::pair< std::size_t, std::uint64_t > > registers ) const {
        return std::ranges::all_of( registers, [ this ]( const auto& known ) {
            return m_machine.gpr( known.first ) == known.second;
        } );
    }

    void c_emulator::on_taken_frame( const taken_frame_t& frame ) {
        if ( !holds( frame.m_registers ) )
            return;

        const auto              junk{ m_junk.with_seed( m_junk.m_seed + ++m_run.m_renewed ) };
        const binary::c_address base{ m_machine.gpr( frame.m_base ) };

        // an argument can make a function ask for more memory than its stack has. the run ends when that is touched
        if ( base < stack_base( ) || base + frame.m_size > k_entry_rsp + stack_moved( ) )
            return;

        for ( std::uint64_t k{ }; k < frame.m_size / arch::k_word; ++k )
            require( m_machine.put( base + k * arch::k_word, junk.number( e_junk::below_frame, k ) ), "write a frame" );
    }

    void c_emulator::on_inner_entry( const inner_entry_t& entry ) {
        if ( !holds( entry.m_registers ) )
            return;

        const auto              junk{ m_junk.with_seed( m_junk.m_seed + ++m_run.m_renewed ) };
        const binary::c_address base{ m_machine.gpr( entry.m_base ) };
        const auto              return_slot{ base + entry.m_return };

        for ( std::size_t k{ }; k < entry.m_words.size( ); ++k )
            require(
                m_machine.put( base + entry.m_words[ k ], junk.number( e_junk::inner_words, k ) ),
                "write what a register held" );

        // words at the bottom keep their distance to the stack pointer, the others to the base. the two differ, because
        // the stack pointer is aligned, so both places are left alone
        std::vector< binary::c_address > held{ };

        for ( const auto down : entry.m_held )
            held.append_range(
                std::array{ base - down, m_machine.address_in( e_register::rsp ) + ( entry.m_depth - down ) } );

        leave_junk_in_home( return_slot, junk );
        leave_junk_below( base, held, junk );

        const auto back{ m_machine.get< std::uint64_t >( return_slot ) };

        if ( !back )
            return;

        auto& saved{ m_run.m_inner_open[ return_slot ] };

        saved.clear( );

        if ( m_junk.m_saved ) {
            // saved_above( ) has to recognize these, and zeroes are everywhere
            auto numbers{ junk };

            numbers.m_zero = false;

            for ( const auto& [ offset, r ] : entry.m_saved )
                if ( const auto was{ m_machine.get< std::uint64_t >( base + offset ) } ) {
                    saved.push_back( { r, *was, numbers.number( e_junk::saved_registers, r ) } );

                    require( m_machine.put( base + offset, saved.back( ).m_junk ), "write what a register held" );
                }
        }

        if ( const binary::c_address to{ *back }; m_returned_at.insert( to ).second )
            m_machine.on_run_at( to, [ this ]( const binary::c_address ) { on_inner_return( ); } );
    }

    std::vector< binary::c_address > c_emulator::saved_above( const binary::c_address rsp ) const {
        constexpr auto k_home_end{ arch::k_win64.stack_begin( ) }; // from a return address

        std::vector< binary::c_address > out{ };

        // a call has them in its own frame, or in the home its caller has made for its arguments
        for ( auto at{ rsp + k_home_end }; const auto& [ return_slot, saved ] : m_run.m_inner_open )
            for ( ; at < return_slot + k_home_end; at += arch::k_word )
                if ( const auto word{ m_machine.get< std::uint64_t >( at ) };
                     word && std::ranges::contains( saved, *word, &saved_register_t::m_junk ) )
                    out.push_back( at );

        return out;
    }

    void c_emulator::on_inner_return( ) {
        const auto open{ m_run.m_inner_open.find( m_machine.address_in( e_register::rsp ) - arch::k_word ) };

        if ( open == m_run.m_inner_open.end( ) )
            return;

        // a call that has preserved the junk gets the real numbers back
        for ( const auto& [ r, was, junk ] : open->second )
            if ( m_machine.gpr( r ) == junk )
                m_machine.set_gpr( r, was );

        m_run.m_inner_open.erase( open );

        write_junk( arch::k_win64.volatiles( ) - k_results, m_junk.with_seed( ~( m_junk.m_seed + m_run.m_renewed ) ) );
    }

    void c_emulator::write_junk( const arch::c_register_set set, const junk_t& junk ) {
        for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
            if ( set.has_gpr( i ) )
                m_machine.set_gpr( i, junk.number( e_junk::gpr, i ) );

        for ( std::size_t i{ }; i < arch::k_xmm_count; ++i )
            if ( set.has_xmm( i ) ) {
                const auto numbers{ junk.xmm( i ) };

                m_machine.set_xmm( i, numbers );

                m_xmm_junk[ i ] = numbers.front( );
            }
    }

    arch::c_register_set c_emulator::unset_xmms( ) const {
        arch::c_register_set out{ };

        // 0 is what a program puts into registers itself
        if ( m_junk.empty( ) || m_junk.m_zero )
            return out;

        for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
            if ( m_machine.xmm( k ).front( ) == m_xmm_junk[ k ] )
                out |= arch::c_register_set::xmm( k );

        return out;
    }

    void c_emulator::leave_junk( const binary::c_address rsp, const arch::c_register_set kept ) {
        if ( m_junk.empty( ) )
            return;

        leave_junk_in_registers( kept );
        leave_junk_in_home( rsp, m_junk.left_by_calls( ) );
    }

    void c_emulator::leave_junk_in_registers( const arch::c_register_set kept ) {
        const auto junk{ m_junk.left_by_calls( ) };

        write_junk( arch::k_win64.volatiles( ) - kept, junk );

        m_machine.set(
            e_register::flags,
            arch::k_user_flags | ( junk.number( e_junk::flags_after_call ) & arch::k_arithmetic_flags ) );
    }

    void c_emulator::leave_junk_in_home( const binary::c_address returns_from, const junk_t& junk ) {
        for ( std::size_t k{ 1 }; k <= arch::k_win64.home_slots( ); ++k )
            require(
                m_machine.put( returns_from + k * arch::k_word, junk.number( e_junk::home, k ) ),
                "write the home of a call's arguments" );
    }

    void c_emulator::leave_junk_below(
        const binary::c_address place, const std::span< const binary::c_address > held, const junk_t& junk ) {
        using below_t = std::array< std::uint64_t, 0x2000 >; // no frame is expected to be larger

        const auto from{ place - sizeof( below_t ) };
        const auto below{ std::make_unique< below_t >( ) };

        for ( std::size_t k{ }; k < below->size( ); ++k )
            ( *below )[ k ] = junk.number( e_junk::below_frame, k );

        for ( const auto at : held )
            if ( const auto word{ m_machine.get< std::uint64_t >( at ) }; word && at >= from && at < place )
                ( *below )[ ( at - from ) / arch::k_word ] = *word;

        require( m_machine.put( from, *below ), "write below what a function was entered with" );
    }

    void c_emulator::on_outside( const binary::c_address address ) {
        if ( !m_image.is_outside( address ) )
            return;

        const auto* const import{ m_image.import_at( address ) };

        if ( m_answers ) {
            answer( *m_answers, import, address );
            return;
        }

        m_called = import != nullptr ? import->m_name : k_unknown_function;

        m_run.m_stopped_at_call = true;

        m_machine.stop( );
    }

    std::size_t c_emulator::max_passed(
        const binary::c_address rsp, const std::span< const std::uint64_t > in_registers ) noexcept {
        auto out{ k_max_passed };

        for ( const auto value : in_registers )
            if ( const auto place{ value - rsp.value( ) };
                 value >= rsp.value( ) && place >= arch::k_win64.stack_begin( ) )
                out = std::min( out, arch::k_win64.argument_at( place ) );

        return out;
    }

    outside_call_t c_emulator::called( const import_t* const import, const binary::c_address address ) const {
        outside_call_t out{ .m_import = import, .m_at = address, .m_rsp = m_machine.address_in( e_register::rsp ) };

        out.m_returns_to = binary::c_address{ m_machine.get< std::uint64_t >( out.m_rsp ).value_or( 0 ) };

        out.m_arguments.assign_range( m_machine.register_arguments( arch::k_win64 ) );

        for ( std::size_t k{ }; k < out.m_xmms.size( ); ++k )
            out.m_xmms[ k ] = m_machine.xmm( k );

        out.m_unset = unset_xmms( );

        auto passed{ max_passed( out.m_rsp, out.m_arguments ) };

        // stack arguments are in the frame of the caller, so they end where that does
        if ( const auto frame_end{ c_caller{ m_machine, m_image.pe( ), out.m_rsp }.return_slot( ) } )
            passed = std::min( passed, arch::k_win64.arguments_up_to( *frame_end - out.m_rsp ) );

        if ( const auto own{ m_run.m_going_to } ) {
            out.m_own = own;
            out.m_at  = m_image.address_of( *own );

            if ( m_own_calls->m_arguments )
                passed = m_own_calls->m_arguments( out.m_at ).value_or( passed );

            if ( m_own_calls->m_vectors )
                out.m_vectors = m_own_calls->m_vectors( out.m_at );

            if ( m_own_calls->m_unread )
                out.m_unread = m_own_calls->m_unread( out.m_at );

            if ( m_own_calls->m_keeps )
                out.m_kept = m_own_calls->m_keeps( out.m_at ) - k_results;
        }

        // whoever makes a tail call passes on its results, so there are as many as the caller itself has
        const auto by{ out.m_returns_to == return_address( m_mode ) ? m_run.m_entry : out.m_at };
        const auto gives_second{ ( m_own_calls != nullptr && m_own_calls->gives_second( by ) )
                                 || std::ranges::contains( m_seconds, m_run.m_outside.size( ) ) };

        if ( gives_second && !out.m_kept.has_gpr( arch::k_win64.second_result( ) ) )
            out.m_second = 0;

        for ( auto k{ arch::c_calling_convention::k_registers }; k < std::min( passed, k_max_passed ); ++k ) {
            const auto word{ m_machine.get< std::uint64_t >( out.m_rsp + arch::k_win64.stack_place( k ) ) };

            if ( !word )
                break;

            out.m_arguments.push_back( *word );
        }

        return out;
    }

    answer_t c_emulator::answer_for(
        const std::span< const answer_t > script, const outside_call_t& call, const std::size_t index ) const {
        if ( index < script.size( ) )
            return script[ index ];

        const auto has_name{ call.m_import != nullptr || call.m_own };
        auto       out{ any_answer( has_name ? name_of( call ) : "", index ) };

        if ( m_rest ) {
            out.m_rax    = *m_rest;
            out.m_second = *m_rest;
        }

        return out;
    }

    void c_emulator::write_answer( const answer_t& does ) {
        for ( const auto& [ place, bytes ] : does.m_writes ) {
            auto at{ place.m_address };

            if ( const auto& given{ place.m_given } ) {
                if ( given->m_call >= m_run.m_outside.size( ) )
                    continue;

                const auto& arguments{ m_run.m_outside[ given->m_call ].m_arguments };

                if ( given->m_argument >= arguments.size( ) )
                    continue;

                at += arguments[ given->m_argument ] - given->m_was;
            }

            // this run may have nothing mapped there, if the place was found in another one. a difference shows later,
            // in what the function does next
            std::ignore = m_machine.patch( at, bytes );
        }
    }

    bool c_emulator::returns( const outside_call_t& call, const std::size_t index ) const {
        return m_no_return == nullptr
            || ( !m_no_return->contains( site_of( call ) ) && index + 1 != m_no_return->m_call );
    }

    void c_emulator::answer(
        const std::span< const answer_t > script, const import_t* const import, const binary::c_address address ) {
        auto       call{ called( import, address ) };
        const auto index{ m_run.m_outside.size( ) };
        const auto does{ answer_for( script, call, index ) };

        m_run.m_going_to.reset( );

        call.m_rax  = does.m_rax;
        call.m_xmm0 = does.m_xmm0;

        if ( call.m_second )
            call.m_second = does.m_second;

        call.m_open.assign_range( m_run.m_inner_open | std::views::keys );
        call.m_saved = saved_above( call.m_rsp );

        if ( const auto& thrown{ m_run.m_thrown }; thrown && !thrown->is_caught( ) )
            call.m_thrown_at = thrown->from( ).rsp( ) - arch::k_word;

        if ( m_watch && index == m_watched ) {
            m_watch( call );

            ++m_watched;
        }

        // a function that never returns may still throw
        const auto throws{ m_throws != nullptr && index == m_throws->m_call && m_own_calls != nullptr };
        const auto goes_on{ throws || returns( call, index ) };

        auto& made{ m_run.m_outside.emplace_back( std::move( call ) ) };

        if ( !goes_on || index + 1 == m_last_call ) {
            m_run.m_left = goes_on ? arch::e_trap::cut : arch::e_trap::no_return;

            m_machine.stop( );

            return;
        }

        leave_junk( made.m_rsp, made.m_kept );

        made.m_flags = m_machine.reg( e_register::flags );

        write_answer( does );

        m_machine.set( e_register::rax, does.m_rax );
        m_machine.set_xmm( 0, does.m_xmm0 );

        if ( made.m_second )
            m_machine.set_gpr( arch::k_win64.second_result( ), does.m_second );

        if ( throws )
            throw_from_call( );
    }

    void c_emulator::throw_from_call( ) {
        // the input was made with nothing having failed before this call
        if ( m_run.m_thrown && m_run.m_raised )
            throw passage_error_t( "a call throws that is made while an exception is handled" );

        m_run.m_raised.reset( );
        m_run.m_thrown =
            std::make_unique< c_passing_exception >( m_machine, m_image.pe( ), m_own_calls->m_passage_of, *m_throws );

        go_on_throwing( );
    }

    void c_emulator::follow_faults( const bool on ) {
        if ( on )
            m_machine.on_fault( [ this ]( const fault_t& fault ) { return raise( fault ); } );
        else
            m_machine.on_fault( { } );
    }

    void c_emulator::set_failing( const outside_access_t* const which ) {
        m_fails = which;

        if ( which == nullptr ) {
            m_machine.fail_at( { } );
            return;
        }

        m_machine.fail_at( [ this, which ]( const access_t& access ) {
            return m_run.m_outside.size( ) == which->m_calls
                && access.m_address == which->m_address
                && access.m_write == which->m_write
                && m_run.m_same++ == which->m_same;
        } );
    }

    bool c_emulator::raise( const fault_t& fault ) {
        // __fastfail ends the program without asking anybody
        if ( fault.m_trap == arch::e_trap::none || fault.m_trap == arch::e_trap::fail_fast )
            return false;

        // exceptions out of a handler are not followed, nor those out of a called function
        if ( m_own_calls == nullptr || m_run.m_thrown || m_run.m_followed_from != binary::c_address{ } )
            return false;

        m_run.m_raised = fault;

        // for an instruction that was not told to fail the first handler is taken
        const auto has_code{ m_fails != nullptr
                             && m_run.m_outside.size( ) == m_fails->m_calls
                             && fault.m_address == m_fails->m_address };

        m_run.m_thrown = std::make_unique< c_passing_exception >(
            m_machine, m_image.pe( ), m_own_calls->m_passage_of,
            throw_t{ .m_handler = has_code ? m_fails->m_handler : 0, .m_code = code_of( fault.m_trap ) },
            c_caller{ m_machine, m_image.pe( ), m_own_calls->m_fault_frame_of( fault.m_rip ) } );

        // code of the system has run by now
        if ( !m_junk.empty( ) )
            leave_junk_in_registers( { } );

        m_run.m_left = pass_through( 0 );

        if ( m_run.m_left != arch::e_trap::none )
            return false;

        m_run.m_handled = true;

        if ( m_run.m_thrown->is_over( ) )
            m_run.m_thrown.reset( );

        // there is no ret at a failing instruction, so what it would do is done here
        const auto rsp{ m_machine.address_in( e_register::rsp ) };

        m_machine.set( e_register::rip, m_machine.get< std::uint64_t >( rsp ).value_or( 0 ) );
        m_machine.set( e_register::rsp, rsp + arch::k_word );

        return true;
    }

    std::vector< c_emulator::caller_t > c_emulator::callers( ) const {
        constexpr std::size_t k_max_callers{ 32 };

        std::vector< caller_t > out{ };

        // what is run for an exception has no caller of its own
        const auto& thrown{ m_run.m_thrown };
        auto        by{ thrown && !thrown->is_caught( )
                            ? thrown->from( )
                            : c_caller{ m_machine, m_image.pe( ), m_machine.address_in( e_register::rsp ) } };

        while ( by.place( ) != return_address( m_mode ) ) {
            const auto place{ by.place( ) };

            if ( out.size( ) == k_max_callers || !by.go_up( ) )
                return { };

            out.push_back( { place, by.rsp( ) - arch::k_word } );
        }

        return out;
    }

    void c_emulator::go_on_throwing( ) {
        if ( !m_run.m_thrown || ends_followed( ) )
            return;

        const auto returned{ m_machine.reg( e_register::rax ) };

        leave_junk( m_machine.address_in( e_register::rsp ) );

        m_run.m_left = pass_through( returned );

        if ( m_run.m_left != arch::e_trap::none )
            m_machine.stop( );

        if ( m_run.m_left != arch::e_trap::none || m_run.m_thrown->is_over( ) )
            m_run.m_thrown.reset( );
    }

    arch::e_trap c_emulator::pass_through( const std::uint64_t returned ) {
        using enum c_passing_exception::e_next;

        auto& passing{ *m_run.m_thrown };

        while ( passing.place( ) != return_address( m_mode ) ) {
            const auto next{ passing.go_on( returned ) };

            m_run.m_asked = passing.asked( );

            if ( next != leaves )
                return next == terminates ? arch::e_trap::fail_fast : arch::e_trap::none;

            passing.leave( );

            on_inner_return( );

            if ( ends_followed( ) )
                return m_run.m_left;
        }

        // the last function on the way may be left by a tail call, then no call of leave( ) has set its registers
        passing.put_registers( );

        return arch::e_trap::thrown;
    }

} // namespace devmp::emulation
