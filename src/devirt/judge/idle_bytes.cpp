#include "idle_bytes.hpp"

#include <algorithm>
#include <functional>
#include <ranges>
#include <unordered_set>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/trap.hpp"
#include "binary/bytes.hpp"
#include "devirt/judge/moved_frame.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"

namespace devmp::devirt::judge {

    using arch::k_word;
    using emulation::c_emulator;

    namespace {

        /// @brief whether the call that was followed has returned
        [[nodiscard]] bool has_returned( const c_emulator::partial_t& run ) {
            return run.m_fault.m_trap == arch::e_trap::cut && !run.m_result.m_accesses.empty( );
        }

    } // namespace

    bool c_idle_bytes::contains(
        const known_run_t&                 known,
        const std::size_t                  c,
        const std::optional< std::size_t > argument,
        const binary::c_address            at,
        const std::uint64_t                mask ) {
        const auto& call{ known.m_seen.m_calls[ c ] };

        // only functions of the program can be run
        if ( !m_image.rva_of( call.m_at ) )
            return false;

        const std::scoped_lock lock{ m_mutex };

        auto& answer{ m_answers[ { call.m_at, argument ? *argument : at - call.m_rsp, mask } ] };

        if ( answer.m_idle && answer.m_looked < k_looks ) {
            const c_emulator::given_bytes_t bytes{ .m_register = argument.transform( []( const std::size_t index ) {
                                                      return arch::k_win64.register_of( index );
                                                  } ),
                                                   .m_at       = at,
                                                   .m_mask     = mask };

            ++answer.m_looked;
            answer.m_idle = is_idle( known, c, bytes )
                                .or_else( [ & ] { return is_idle_elsewhere( known, c, bytes ); } )
                                .value_or( false );
        }

        return answer.m_idle;
    }

    bool c_idle_bytes::takes_more( const known_run_t& known, const std::size_t c, const std::size_t count ) {
        const auto& call{ known.m_seen.m_calls[ c ] };
        const auto  gets_frame{ []( const seen_run_t::call_t& made ) {
            return std::ranges::any_of( made.m_arguments, is_frame_address, &seen_value_t::m_value );
        } };

        if ( std::ranges::any_of( known.m_seen.m_calls | std::views::take( c + 1 ), gets_frame ) )
            return false;

        const std::scoped_lock lock{ m_mutex };

        auto& looked{ m_counted[ call.m_at ] };

        if ( looked == k_looks )
            return false;

        ++looked;

        const auto past{ call.m_rsp + arch::k_win64.stack_place( count ) };

        const auto reads_past{ [ & ]( const std::optional< c_emulator::given_bytes_t >& other ) {
            const auto run{ follow( known, c, other ) };

            return std::ranges::any_of( run.m_result.m_accesses, [ past ]( const auto& a ) {
                return !a.m_write && a.m_address >= past && c_emulator::in_stack( a.m_address );
            } );
        } };

        // code that reports an error walks the stack from frame to frame, beginning at rbp, and reads there without
        // taking any argument. an empty frame ends such a walk at once
        constexpr c_emulator::given_bytes_t k_empty_frame{ .m_register = arch::k_rbp,
                                                           .m_mask     = ~std::uint64_t{ },
                                                           .m_value    = c_emulator::k_lowest_frame.value( ) };

        return reads_past( std::nullopt ) && reads_past( k_empty_frame );
    }

    c_emulator::partial_t c_idle_bytes::follow(
        const known_run_t& known, const std::size_t c, const std::optional< c_emulator::given_bytes_t >& other ) {
        m_explorer.set_recording( false );
        m_explorer.follow_own_call( c, other );

        auto run{ recovery::run_with( m_explorer, m_own, m_rva, known.m_input.m_given, k_max_steps_of_one ) };

        m_explorer.follow_own_call( std::nullopt );
        m_explorer.set_recording( true );

        return run;
    }

    std::optional< bool > c_idle_bytes::is_idle(
        const known_run_t& known, const std::size_t c, const c_emulator::given_bytes_t& bytes ) {
        if ( !bytes.m_register )
            if ( const auto read{ reads( known, c, bytes.m_at, bytes.m_mask ) }; !read || !*read )
                return read.transform( std::logical_not{ } );

        return matters( known, c, bytes ).transform( std::logical_not{ } );
    }

    std::optional< bool > c_idle_bytes::is_idle_elsewhere(
        const known_run_t& known, const std::size_t c, const c_emulator::given_bytes_t& bytes ) {
        constexpr std::size_t k_max_asked{ 8 };

        const auto& call{ known.m_seen.m_calls[ c ] };
        std::size_t asked{ };

        for ( const auto& other : m_all ) {
            const auto& calls{ other.m_seen.m_calls };
            const auto  same{ std::ranges::find( calls, call.m_at, &seen_run_t::call_t::m_at ) };

            if ( &other == &known || same == calls.end( ) )
                continue;

            auto there{ bytes };

            if ( !there.m_register )
                there.m_at += same->m_rsp - call.m_rsp;

            const auto index{ static_cast< std::size_t >( same - calls.begin( ) ) };

            if ( const auto answer{ is_idle( other, index, there ) }; answer || ++asked == k_max_asked )
                return answer;
        }

        return std::nullopt;
    }

    std::optional< bool > c_idle_bytes::reads(
        const known_run_t& known, const std::size_t c, const binary::c_address at, const std::uint64_t mask ) {
        const auto run{ follow( known, c, std::nullopt ) };

        if ( !has_returned( run ) )
            return std::nullopt;

        std::unordered_set< binary::c_address > written{ };

        const auto is_asked{ [ & ]( const binary::c_address b ) {
            return b >= at && b < at + k_word && ( mask >> ( 8U * ( b - at ) ) & 0xFFU ) != 0;
        } };

        for ( const auto& a : run.m_result.m_accesses )
            for ( const auto b : binary::bytes_at( a.m_address, a.m_size ) )
                if ( a.m_write )
                    written.insert( b );
                else if ( is_asked( b ) && !written.contains( b ) )
                    return true;

        return false;
    }

    std::optional< c_idle_bytes::done_t > c_idle_bytes::done(
        const known_run_t& known, const std::size_t c, const std::optional< c_emulator::given_bytes_t >& other ) {
        const auto run{ follow( known, c, other ) };

        if ( !has_returned( run ) )
            return std::nullopt;

        const auto& call{ known.m_seen.m_calls[ c ] };
        const auto  frame_end{ call.m_rsp + arch::k_win64.stack_begin( ) };
        done_t      out{ .m_rax = run.m_result.m_rax, .m_xmm0 = run.m_result.m_xmm0 };

        if ( m_own.gives_second( call.m_at ) )
            out.m_second = run.m_result.m_second;

        for ( const auto& made : run.m_result.m_outside | std::views::drop( c ) )
            out.m_calls.emplace_back( made.m_at, made.m_arguments );

        for ( const auto& a : run.m_result.m_accesses ) {
            if ( !a.m_write )
                continue;

            for ( const auto b : binary::bytes_at( a.m_address, a.m_size ) ) {
                if ( b < frame_end && is_frame_address( b.value( ) ) )
                    continue;

                std::uint8_t byte{ };

                if ( !m_explorer.read( b, std::span{ &byte, 1 } ) )
                    return std::nullopt;

                out.m_memory[ b ] = byte;
            }
        }

        return out;
    }

    std::optional< bool > c_idle_bytes::matters(
        const known_run_t& known, const std::size_t c, c_emulator::given_bytes_t bytes ) {
        const auto unchanged{ done( known, c, std::nullopt ) };

        if ( !unchanged )
            return std::nullopt;

        constexpr std::array< std::uint64_t, 4 > k_values{ 0, ~std::uint64_t{ }, 0x5AA5'C33C'0FF0'9669, 1 };

        return std::ranges::any_of( k_values, [ & ]( const std::uint64_t value ) {
            bytes.m_value = value;

            return done( known, c, bytes ) != unchanged;
        } );
    }

} // namespace devmp::devirt::judge
