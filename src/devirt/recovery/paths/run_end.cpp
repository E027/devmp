#include "run_end.hpp"

#include <algorithm>
#include <cstdint>
#include <ranges>
#include <set>
#include <span>
#include <utility>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::recovery {

    namespace {

        constexpr std::uint64_t k_aligned{ 16 }; ///< rsp is, but for where a function begins
        using arch::k_word;

        /// @brief the word at @p at as the program itself wrote it last before step @p step, if it wrote it whole
        [[nodiscard]] std::optional< std::uint64_t > written_at(
            const emulation::call_result_t& run, const std::size_t step, const binary::c_address at ) {
            const auto after{ std::ranges::lower_bound( run.m_accesses, step, { }, &emulation::access_t::m_step ) };

            for ( const auto& a : std::ranges::subrange{ run.m_accesses.begin( ), after } | std::views::reverse )
                if ( a.m_write && a.covers( at ) )
                    return a.m_address == at && a.m_size == k_word ? std::optional{ a.m_value } : std::nullopt;

            return std::nullopt;
        }

        /// @brief whether what is on top of the stack at @p rsp, before step @p step, is an address in the image
        [[nodiscard]] bool returns_at(
            const emulation::c_program&     image,
            const emulation::call_result_t& run,
            const std::size_t               step,
            const binary::c_address         rsp ) {
            const auto top{ written_at( run, step, rsp ) };

            return top && image.rva_of( binary::c_address{ *top } ).has_value( );
        }

        /// @brief whether step @p at of @p run came where it is by a return address that a called function, by what it
        ///        was made to write in this run, had changed: the program does not go there
        [[nodiscard]] bool is_led_astray( const emulation::call_result_t& run, const std::size_t at ) {
            if ( at == 0 )
                return false;

            const auto before{ run.m_steps[ at - 1 ] };
            const auto left{ arch::x64::decode( before.code_bytes( ) ) };

            return left
                && left->m_flow == arch::x64::e_control_flow::ret
                && written_at( run, at, binary::c_address{ before.m_gpr[ arch::k_rsp ] } )
                       != run.m_steps[ at ].m_address.value( );
        }

    } // namespace

    arch::e_trap trap_of( const emulation::c_emulator::partial_t& run ) {
        const auto& steps{ run.m_result.m_steps };

        if ( run.m_fault.m_trap == arch::e_trap::none || steps.empty( ) )
            return arch::e_trap::none;

        if ( !is_instruction( run.m_fault.m_trap ) )
            return run.m_fault.m_trap;

        const auto last{ steps[ steps.size( ) - 1 ] };

        return arch::x64::trap_of( last.code_bytes( ) );
    }

    std::size_t few_rounds( const std::vector< emulation::outside_call_t >& calls ) {
        constexpr std::size_t k_rounds{ 4 };

        std::set< std::pair< binary::c_address, binary::c_address > > different{ };

        for ( const auto& c : calls )
            different.emplace( c.m_at, c.m_rsp );

        return std::min( calls.size( ), k_rounds * different.size( ) );
    }

    std::optional< emulation::call_site_t > never_came_back(
        const emulation::c_program& image, const binary::c_rva rva, const emulation::c_emulator::partial_t& run ) {
        const auto& result{ run.m_result };

        // a leaf has no entry in the table; of those only this function is known to begin where it does. the protector
        // adds entries for its own code, which begin anywhere in it, and leaves pieces of it where the bodies of
        // virtual functions were
        const auto begins{ [ & ]( const binary::c_address address ) {
            const auto at{ image.rva_of( address ) };

            const auto* const s{ at ? image.section_at( *at ) : nullptr };

            return at
                && ( *at == rva
                     || ( s != nullptr
                          && vmprotect::has_usual_name( *s )
                          && image.is_called_at( *at )
                          && !vmprotect::leads_to_vm( image, *at ) ) );
        } };

        std::size_t               calls{ };
        emulation::c_steps_cursor steps{ result.m_steps };

        for ( std::size_t k{ }; k < result.m_steps.size( ); ++k ) {
            const auto& s{ steps.at( k ) };

            if ( image.is_outside( s.m_address ) ) {
                ++calls;
                continue;
            }

            const auto rsp{ s.m_gpr[ arch::k_rsp ] };

            if ( calls == 0 || calls > result.m_outside.size( ) || rsp % k_aligned != 0 )
                continue;

            if ( begins( s.m_address )
                 && !returns_at( image, result, k, binary::c_address{ rsp } )
                 && !is_led_astray( result, k ) )
                return emulation::site_of( result.m_outside[ calls - 1 ] );
        }

        if ( run.m_fault.m_kind != emulation::e_fault::unmapped_fetch || result.m_steps.empty( ) )
            return std::nullopt;

        const auto& last{ steps.at( result.m_steps.size( ) - 1 ) };

        // in a function a pointer was given, which only returns
        if ( !image.rva_of( last.m_address ) )
            return std::nullopt;

        const auto              leaves{ arch::x64::decode( last.code_bytes( ) ) };
        const binary::c_address top{ last.m_gpr[ arch::k_rsp ] };

        if ( !leaves || leaves->m_flow != arch::x64::e_control_flow::ret || top.value( ) % k_aligned != 0 )
            return std::nullopt;

        // called, or jumped to as the last thing: a pointer to where nothing is yet
        if ( const auto above{ top + k_word }; above.value( ) == result.m_steps.front( ).m_gpr[ arch::k_rsp ]
                                               || returns_at( image, result, result.m_steps.size( ), above ) )
            return std::nullopt;

        for ( const auto& call : result.m_outside | std::views::reverse )
            if ( call.m_rsp + k_word == top )
                return emulation::site_of( call );

        return std::nullopt;
    }

} // namespace devmp::devirt::recovery
