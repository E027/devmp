#include "varied_inputs.hpp"

#include <cstdint>
#include <optional>
#include <ranges>
#include <utility>
#include <vector>

#include "arch/trap.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/recovery/paths/read_run.hpp"
#include "devirt/recovery/paths/run_end.hpp"
#include "devirt/replay/heads.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        /// @brief runs @p input again on @p explorer and adds what the run reads from the frame after a call. none if
        ///        the effects of the run cannot be determined
        [[nodiscard]] std::optional< calling_input_t > with_frame_reads(
            const emulation::c_program&    image,
            c_emulator&                    explorer,
            const c_emulator::own_calls_t& own,
            const binary::c_rva            rva,
            calling_input_t                input ) {
            symbolic::c_arena arena{ };
            replay::c_heads   heads{ };

            input.m_given.forget_numbered_calls( );

            const auto done{ recovery::run_with( explorer, own, rva, input.m_given, input.m_max_steps ) };

            if ( !done.m_error.empty( ) && recovery::trap_of( done ) == arch::e_trap::none )
                return std::nullopt;

            auto read{ recovery::c_run_reader{ arena, image }.read( done, input.m_given, heads, { }, std::nullopt ) };

            if ( !read.m_error.empty( ) || !read.m_walk.faithful_as_sample( ) )
                return std::nullopt;

            auto run{ recovery::recorded_run( read, done, input.m_given ) };

            recovery::fix_frame_reads( arena, image, run, recovery::e_kept_words::not_left_over );

            input.m_given = std::move( run.m_given );

            return input;
        }

    } // namespace

    bool repair_varied_runs(
        const emulation::c_program&          image,
        c_emulator&                          explorer,
        emulation::c_emulator_pool&          oracles,
        const binary::c_rva                  rva,
        const left_over_shown_t&             shown,
        const std::span< const std::string > differs,
        const differs_on_t&                  differs_on,
        const std::span< known_run_t >       runs ) {
        vmprotect::c_callees           callees{ image };
        const auto                     own{ recovery::own_calls_of( callees ) };
        std::vector< calling_input_t > inputs{ };

        explorer.set_recording( true );

        for ( const auto& [ d, run ] : std::views::zip( differs, runs ) )
            if ( !d.empty( ) ) {
                auto input{ with_frame_reads( image, explorer, own, rva, run.m_input ) };

                if ( !input )
                    return false;

                inputs.push_back( *std::move( input ) );

                // if the first one still differs, this was not the reason, and the others need not be tried
                if ( inputs.size( ) != 1 )
                    continue;

                auto one{ watch_calls( image, oracles, rva, inputs ) };

                if ( one.empty( ) || !differs_on( one ).empty( ) )
                    return false;
            }

        auto made{ watch_calls( image, oracles, rva, inputs ) };

        if ( made.empty( ) || made.size( ) != inputs.size( ) )
            return false;

        emulation::c_emulator_pool there{ image, emulation::side_pool_size( ), emulation::e_call_mode::elsewhere };

        if ( !depends_on_circumstances( image, there, explorer, rva, made, shown ).empty( ) )
            return false;

        auto next{ made.begin( ) };

        for ( const auto& [ d, run ] : std::views::zip( differs, runs ) )
            if ( !d.empty( ) )
                run = std::move( *next++ );

        return true;
    }

} // namespace devmp::devirt::judge
