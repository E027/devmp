#include "moved_image.hpp"

#include <chrono>
#include <optional>
#include <utility>
#include <vector>

#include "devirt/recovery/blocks/vm_entry.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "diagnostics/profile.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"

namespace devmp::devirt::judge {

    namespace {

        struct moved_program_t {
            std::optional< emulation::c_program > m_program{ };
        };

        /// @brief removes the distance the image was moved by from the known bits of @p v
        /// @note a program has no way to know that number. the VM adds it to addresses and leaves it on its stack,
        ///       where a variable nobody has set picks it up
        void leave_out_distance( seen_value_t& v ) {
            constexpr std::uint64_t k_half{ 0xFFFF'FFFF };

            if ( v.m_value == k_moved_by )
                v.m_known = 0;

            // the high half alone is too small a number to recognize
            for ( const auto shift : { 0U, 32U } )
                if ( ( v.m_value >> shift & k_half ) == ( k_moved_by & k_half ) )
                    v.m_known &= ~( k_half << shift );
        }

    } // namespace

    const emulation::c_program* moved( const emulation::c_program& image ) {
        const auto out{ image.facts( ).get< moved_program_t >(
            [ &image ] { return moved_program_t{ image.elsewhere( k_moved_by ) }; } ) };

        return out->m_program ? &*out->m_program : nullptr;
    }

    std::string difference_in_moved_image(
        const emulation::c_program&          image,
        const emulation::c_program&          after,
        const binary::c_rva                  rva,
        const std::span< const known_run_t > known,
        const std::span< const std::size_t > runs,
        const left_over_shown_t&             shown,
        const unsigned                       workers,
        diagnostics::c_journal&              log ) {
        const auto  begun{ std::chrono::steady_clock::now( ) };
        const auto* old_there{ moved( image ) };
        const auto  new_there{ after.elsewhere( k_moved_by ) };

        if ( old_there == nullptr || !new_there || runs.empty( ) )
            return { };

        // 0 if only the computer is another one
        const auto distance{ old_there->base( ) - image.base( ) };
        const auto entries{
            recovery::blocks::moved( known[ runs.front( ) ].m_input.m_given.m_inner_entries, *old_there, distance ) };

        std::vector< calling_input_t > inputs{ };

        for ( const auto i : runs ) {
            auto& input{ inputs.emplace_back( known[ i ].m_input ) };

            input.m_given                 = recovery::moved( std::move( input.m_given ), image, distance );
            input.m_given.m_inner_entries = entries;
            input.m_of                    = i;
        }

        const left_over_shown_t shown_there{ [ &shown ] {
            std::vector< emulation::c_program > out{ };

            for ( const auto& program : shown( ) )
                if ( auto there{ program.elsewhere( k_moved_by ) } )
                    out.push_back( *std::move( there ) );

            return out;
        } };

        emulation::c_emulator      explorer{ *old_there };
        emulation::c_emulator_pool old_code{ *old_there, workers, emulation::e_call_mode::oracle };
        emulation::c_emulator_pool elsewhere{ *old_there, workers, emulation::e_call_mode::elsewhere };
        emulation::c_emulator_pool new_code{ *new_there, workers, emulation::e_call_mode::elsewhere };

        auto seen_there{ watch_calls( *old_there, old_code, rva, inputs ) };

        leave_out_dependent( *old_there, elsewhere, explorer, rva, seen_there, shown ? shown_there : shown );

        const auto kept{ kept_in( known ) };

        for ( auto& run : seen_there ) {
            // a program takes the same path wherever it is loaded, unless it depends on something the VM has left on
            // its stack, such as this distance
            if ( const auto of{ run.m_input.m_of } )
                run.m_seen.m_by_left_over = !goes_alike( known[ *of ].m_seen, run.m_seen );

            run.m_seen.m_kept &= kept;

            if ( distance != 0 )
                for_each_value( run.m_seen, leave_out_distance );
        }

        auto differs{ difference_in_what_is_read(
            *old_there, explorer, *new_there, new_code, rva, seen_there, shown ? shown_there : shown ) };

        log.debug(
            "calls: {} of {} run(s) with the image elsewhere, {:.1f} s", seen_there.size( ), inputs.size( ),
            diagnostics::profile::ms_since( begun ) / 1000.0 );

        return differs.empty( ) ? differs : "with the image elsewhere: " + differs;
    }

} // namespace devmp::devirt::judge
