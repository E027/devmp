#include "failing.hpp"

#include <algorithm>
#include <cstdint>
#include <map>
#include <tuple>
#include <utility>

#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        /// @brief an access, and the instruction that makes it
        struct made_access_t {
            binary::c_address           m_by{ };
            emulation::outside_access_t m_access{ };
        };

        /// @brief the accesses of a run on @p input to memory that it has got pointers to
        [[nodiscard]] std::vector< made_access_t > accesses_of(
            c_emulator&                    on,
            const c_emulator::own_calls_t& own,
            const binary::c_rva            rva,
            const calling_input_t&         input ) {
            std::vector< std::uint64_t > called_at{ }; ///< the number of steps before each call
            std::vector< std::uint8_t >  scratch{ };

            on.set_recording( true );
            on.set_watch( [ & ]( const emulation::outside_call_t& ) { called_at.push_back( on.steps_run( ) ); } );

            const auto run{ recovery::run_with( on, own, rva, input.m_given, input.m_max_steps, scratch ).m_result };

            on.set_watch( { } );
            on.set_recording( false );

            std::vector< made_access_t >                                                out{ };
            std::map< std::tuple< std::size_t, binary::c_address, bool >, std::size_t > made{ };

            for ( std::size_t i{ }; i < run.m_accesses.size( ); ++i ) {
                const auto& a{ run.m_accesses[ i ] };

                // the emulator reports a wide access in parts, but it fails as a whole
                if ( !c_emulator::in_scratch( a.m_address ) || ( i != 0 && a.continues( run.m_accesses[ i - 1 ] ) ) )
                    continue;

                const auto calls{ static_cast< std::size_t >(
                    std::ranges::upper_bound( called_at, std::uint64_t{ a.m_step } ) - called_at.begin( ) ) };

                out.push_back(
                    { run.m_steps[ a.m_step ].m_address,
                      { .m_calls   = calls,
                        .m_address = a.m_address,
                        .m_write   = a.m_write,
                        .m_same    = made[ { calls, a.m_address, a.m_write } ]++ } } );
            }

            return out;
        }

    } // namespace

    std::vector< run_access_t > accesses_to_fail(
        const emulation::c_program&          program,
        emulation::c_emulator_pool&          recorder,
        const binary::c_rva                  rva,
        const std::span< const known_run_t > runs ) {
        constexpr std::size_t k_of_each{ 2 };

        vmprotect::c_callees callees{ program };
        const auto           own{ recovery::own_calls_of( callees ) };

        std::vector< std::vector< made_access_t > > made( runs.size( ) );

        recorder.run( runs.size( ), [ & ]( c_emulator& on, const std::size_t i ) {
            // a failing access would replace the exception that this run is about
            if ( !runs[ i ].m_input.m_given.m_throws )
                made[ i ] = accesses_of( on, own, rva, runs[ i ].m_input );
        } );

        struct seen_t {
            std::size_t m_times{ };
            std::size_t m_last_in{ };
        };

        std::map< std::pair< binary::c_address, bool >, seen_t > seen{ };
        std::vector< run_access_t >                              out{ };

        for ( std::size_t i{ }; i < made.size( ); ++i )
            for ( const auto& [ by, access ] : made[ i ] ) {
                auto& [ times, last_in ]{ seen[ { by, access.m_write } ] };

                if ( times == k_of_each || ( times != 0 && last_in == i ) )
                    continue;

                ++times;

                last_in = i;

                out.push_back( { i, access } );
            }

        return out;
    }

} // namespace devmp::devirt::judge
