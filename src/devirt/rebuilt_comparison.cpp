#include "rebuilt_comparison.hpp"

#include <algorithm>
#include <format>
#include <optional>
#include <random>
#include <ranges>
#include <set>
#include <thread>
#include <utility>

#include "arch/calling_convention.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/judge/test_calls.hpp"
#include "emulation/emulator_pool.hpp"

namespace devmp::devirt {

    namespace {

        /// for a protected function in protected_calls
        constexpr std::uint64_t k_compare_steps{ 50'000'000 };

        /// for a rebuilt function. the judge gives the protected one as many, and that needs more for the same call
        constexpr std::uint64_t k_rebuilt_steps{ 200'000'000 };

        /// @brief describes a difference between @p run and the known call @p c in memory or registers, empty if there
        ///        is none
        /// @param page the buffer after the run
        /// @param kept registers that the protected function preserves in every call
        [[nodiscard]] std::string left_other(
            const emulation::c_program&        after,
            const emulation::c_emulator&       on,
            const emulation::call_result_t&    run,
            const std::vector< std::uint8_t >& page,
            const judge::known_call_t&         c,
            const arch::c_register_set         kept ) {
            if ( page != c.m_after )
                return " and other memory";
            if ( judge::changed_variables( after, on ) != c.m_changed )
                return " and other variables";
            if ( const auto d{ emulation::difference( run.m_disturbed, c.m_disturbed ) }; !d.empty( ) )
                return "; " + d;
            if ( const auto lost{ kept - run.m_kept }; !lost.empty( ) )
                return std::format( " and other registers changed: {:#x} of {:#x}", lost.bits( ), kept.bits( ) );

            return { };
        }

        /// @brief where the calls return to that @p functions make themselves in their known runs
        [[nodiscard]] std::set< binary::c_address > behind_own_calls( const std::span< const compared_t > functions ) {
            std::set< binary::c_address > out{ };

            for ( const auto& f : functions )
                for ( const auto& run : f.m_runs )
                    for ( const auto& call : run.m_seen.m_calls )
                        if ( call.m_open.empty( ) )
                            out.insert( call.m_returns_to );

            return out;
        }

        /// @brief forgets what functions called inside the VM pass on in calls that return to one of @p places
        void forget_passed_inside( judge::seen_run_t& run, const std::set< binary::c_address >& places ) {
            for ( auto& call : run.m_calls )
                if ( !call.m_open.empty( ) && places.contains( call.m_returns_to ) )
                    for ( auto* const values : { &call.m_arguments, &call.m_xmms } )
                        for ( auto& value : *values )
                            value.m_known = 0;
        }

        /// @brief repeats known runs of protected functions in the rebuilt program
        class c_runs_in_file {
        public:
            /// @param functions all that have new code there
            /// @param moved see rebuilt_t::m_filters
            c_runs_in_file(
                const emulation::c_program&             image,
                const emulation::c_program&             after,
                const std::span< const compared_t >     functions,
                const decltype( rebuilt_t::m_filters )& moved,
                emulation::c_emulator_pool&             emulators )
                : m_image{ image },
                  m_after{ after },
                  m_functions{ functions },
                  m_moved{ moved },
                  m_emulators{ emulators } {}

            /// @brief the first difference between the rebuilt function and the known runs, empty if there is none
            [[nodiscard]] std::string difference( const compared_t& f ) {
                auto out{ difference( m_emulators, f.m_rva, f.m_runs ) };

                if ( !out.empty( ) || f.m_failing.empty( ) )
                    return out;

                // only a recording emulator can count accesses, to let the right one fail
                if ( !m_recorders )
                    m_recorders.emplace(
                        m_after, static_cast< unsigned >( m_emulators.size( ) ),
                        emulation::e_call_mode::record_elsewhere );

                return difference( *m_recorders, f.m_rva, f.m_failing );
            }

        private:
            [[nodiscard]] std::string difference(
                emulation::c_emulator_pool&       on,
                const binary::c_rva               rva,
                std::vector< judge::known_run_t > runs ) const {
                for ( auto& run : runs )
                    for ( auto& asked : run.m_seen.m_asked )
                        if ( const auto to{ m_moved.find( { rva, asked } ) }; to != m_moved.end( ) )
                            asked = to->second;

                if ( judge::difference_in_calls( m_image, m_after, on, rva, runs ).empty( ) )
                    return { };

                // a function called inside the VM may have new code too, which leaves other values in its frame. what
                // it passes on is compared in its own runs
                const auto places{ behind_own_calls( m_functions ) };

                for ( auto& run : runs )
                    forget_passed_inside( run.m_seen, places );

                emulation::c_emulator explorer{ m_image };

                return judge::difference_in_what_is_read( m_image, explorer, m_after, on, rva, runs );
            }

            const emulation::c_program&                 m_image;
            const emulation::c_program&                 m_after;
            std::span< const compared_t >               m_functions{ };
            const decltype( rebuilt_t::m_filters )&     m_moved;
            emulation::c_emulator_pool&                 m_emulators;
            std::optional< emulation::c_emulator_pool > m_recorders{ };
        };

    } // namespace

    std::vector< judge::known_call_t > protected_calls(
        const emulation::c_program& image, emulation::c_emulator& old_code, const vmprotect::vm_function_t& f ) {
        std::vector< judge::known_call_t > out{ };
        std::mt19937_64                    random{ f.m_head_rva.value( ) };

        for ( int i{ }; i < 24; ++i ) {
            judge::known_call_t c{ };
            const auto          bits{ i % 2 == 0 ? std::uint64_t{ 0xFF } : std::uint64_t{ 0xFFFF'FFFF } };

            arch::register_arguments_t< std::uint64_t > registers{ };

            std::ranges::copy( f.m_args | std::views::take( registers.size( ) ), registers.begin( ) );

            c.m_junk = ( std::uint64_t{ f.m_head_rva.value( ) } << 32U ) | static_cast< std::uint32_t >( i + 1 );

            for ( auto& a : registers )
                if ( !emulation::c_emulator::in_scratch( binary::c_address{ a } ) )
                    a = i < 8 ? static_cast< std::uint64_t >( i ) : random( ) & bits;

            c.m_arguments.assign_range( function::arguments_of( registers, c.m_junk ) );
            c.m_page.resize( emulation::c_emulator::k_scratch_size );

            for ( std::size_t b{ }; b + 1 < c.m_page.size( ); ++b )
                c.m_page[ b ] = static_cast< std::uint8_t >( i % 2 == 0 ? random( ) : 1 + random( ) % 255 );

            c.m_after = c.m_page;

            old_code.set_junk( { .m_seed = c.m_junk } );

            const auto a{ old_code.call_partial( f.m_head_rva, c.m_arguments, k_compare_steps, c.m_after ) };

            if ( !a.m_error.empty( ) || a.m_fault.m_kind == emulation::e_fault::step_limit )
                continue; // nothing to compare, the protected function does not return

            c.m_rax     = a.m_result.m_rax;
            c.m_changed = judge::changed_variables( image, old_code );
            c.m_kept    = a.m_result.m_kept;

            c.m_disturbed = a.m_result.m_disturbed;

            out.push_back( std::move( c ) );
        }

        return out;
    }

    std::vector< difference_t > compare(
        const emulation::c_program&             image,
        const emulation::c_program&             after,
        const std::span< const compared_t >     functions,
        const decltype( rebuilt_t::m_filters )& filters,
        const bool                              partial ) {
        struct call_t {
            binary::c_rva              m_rva{ };
            const judge::known_call_t* m_call{ };
            arch::c_register_set       m_kept{ }; ///< registers that the protected function preserves in every call
        };

        std::vector< call_t >       calls{ };
        std::vector< difference_t > out{ };

        for ( const auto& f : functions )
            for ( const auto& c : f.m_calls )
                calls.push_back( { f.m_rva, &c, judge::kept_by( f.m_calls ) } );

        // the calls run in parallel, but the difference reported for a function is always the first one in the list
        emulation::c_emulator_pool emulators{ after, std::max( std::thread::hardware_concurrency( ), 1U ),
                                              emulation::e_call_mode::elsewhere };
        c_runs_in_file             runs{ image, after, functions, filters, emulators };

        for ( const auto& f : functions )
            if ( const auto d{ runs.difference( f ) }; !d.empty( ) )
                out.push_back( { f.m_rva, std::format( "the rebuilt function {:#x} differs: {}", f.m_rva, d ) } );

        std::vector< std::string > different( calls.size( ) );

        emulators.run( calls.size( ), [ & ]( emulation::c_emulator& on, const std::size_t i ) {
            const auto& [ rva, c, kept ]{ calls[ i ] };
            auto page{ c->m_page };

            on.set_junk( { .m_seed = c->m_junk } );

            const auto b{
                on.call_partial( rva, c->m_arguments, k_rebuilt_steps, page, function::patches_of( c->m_variables ) ) };
            const auto returned{ b.m_error.empty( ) && b.m_fault.m_kind != emulation::e_fault::step_limit };
            // if the function never changes rax it returns nothing, and rax holds something of its caller
            const auto answer{ b.m_result.m_rax == c->m_rax || c->m_kept.has_gpr( arch::k_win64.result( ) ) };

            const auto also{ returned && answer ? left_other( after, on, b.m_result, page, *c, kept )
                                                : std::string{ } };

            if ( returned && answer && also.empty( ) )
                return;

            if ( partial && b.m_fault.m_kind == emulation::e_fault::step_limit )
                return; // the code went back to the original body, and that is still running

            different[ i ] = std::format(
                "the rebuilt function {:#x} answers ({:#x}, {:#x}, {:#x}, {:#x}) with {}, the protected one with "
                "{:#x}{}",
                rva, c->m_arguments[ 0 ], c->m_arguments[ 1 ], c->m_arguments[ 2 ], c->m_arguments[ 3 ],
                b.m_error.empty( ) ? std::format( "{:#x}", b.m_result.m_rax ) : b.m_error, c->m_rax, also );
        } );

        for ( auto&& [ call, why ] : std::views::zip( calls, different ) )
            if ( !why.empty( ) && !std::ranges::contains( out, call.m_rva, &difference_t::m_rva ) )
                out.push_back( { call.m_rva, std::move( why ) } );

        return out;
    }

} // namespace devmp::devirt
