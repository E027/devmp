#include "compare.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <ranges>
#include <string_view>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "devirt/judge/moved_image.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        constexpr std::uint64_t k_judge_steps{ 200'000'000 };

        /// if every variant refuses an input, the protected function gets the full number of steps only for the first
        /// of such inputs
        constexpr std::size_t   k_refused_full{ 32 };
        constexpr std::uint64_t k_refused_steps{ 10'000'000 };

        /// @brief how long the protected function may run on each input
        struct budgets_t {
            std::vector< std::uint64_t > m_steps{ };   ///< per input, 0 for not at all
            std::size_t                  m_refused{ }; ///< number of inputs that every variant refuses
        };

        /// @brief gives each input the steps that its comparison is worth: all of them if a variant has an answer, none
        ///        if every model has run out of steps
        /// @note if every variant refuses, the run only shows whether an answer is missing there. that is worth
        ///       k_refused_full complete runs and short ones for the rest
        [[nodiscard]] budgets_t budgets_for( const std::span< const prepared_t > prepared, const std::size_t inputs ) {
            budgets_t out{ };

            for ( std::size_t i{ }; i < inputs; ++i ) {
                const auto some{ [ & ]( const auto& is ) {
                    return std::ranges::any_of( prepared, [ & ]( const prepared_t& p ) {
                        return is( p.m_answers[ i ] );
                    } );
                } };

                if ( some( []( const answer_t& a ) { return !a.m_stopped && a.m_value.has_value( ); } ) )
                    out.m_steps.push_back( k_judge_steps );
                else if ( some( []( const answer_t& a ) { return a.m_unasked; } ) )
                    out.m_steps.push_back( k_refused_steps );
                else if ( some( []( const answer_t& a ) { return !a.m_stopped; } ) )
                    out.m_steps.push_back( out.m_refused++ < k_refused_full ? k_judge_steps : k_refused_steps );
                else
                    out.m_steps.push_back( 0 );
            }

            return out;
        }

        [[nodiscard]] real_t protected_answer(
            const trial_t& trial, c_emulator& emulator, const function::input_t& input, const std::uint64_t steps ) {
            auto       call{ function::call_with( trial.m_analysis, input ) };
            const auto variables{ function::variables_of( trial.m_image, trial.m_globals, input.m_globals ) };

            emulator.set_junk( { .m_seed = input.m_junk } );

            auto run{ emulator.call_partial(
                trial.m_rva, call.m_arguments, steps, call.m_page, function::patches_of( variables ) ) };

            return { .m_returned   = run.m_error.empty( ),
                     .m_ran_on     = run.m_fault.m_kind == emulation::e_fault::step_limit,
                     .m_rax        = run.m_result.m_rax,
                     .m_page       = std::move( call.m_page ),
                     .m_changed    = changed_variables( trial.m_image, emulator ),
                     .m_kept       = run.m_result.m_kept,
                     .m_disturbed  = std::move( run.m_result.m_disturbed ),
                     .m_called_out = run.m_fault.m_kind == emulation::e_fault::called_out };
        }

        /// @brief moves the contents of every buffer in @p page by @p by bytes. what would go past the end of its
        ///        buffer is lost
        [[nodiscard]] std::vector< std::uint8_t > shifted( std::vector< std::uint8_t > page, const std::size_t by ) {
            for ( std::size_t at{ }; at < page.size( ); at += c_emulator::k_scratch_stride ) {
                const auto part{
                    std::span{ page }.subspan( at, std::min( c_emulator::k_scratch_size, page.size( ) - at ) ) };

                std::ranges::shift_right( part, static_cast< std::ptrdiff_t >( by ) );
                std::ranges::fill( part.first( by ), std::uint8_t{ } );
            }

            return page;
        }

        /// @brief the value of variable @p g after the call of @p real
        [[nodiscard]] std::uint64_t left_in(
            const emulation::c_program& image, const real_t& real, const model::memory_input_t& g ) {
            auto value{ image.read_number( g.m_address, g.m_size ).value_or( 0 ) };

            for ( const auto& [ address, byte ] : real.m_changed )
                if ( address >= g.m_address && address - g.m_address < g.m_size ) {
                    const auto shift{ 8 * ( address - g.m_address ) };

                    value = ( value & ~( std::uint64_t{ 0xFF } << shift ) ) | std::uint64_t{ byte } << shift;
                }

            return value;
        }

        /// @brief describes how the code or its model differs from the protected function, empty if both agree with it
        /// @param says the bytes of variables that are changed according to the model
        [[nodiscard]] std::string difference(
            const ran_t& mine, const answer_t& model, const real_t& real, const function::data_t& says ) {
            const auto variables{ mine.m_changed == real.m_changed && says == real.m_changed };
            const auto page{ mine.m_page == real.m_page && model.m_page == real.m_page };

            // if the function never changes rax it returns nothing, and rax holds something of its caller
            const auto answer{ real.m_kept.has_gpr( arch::k_win64.result( ) )
                               || ( mine.m_rax == real.m_rax && mine.m_rax == *model.m_value ) };

            // new code leaves everything alone that belongs to its caller
            if ( real.m_returned && mine.m_returned && mine.m_inside && answer && page && variables )
                return emulation::difference( emulation::disturbed_t{ }, real.m_disturbed );

            const auto* const ends{ real.m_called_out ? "calls out" : "faults" };

            return std::format(
                "{}, the protected function {}{}{}", mine.m_returned ? std::format( "{:#x}", mine.m_rax ) : "it faults",
                real.m_returned ? std::format( "{:#x}", real.m_rax ) : ends,
                real.m_returned && !page ? " and other memory" : "",
                real.m_returned && !variables ? " and other variables" : "" );
        }

        /// @brief the arguments in registers
        [[nodiscard]] std::string listed( const function::arguments_t& a ) {
            return std::format( "({:#x}, {:#x}, {:#x}, {:#x})", a[ 0 ], a[ 1 ], a[ 2 ], a[ 3 ] );
        }

        /// @brief judges one variant, input after input
        class c_judged {
        public:
            c_judged( const trial_t& trial, const prepared_t& p, const c_code_runner& runner )
                : m_trial{ trial },
                  m_p{ p },
                  m_runner{ runner } {}

            void look( const function::input_t& input, const answer_t& model, const real_t& real ) {
                if ( model.m_stopped || real.m_ran_on )
                    return; // one of them ran out of steps

                if ( model.m_unasked )
                    unusual( input, real );
                else if ( model.m_faulted || model.m_moved )
                    beside_the_page( input, model, real );
                else if ( !model.m_value )
                    refused( input, real );
                else
                    answered( input, model, real );
            }

            /// @brief runs the code with the memory next to @p edge removed. it has to return wherever the model has an
            ///        answer or was not asked
            void look( const edge_t& edge ) {
                const auto& model{ m_p.m_answers[ edge.m_input ] };

                if ( ( model.m_unasked || ( model.m_value && !model.m_faulted ) )
                     && !m_runner.run( m_p, edge ).m_returned )
                    wrong( m_trial.m_inputs[ edge.m_input ], "touches memory the protected function does not" );
            }

            [[nodiscard]] verdict_t verdict( ) && { return std::move( m_verdict ); }

        private:
            [[nodiscard]] ran_t run( const function::input_t& input ) {
                auto out{ m_runner.run( m_p, input ) };

                m_verdict.m_code_ms += out.m_ms;

                return out;
            }

            void wrong( const function::input_t& input, const std::string_view what ) {
                if ( m_verdict.m_wrong++ == 0 )
                    m_verdict.m_first_wrong =
                        std::format( "{} at {}: {}", m_p.m_variant->m_name, listed( input.m_arguments ), what );
            }

            /// @brief a call that no model was asked about. the code may leave it to the original, or has to do the
            ///        same as the protected function
            void unusual( const function::input_t& input, const real_t& real ) {
                if ( !real.m_returned && !real.m_called_out )
                    return; // the original program would crash too

                const auto mine{ run( input ) };

                if ( mine.m_returned && mine.m_rax == k_marked ) {
                    ++m_verdict.m_handed;
                    return;
                }

                if ( real.m_called_out ) {
                    wrong( input, "the protected function calls out" );
                    return;
                }

                ++m_verdict.m_judged;

                const answer_t same{ .m_value = real.m_rax, .m_page = real.m_page };
                const auto     what{ mine.m_returned ? difference( mine, same, real, real.m_changed )
                                                     : std::string{ "it faults, the protected function returns" } };

                if ( !what.empty( ) )
                    wrong(
                        input,
                        std::format(
                            "{}: {}", describe_pointers( m_trial.m_analysis.m_objects, input.m_points ), what ) );
            }

            /// @brief the model has left its buffers. code that faults cannot leave the call to the original, so this
            ///        is wrong if the protected function returns
            void beside_the_page( const function::input_t& input, const answer_t& model, const real_t& real ) {
                if ( real.m_returned )
                    wrong(
                        input, model.m_faulted ? "reads or writes past the page"
                                               : "the answer depends on the page's address" );
            }

            void refused( const function::input_t& input, const real_t& real ) {
                constexpr std::size_t k_shown{ 8 };

                if ( real.m_returned && m_verdict.m_unknown++ < k_shown )
                    m_verdict.m_unknown_at += " " + listed( input.m_arguments );
            }

            /// @brief the model has an answer and stays inside its buffers, so it is safe to run the code in this
            ///        process
            void answered( const function::input_t& input, const answer_t& model, const real_t& real ) {
                const auto mine{ run( input ) };

                // the code refuses a buffer that reaches into memory which may be inaccessible, and leaves the call to
                // the original
                if ( mine.m_returned && mine.m_rax == k_marked && *model.m_value != k_marked ) {
                    refused( input, real );
                    return;
                }

                const auto says{ function::variables_of( m_trial.m_image, m_trial.m_globals, model.m_globals ) };

                ++m_verdict.m_judged;

                if ( const auto what{ difference( mine, model, real, says ) }; !what.empty( ) )
                    wrong( input, what );
            }

            const trial_t&       m_trial;
            const prepared_t&    m_p;
            const c_code_runner& m_runner;
            verdict_t            m_verdict{ };
        };

        constexpr std::size_t k_alignments{ 16 };

        /// @brief runs the protected function with everything at another address: program, buffers, stack and thread
        ///        block
        class c_moved_trial {
        public:
            c_moved_trial( const trial_t& trial, const emulation::c_program& image, const std::uint64_t distance )
                : m_trial{ trial },
                  m_image{ image },
                  m_emulator{ image, emulation::e_call_mode::elsewhere },
                  m_cells{ trial.m_globals } {
                for ( auto& c : m_cells )
                    c.m_address += distance;
            }

            /// @brief whether it behaves differently from @p real on @p input, with every buffer moved by @p shift
            ///        bytes
            [[nodiscard]] bool differs( const real_t& real, const function::input_t& input, const std::size_t shift ) {
                constexpr std::uint64_t k_max_steps{ 5'000'000 };

                const auto variables{ function::variables_of( m_image, m_cells, input.m_globals ) };
                const auto base{ c_emulator::k_scratch + shift };
                auto       call{ function::call_with( m_trial.m_analysis, input, base ) };

                call.m_page = shifted( call.m_page, shift );

                m_emulator.set_junk( { .m_seed = input.m_junk } );

                const auto run{ m_emulator.call_partial(
                    m_trial.m_rva, call.m_arguments, k_max_steps, call.m_page, function::patches_of( variables ) ) };

                // moving a buffer cuts off its end, so an access behind it fails only because of this test. after a
                // large shift most of the buffer is missing, and no fault means anything
                const auto past_the_page{ emulation::unmapped( run.m_fault )
                                          && c_emulator::in_scratch( run.m_fault.m_address ) };

                if ( run.m_fault.m_kind == emulation::e_fault::step_limit
                     || past_the_page
                     || ( shift >= k_alignments && !run.m_error.empty( ) ) )
                    return false;

                return !run.m_error.empty( )
                    || run.m_result.m_rax != function::moved_to( real.m_rax, base )
                    || call.m_page != shifted( function::moved_to( real.m_page, base ), shift )
                    || !leaves_the_variables( real, base );
            }

        private:
            [[nodiscard]] bool leaves_the_variables( const real_t& real, const binary::c_address base ) const {
                return std::ranges::equal(
                    m_cells, m_trial.m_globals, [ this, &real, base ]( const auto& cell, const auto& g ) {
                        return m_emulator.read( cell.m_address, cell.m_size )
                            == function::moved_to( left_in( m_trial.m_image, real, g ), base );
                    } );
            }

            const trial_t&                       m_trial;
            const emulation::c_program&          m_image;
            c_emulator                           m_emulator;
            std::vector< model::memory_input_t > m_cells; ///< the variables at their addresses in the moved program
        };

    } // namespace

    std::vector< real_t > protected_answers(
        const trial_t&                      trial,
        emulation::c_emulator_pool&         oracles,
        const std::span< const prepared_t > prepared,
        diagnostics::c_journal&             log ) {
        const auto& inputs{ trial.m_inputs };
        const auto  budgets{ budgets_for( prepared, inputs.size( ) ) };
        const auto  runs{ std::views::iota( 0UZ, inputs.size( ) )
                          | std::views::filter( [ & ]( const std::size_t i ) { return budgets.m_steps[ i ] != 0; } )
                          | std::ranges::to< std::vector >( ) };

        // in parallel, because a protected function may take seconds for a long buffer
        std::vector< real_t > reals( inputs.size( ) );
        const auto            begun{ std::chrono::steady_clock::now( ) };

        oracles.run( runs.size( ), [ & ]( c_emulator& on, const std::size_t k ) {
            const auto i{ runs[ k ] };

            reals[ i ] = protected_answer( trial, on, inputs[ i ], budgets.m_steps[ i ] );
        } );

        const auto ran_on{ [ & ]( const std::uint64_t budget ) {
            return std::ranges::count_if( std::views::zip( reals, budgets.m_steps ), [ budget ]( const auto& run ) {
                return std::get< 0 >( run ).m_ran_on && std::get< 1 >( run ) == budget;
            } );
        } };

        log.info(
            "judge: the protected function on {} of {} input(s) in {:.1f} s ({} oracle(s)); {} ran past {} steps; {} "
            "where every form refuses, {} of them past {} steps",
            runs.size( ), inputs.size( ), diagnostics::profile::ms_since( begun ) / 1000.0, oracles.size( ),
            ran_on( k_judge_steps ), k_judge_steps, budgets.m_refused, ran_on( k_refused_steps ), k_refused_steps );

        return reals;
    }

    arch::c_register_set kept_in( const std::span< const real_t > reals ) {
        auto kept{ arch::k_win64.volatiles( ) };
        auto returned{ false };

        for ( const auto& r : reals | std::views::filter( &real_t::m_returned ) ) {
            kept &= r.m_kept;

            returned = true;
        }

        return returned ? kept : arch::c_register_set{ };
    }

    bool leaves_xmm0( const std::span< const real_t > reals ) {
        return std::ranges::any_of( reals, []( const real_t& r ) { return r.m_returned && !r.m_kept.has_xmm( 0 ); } );
    }

    bool depends_on_circumstances( const trial_t& trial, const std::span< const real_t > reals ) {
        constexpr std::size_t k_apart{
            12 }; // one in so many of the made-up inputs is enough. the traced ones are all tried

        const auto* const elsewhere{ moved( trial.m_image ) };

        c_moved_trial there{ trial, elsewhere != nullptr ? *elsewhere : trial.m_image,
                             elsewhere != nullptr ? elsewhere->base( ) - trial.m_image.base( ) : 0 };

        const auto& objects{ trial.m_analysis.m_objects };

        // the shift after which only the first bytes of a buffer are left in its page
        const auto to_page_end{ [ & ]( const std::size_t i ) {
            const auto at{ c_emulator::scratch_offset( objects[ i % objects.size( ) ].m_address ) };

            return c_emulator::k_scratch_size - 1 - at % c_emulator::k_scratch_stride - i / k_apart % k_alignments;
        } };

        for ( std::size_t i{ }; i < reals.size( ); ++i ) {
            const auto& input{ trial.m_inputs[ i ] };

            // a returned pointer to a variable, or half a pointer read as a number, would be mistaken for a number that
            // differs
            if ( !reals[ i ].m_returned
                 || input.into_variables( )
                 || input.overlaps( )
                 || ( i < k_own_inputs && i % k_apart != 0 ) )
                continue;

            // a function may look at the alignment of a pointer, or at its distance to the end of the page
            if ( there.differs( reals[ i ], input, i % k_alignments )
                 || ( !objects.empty( ) && there.differs( reals[ i ], input, to_page_end( i ) ) ) )
                return true;
        }

        return false;
    }

    c_code_runner::c_code_runner( const trial_t& trial, c_live_page page )
        : m_trial{ &trial },
          m_page{ std::move( page ) } {}

    std::expected< c_code_runner, std::string > c_code_runner::make( const trial_t& trial ) {
        auto page{ c_live_page::take( c_emulator::k_scratch ) };

        if ( !page )
            return std::unexpected( page.error( ) );

        return c_code_runner{ trial, std::move( *page ) };
    }

    ran_t c_code_runner::run( const prepared_t& p, const function::input_t& input ) const {
        return run( p, input, std::nullopt );
    }

    ran_t c_code_runner::run( const prepared_t& p, const edge_t& edge ) const {
        constexpr std::int64_t k_page{ c_live_page::k_hole };

        auto input{ m_trial->m_inputs[ edge.m_input ] };

        // the edge has to be at a page boundary, because only whole pages can be made inaccessible
        input.m_shift = static_cast< std::size_t >( ( k_page - edge.m_begin % k_page ) % k_page );

        return run( p, input, edge.m_begin + static_cast< std::int64_t >( input.m_shift ) );
    }

    ran_t c_code_runner::run(
        const prepared_t& p, const function::input_t& input, const std::optional< std::int64_t > without ) const {
        // if a pointer is read as a number, the code has to get the same address as the protected function
        const auto same_place{ input.overlaps( ) };

        if ( same_place && !m_page.has_other( ) )
            return { .m_returned = true,
                     .m_rax      = k_marked }; // k_marked counts as a refusal, so this input is not judged

        const auto& image{ m_trial->m_image };
        const auto& globals{ m_trial->m_globals };
        const auto  placed{ p.m_code.image( ) };
        const auto  page_here{ same_place ? c_emulator::k_scratch : m_page.address( ) + input.m_shift };
        const auto  here{ reinterpret_cast< std::uint64_t >( placed.data( ) ) };
        auto        call{ function::call_with( m_trial->m_analysis, input, page_here, here - image.base( ).value( ) ) };
        auto        variables{ input.m_globals };
        ran_t       out{ .m_page = std::move( call.m_page ) };

        // a pointer to a variable may also reach the bytes next to it, so whole sections are copied
        std::vector< std::uint8_t > kept{ };

        if ( input.into_variables( ) ) {
            kept.assign_range( placed );

            for ( const auto& s : image.sections( ) )
                if ( const auto at{ s.m_rva.value( ) };
                     vmprotect::holds_variables( image, s ) && binary::fits( at, s.m_virtual_size, placed.size( ) ) )
                    std::ranges::copy( image.mapped( ).subspan( at, s.m_virtual_size ), placed.begin( ) + at );
        }

        if ( !placed.empty( ) )
            for ( const auto& [ g, value ] : std::views::zip( globals, variables ) )
                if ( !binary::write_number( placed, g.m_address - image.base( ), value, g.m_size ) )
                    return { }; // counts as a fault

        const auto begun{ std::chrono::steady_clock::now( ) };
        const auto run{ [ & ] {
            const auto rax{ p.m_code.guarded( call.m_arguments ) };

            out.m_returned = rax.has_value( );
            out.m_rax      = function::in_emulator( rax.value_or( 0 ), page_here );

            if ( out.m_rax - here < placed.size( ) )
                out.m_rax = image.base( ).value( ) + ( out.m_rax - here );
        } };

        out.m_inside = same_place ? m_page.with_other( out.m_page, run )
                                  : m_page.with( out.m_page, run, input.m_shift, without );

        function::in_emulator( out.m_page, page_here );

        out.m_ms = diagnostics::profile::ms_since( begun );

        for ( const auto& [ g, value ] : std::views::zip( globals, variables ) )
            value = function::in_emulator(
                binary::read_number( placed, g.m_address - image.base( ), g.m_size ).value_or( value ), page_here );

        out.m_changed = function::variables_of( image, globals, variables );

        std::ranges::copy( kept, placed.begin( ) );

        return out;
    }

    verdict_t judge_variant(
        const trial_t&                  trial,
        const prepared_t&               p,
        const std::span< const real_t > reals,
        const std::span< const edge_t > edges,
        const c_code_runner&            runner ) {
        c_judged judged{ trial, p, runner };

        for ( const auto& [ input, model, real ] : std::views::zip( trial.m_inputs, p.m_answers, reals ) )
            judged.look( input, model, real );

        for ( const auto& e : edges )
            judged.look( e );

        return std::move( judged ).verdict( );
    }

} // namespace devmp::devirt::judge
