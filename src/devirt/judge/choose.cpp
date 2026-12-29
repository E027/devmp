#include "choose.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <optional>
#include <ranges>
#include <span>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/pe/object.hpp"
#include "devirt/codegen/compile.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/clobbers.hpp"
#include "devirt/judge/compare.hpp"
#include "devirt/judge/live_code.hpp"
#include "devirt/judge/results.hpp"
#include "devirt/judge/touched.hpp"
#include "devirt/judge/variants.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/callers.hpp"
#include "diagnostics/profile.hpp"

namespace devmp::devirt::judge {

    namespace {

        /// @brief the code of an analyzed function, and what a function calling it needs to know
        struct built_code_t {
            chosen_code_t        m_native{ };
            write_t              m_ir{ };
            arch::c_register_set m_kept{ };
        };

        /// @brief the registers of @p kept that the code of @p p changes. LLVM has saved the ones @p how names, so they
        ///        do not count
        [[nodiscard]] arch::c_register_set broken_in(
            const prepared_t& p, const codegen::calling_t& how, const arch::c_register_set kept ) {
            const auto changed{ clobbered( std::span{ p.m_block.m_bytes }.first( p.m_block.m_code_size ) ) };

            return ( kept & changed ) - how.m_preserved.registers( );
        }

        /// @brief the parts of @p image that no run changes: headers and constant data
        [[nodiscard]] std::vector< codegen::c_constant_t > unchanged_in( const emulation::c_program& image ) {
            auto out{ constants_of( image ) };

            out.push_back( { image.base( ), { std::from_range, image.headers( ) } } );

            return out;
        }

        /// @brief makes the code of one function. every step uses the results of the ones before it
        class c_builder {
        public:
            c_builder(
                const emulation::c_program& image,
                emulation::c_emulator_pool& oracles,
                const binary::c_rva         rva,
                const function::analysis_t& e,
                std::string                 name,
                diagnostics::c_journal&     log )
                : m_trial{ image, rva, e, function::globals_of( e ) },
                  m_oracles{ oracles },
                  m_name{ std::move( name ) },
                  m_constants{ unchanged_in( image ) },
                  m_log{ log } {}

            /// @param nulls per object the code for calls in which its pointer is null. none if the function does not
            ///        return then
            /// @param taken the number of arguments it is called with
            /// @param lifted see variants_of
            [[nodiscard]] std::expected< built_code_t, std::string > build(
                const std::span< const null_code_t* const > nulls,
                const std::size_t                           taken,
                recovery::blocks::lifted_function_t* const  lifted ) {
                const auto traced{ function::traced_inputs( m_trial.m_analysis ).size( ) };

                m_trial.m_inputs =
                    judged_inputs( m_trial.m_image, m_trial.m_rva, m_trial.m_analysis, m_trial.m_globals );

                // traced inputs come first, because only their edges are used
                auto calls{ m_trial.m_inputs
                            | std::views::drop( k_own_inputs )
                            | std::views::take( traced )
                            | std::ranges::to< std::vector >( ) };

                calls.append_range( m_trial.m_inputs | std::views::take( k_own_inputs ) );

                const auto touched{ touched_by( m_trial.m_image, m_trial.m_rva, m_trial.m_analysis, calls, traced ) };

                auto variants{ variants_of(
                    m_trial.m_image, m_trial.m_analysis, m_name, nulls, always_touched( m_trial.m_analysis, touched ),
                    taken, lifted, m_log ) };

                if ( !variants )
                    return std::unexpected( std::move( variants.error( ) ) );

                m_variants = std::move( *variants );

                for ( auto edge : edges_of( touched ) )
                    if ( edge.m_input < traced ) {
                        edge.m_input += k_own_inputs;
                        m_edges.push_back( edge );
                    }

                // all variants before any protected run: their answers decide how long the protected function has to
                // run
                for ( const auto& variant : m_variants.m_variants )
                    prepare( variant );

                m_reals = protected_answers( m_trial, m_oracles, m_prepared, m_log );
                m_kept  = kept_in( m_reals );

                for ( const auto* const n : nulls )
                    if ( n != nullptr && n->m_ir )
                        m_kept &= n->m_kept;

                m_log.debug(
                    "judge: the protected function keeps registers {:#x} of {:#x}", m_kept.bits( ),
                    arch::k_win64.volatiles( ).bits( ) );

                return keep_promises( )
                    .and_then( [ this ] { return judge( ); } )
                    .transform( [ this ]( const best_t& b ) { return result( b ); } );
            }

        private:
            using compiled_t = std::pair< binary::pe::object::block_t, c_live_code >;

            /// @brief the chosen variant
            struct best_t {
                prepared_t* m_code{ };
                verdict_t   m_verdict{ };
                std::size_t m_entry{ };
            };

            [[nodiscard]] std::expected< compiled_t, std::string > compiled(
                const variant_t& variant, const codegen::calling_t& as ) const {
                const auto object{ variant.m_ir( as ).and_then(
                    []( symbolic::llvm::c_module&& ir ) { return codegen::compile( std::move( ir ) ); } ) };

                if ( !object )
                    return std::unexpected( object.error( ) );

                auto block{ binary::pe::object::lay_out( *object, arch::x64::k_int3, codegen::k_elsewhere ) };

                if ( !block )
                    return std::unexpected( block.error( ) );

                const auto& image{ m_trial.m_image };
                auto        code{
                    c_live_code::place( *block, m_name, { m_constants, image.base( ), image.size( ), k_marked } ) };

                if ( !code )
                    return std::unexpected( code.error( ) );

                return compiled_t{ std::move( *block ), std::move( *code ) };
            }

            /// @brief compiles @p variant and asks its model about every input. a variant that does not compile is left
            ///        out
            void prepare( const variant_t& variant ) {
                const auto begun{ std::chrono::steady_clock::now( ) };
                auto       made{ compiled( variant, m_variants.m_calling ) };
                const auto compile_ms{ diagnostics::profile::ms_since( begun ) };

                if ( !made ) {
                    m_log.debug( "judge, {}: no code: {}", variant.m_name, made.error( ) );
                    m_why += std::format( "{}: {}; ", variant.m_name, made.error( ) );

                    return;
                }

                const auto              asked{ std::chrono::steady_clock::now( ) };
                std::vector< answer_t > answers{ };

                answers.reserve( m_trial.m_inputs.size( ) );

                for ( const auto& input : m_trial.m_inputs )
                    answers.push_back( input.usual( ) ? variant.m_answer( input ) : answer_t{ .m_unasked = true } );

                m_prepared.push_back(
                    { &variant, std::move( made->first ), std::move( made->second ), compile_ms,
                      diagnostics::profile::ms_since( asked ), std::move( answers ) } );
            }

            /// @brief makes every variant return the same results and preserve the same registers as the protected
            ///        function. an error if this kind of code cannot do that
            [[nodiscard]] std::expected< void, std::string > keep_promises( ) {
                auto as{ m_variants.m_calling };

                as.m_returns = !m_kept.has_gpr( arch::k_win64.result( ) );

                if ( vmprotect::c_callees{ m_trial.m_image }.gives_second(
                         m_trial.m_image.address_of( m_trial.m_rva ) ) )
                    return std::unexpected( "it returns a second value besides rax" );

                if ( leaves_xmm0( m_reals ) ) {
                    // the code only returns rax, so no caller may use xmm0
                    const auto taken{ as.m_returns
                                          ? vmprotect::c_callers{ m_trial.m_image }.result_taken( m_trial.m_rva )
                                          : vmprotect::e_result::floating_point };

                    if ( taken == vmprotect::e_result::floating_point )
                        return std::unexpected( "it returns a floating-point value" );

                    if ( taken == vmprotect::e_result::unknown )
                        return std::unexpected(
                            "it may return a floating-point value: it changes xmm0, and no caller found reads rax" );
                }

                if ( auto why{ result_besides_xmm0( m_trial.m_image, m_trial.m_rva, m_kept ) }; !why.empty( ) )
                    return std::unexpected( std::move( why ) );

                if ( depends_on_circumstances( m_trial, m_reals ) )
                    return std::unexpected(
                        "its answer depends on where the program or its stack is, or on the thread or the processor" );

                for ( auto& p : m_prepared )
                    if ( auto kept{ keep_registers( p, as ) }; !kept )
                        return kept;

                return { };
            }

            /// @brief compiles @p p again until it changes no register that the protected function preserves. every
            ///        round adds the groups of registers that are still changed
            [[nodiscard]] std::expected< void, std::string > keep_registers(
                prepared_t& p, codegen::calling_t how ) const {
                for ( auto first{ !how.m_returns }; first || !broken_in( p, how, m_kept ).empty( ); first = false ) {
                    const auto wrong{ first ? arch::c_register_set{ } : broken_in( p, how, m_kept ) };

                    how.m_preserved.add( wrong );

                    auto made{ compiled( *p.m_variant, how ) };

                    if ( !made )
                        return std::unexpected( made.error( ) );

                    std::tie( p.m_block, p.m_code ) = std::move( *made );

                    m_log.debug(
                        "judge, {}: compiled again, to keep registers {:#x} of {:#x}", p.m_variant->m_name,
                        wrong.bits( ), m_kept.bits( ) );
                }

                return { };
            }

            /// @brief the variant with the fewest unknown answers among those without a wrong one, and the shortest of
            ///        these
            [[nodiscard]] std::expected< best_t, std::string > judge( ) {
                const auto runner{ c_code_runner::make( m_trial ) };

                if ( !runner )
                    return std::unexpected( runner.error( ) );

                std::optional< best_t > best{ };
                const auto              rank{ []( const best_t& b ) {
                    return std::pair{ b.m_verdict.m_unknown, b.m_code->m_block.m_bytes.size( ) };
                } };

                for ( auto& p : m_prepared ) {
                    best_t judged{ &p, judge_variant( m_trial, p, m_reals, m_edges, *runner ) };

                    if ( accept( judged ) && ( !best || rank( judged ) < rank( *best ) ) )
                        best = std::move( judged );
                }

                if ( !best )
                    return std::unexpected( m_why.empty( ) ? "no code" : m_why.substr( 0, m_why.size( ) - 2 ) );

                const auto entry{ best->m_code->m_block.entry( m_name ) };

                if ( !entry )
                    return std::unexpected( "the object has no " + m_name );

                best->m_entry = *entry;

                return *std::move( best );
            }

            /// @brief logs the verdict and returns whether the variant has correct answers and no wrong one
            [[nodiscard]] bool accept( const best_t& judged ) {
                const auto& [ p, v, entry ]{ judged };
                const auto& name{ p->m_variant->m_name };

                m_log.info(
                    "judge, {}: compiled in {:.1f} s; the model answered in {:.1f} s, the code in {:.3f} s; {} judged, "
                    "{} unknown, {} handed over, {} wrong",
                    name, p->m_compile_ms / 1000.0, p->m_model_ms / 1000.0, v.m_code_ms / 1000.0, v.m_judged,
                    v.m_unknown, v.m_handed, v.m_wrong );

                if ( v.m_unknown != 0 )
                    m_log.debug( "judge, {}: not known, the first ones:{}", name, v.m_unknown_at );

                if ( v.m_wrong != 0 ) {
                    m_log.debug( "judge, {}: the first wrong: {}", name, v.m_first_wrong );
                    m_why += v.m_first_wrong + "; ";
                }
                else if ( v.m_judged == 0 ) {
                    m_why += std::format( "{}: answers nowhere; ", name );
                }

                return v.m_wrong == 0 && v.m_judged != 0;
            }

            [[nodiscard]] built_code_t result( const best_t& best ) {
                auto&         block{ best.m_code->m_block };
                chosen_code_t out{ .m_judged    = best.m_verdict.m_judged,
                                   .m_unknown   = best.m_verdict.m_unknown,
                                   .m_calls_out = std::ranges::contains( m_reals, true, &real_t::m_called_out ) };

                out.m_replacement.m_rva        = m_trial.m_rva;
                out.m_replacement.m_entry      = best.m_entry;
                out.m_replacement.m_can_refuse = !block.references_to( codegen::k_fallback ).empty( );
                out.m_replacement.m_code       = std::move( block );

                for ( auto&& [ input, real ] : std::views::zip( m_trial.m_inputs, m_reals ) )
                    if ( real.m_returned && !real.m_ran_on ) {
                        auto call{ function::call_with( m_trial.m_analysis, input ) };

                        out.m_calls.push_back(
                            { { std::from_range, call.m_arguments },
                              std::move( call.m_page ),
                              real.m_rax,
                              std::move( real.m_page ),
                              function::variables_of( m_trial.m_image, m_trial.m_globals, input.m_globals ),
                              std::move( real.m_changed ),
                              input.m_junk,
                              real.m_kept,
                              std::move( real.m_disturbed ) } );
                    }

                return { std::move( out ), best.m_code->m_variant->m_ir, m_kept };
            }

            trial_t                              m_trial;
            emulation::c_emulator_pool&          m_oracles;
            std::string                          m_name{ };
            std::vector< codegen::c_constant_t > m_constants{ };
            diagnostics::c_journal&              m_log;
            variants_t                           m_variants{ };
            std::vector< prepared_t >            m_prepared{ };
            std::vector< real_t >                m_reals{ };
            std::vector< edge_t >                m_edges{ };
            arch::c_register_set                 m_kept{ };
            std::string                          m_why{ }; ///< the reason for every variant that was left out
        };

        /// @brief the number of arguments of the function, with those that are only used if a pointer is null
        [[nodiscard]] std::size_t argument_count( const function::analysis_t& e ) {
            const auto of_one{ []( const function::analysis_t& s ) {
                return calling_of( s ).value_or( codegen::calling_t{ } ).m_arguments.size( );
            } };
            auto       out{ of_one( e ) };

            for ( const auto& c : e.m_null_cases )
                if ( c.m_analysis )
                    out = std::max( out, of_one( *c.m_analysis ) );

            return out;
        }

    } // namespace

    std::expected< chosen_code_t, std::string > choose_code(
        const emulation::c_program&                image,
        emulation::c_emulator_pool&                oracles,
        const binary::c_rva                        rva,
        const function::analysis_t&                e,
        recovery::blocks::lifted_function_t* const lifted,
        diagnostics::c_journal&                    log ) {
        const auto                  taken{ argument_count( e ) };
        const auto                  name{ std::format( "sub_{:x}", rva ) };
        std::vector< null_code_t >  codes( e.m_null_cases.size( ) );
        std::vector< known_call_t > calls{ };

        // analysis 0 is @p e itself, the null cases follow. an analysis of a null case can have null cases of its own
        const auto nulls_of{ [ & ]( const std::size_t of, const function::analysis_t& s ) {
            std::vector< const null_code_t* > out( s.m_objects.size( ) );

            for ( const auto& [ known, code ] : std::views::zip( e.m_null_cases, codes ) )
                if ( known.m_of == of )
                    out[ known.m_object ] = &code;

            return out;
        } };

        for ( auto c{ codes.size( ) }; c-- > 0; ) {
            const auto& known{ e.m_null_cases[ c ].m_analysis };
            auto&       code{ codes[ c ] };

            code.m_name = std::format( "{}_null_{}", name, c + 1 );

            if ( !known )
                continue;

            auto built{ c_builder{ image, oracles, rva, *known, code.m_name, log }.build(
                nulls_of( c + 1, *known ), taken, nullptr ) };

            if ( !built || built->m_native.m_unknown != 0 ) {
                log.info(
                    "{}: left to the original body: {}", code.m_name,
                    built ? std::format( "{} answers not known", built->m_native.m_unknown ) : built.error( ) );
                continue;
            }

            code.m_ir   = std::move( built->m_ir );
            code.m_kept = built->m_kept;
            calls.append_range( std::move( built->m_native.m_calls ) );
        }

        return c_builder{ image, oracles, rva, e, name, log }
            .build( nulls_of( 0, e ), taken, lifted )
            .transform( [ & ]( built_code_t built ) {
                built.m_native.m_calls.append_range( std::move( calls ) );

                return std::move( built.m_native );
            } );
    }

} // namespace devmp::devirt::judge
