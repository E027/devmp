#include "program.hpp"

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <exception>
#include <format>
#include <iterator>
#include <mutex>
#include <optional>
#include <ranges>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "arch/x64/encoder.hpp"
#include "binary/pe/editor.hpp"
#include "binary/windows/image_check.hpp"
#include "devirt/code_search.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/recovery/refusal.hpp"
#include "devirt/restored_imports.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/left_code.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/reach.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "diagnostics/failure.hpp"
#include "diagnostics/profile.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"

namespace devmp::devirt {

    namespace {

        /// @brief rethrows an exception out of protected_calls if it concerns one of @p functions. the others need no
        ///        comparison
        /// @param failed index for index with @p found
        void rethrow_failed(
            std::span< const vmprotect::vm_function_t > found,
            std::span< const replacement_t >            functions,
            std::span< const std::exception_ptr >       failed ) {
            for ( std::size_t i{ }; i < found.size( ); ++i )
                if ( failed[ i ] && std::ranges::contains( functions, found[ i ].m_head_rva, &replacement_t::m_rva ) )
                    std::rethrow_exception( failed[ i ] );
        }

        /// @brief rebuilds the file so that windows loads it. if it does not without the VM, the VM stays
        /// @note a program that windows does not load either is only rebuilt
        [[nodiscard]] std::expected< rebuilt_t, std::string > rebuild_loadable(
            const binary::pe::c_file&              file,
            const emulation::c_program&            image,
            const std::span< const replacement_t > functions,
            const binary::pe::section_t* const     vm ) {
            using binary::windows::loading_error;

            auto       out{ rebuild( file, image, functions, vm ) };
            const auto error{ out ? loading_error( out->m_file ) : std::nullopt };

            if ( !error || loading_error( file.bytes( ) ) )
                return out;

            if ( out->m_vm_wiped ) {
                out = rebuild( file, image, functions, nullptr );

                if ( !out )
                    return out;

                out->m_log.warning( "the VM stays: windows does not load the file without it, error {}", *error );

                if ( !loading_error( out->m_file ) )
                    return out;
            }

            return std::unexpected( std::format( "windows does not load the rebuilt file, error {}", *error ) );
        }

        /// @brief rebuilds the file and compares @p functions in it. returns those that differ. the file only goes to
        ///        @p out if there are none
        [[nodiscard]] std::expected< std::vector< difference_t >, std::string > rebuild_and_compare(
            const binary::pe::c_file&              file,
            const emulation::c_program&            image,
            const std::span< const replacement_t > functions,
            const std::span< const compared_t >    compared,
            const options_t&                       options,
            result_t&                              out ) {
            out.m_still_virtual = still_virtual( file, image, functions );
            out.m_vm_kept       = std::ranges::any_of( functions, &replacement_t::m_can_refuse );

            auto rebuilt{ rebuild_loadable(
                file, image, functions,
                out.m_vm_seen && out.m_still_virtual.empty( ) ? vmprotect::identify_vm_section( image ) : nullptr ) };

            if ( !rebuilt )
                return std::unexpected( rebuilt.error( ) );

            const auto after{ image.reloaded( rebuilt->m_file ) };

            if ( !after )
                return std::unexpected( std::format( "the rebuilt file does not load: {}", after.error( ) ) );

            const auto t_compare{ std::chrono::steady_clock::now( ) };

            if ( auto different{ compare( image, *after, compared, rebuilt->m_filters, options.m_partial ) };
                 !different.empty( ) )
                return different;

            out.m_file     = std::move( rebuilt->m_file );
            out.m_log      = std::move( rebuilt->m_log );
            out.m_vm_wiped = rebuilt->m_vm_wiped;

            for ( const auto at : out.m_still_virtual )
                out.m_log.info( "{:#x}: the VM stays, the program enters it from here", at );

            for ( const auto& f : compared ) {
                const auto count{ f.m_calls.size( ) + f.m_runs.size( ) + f.m_failing.size( ) };

                out.m_compared += count;
                out.m_log.info( "{:#x}: the code in the file gives the same answer on {} call(s)", f.m_rva, count );
            }

            out.m_log.info(
                "the rebuilt file compared in {:.1f} s", diagnostics::profile::ms_since( t_compare ) / 1000.0 );

            return { };
        }

    } // namespace

    std::vector< binary::c_rva > still_virtual(
        const binary::pe::c_file&              file,
        const emulation::c_program&            image,
        const std::span< const replacement_t > functions ) {
        const auto* const vm{ vmprotect::identify_vm_section( image ) };

        if ( vm == nullptr )
            return { };

        std::vector< binary::c_rva > replaced{ };
        std::vector< binary::c_rva > called{ }; ///< or their address is used in the new code

        const auto take{ [ & ]( const auto& f ) {
            replaced.push_back( f.m_rva );

            for ( const auto r : f.m_code.references_to( codegen::k_image ) )
                if ( const auto to{ f.m_code.addend( r ) }; std::in_range< std::uint32_t >( to ) )
                    called.emplace_back( static_cast< std::uint32_t >( to ) );
        } };

        for ( const auto& f : functions ) {
            take( f );

            std::ranges::for_each( f.m_filters, take );
        }

        std::ranges::sort( replaced );

        const auto                   reach{ vmprotect::reach_of( image, *vm, replaced, called ) };
        std::vector< binary::c_rva > out{ };

        if ( reach.m_enters_vm )
            out.push_back( *reach.m_enters_vm );

        // a stub may enter the VM by changing its return address. only running it shows that
        const auto rest{ image.reloaded( returning( file, functions ) ) };

        if ( !rest )
            return { binary::c_rva{ } }; // unknown, so the VM has to stay

        for ( const auto& f : vmprotect::discover_vm_functions( *rest ) )
            if ( !std::ranges::binary_search( replaced, f.m_head_rva )
                 && std::ranges::binary_search( reach.m_led_to, f.m_head_rva ) )
                out.push_back( f.m_head_rva );

        return out;
    }

    std::expected< void, std::string > keep_right(
        const binary::pe::c_file&                           file,
        const emulation::c_program&                         image,
        std::vector< replacement_t >&                       functions,
        std::vector< compared_t >&                          compared,
        const options_t&                                    options,
        result_t&                                           out,
        const std::function< void( const difference_t& ) >& left ) {
        while ( !functions.empty( ) ) {
            const auto different{ rebuild_and_compare( file, image, functions, compared, options, out ) };

            if ( !different )
                return std::unexpected( different.error( ) );

            if ( different->empty( ) )
                return { };

            // the other functions are not affected
            for ( const auto& d : *different ) {
                std::erase_if( functions, [ & ]( const replacement_t& f ) { return f.m_rva == d.m_rva; } );
                std::erase_if( compared, [ & ]( const compared_t& f ) { return f.m_rva == d.m_rva; } );

                left( d );
            }
        }

        return std::unexpected( "no function could be made native" );
    }

    std::vector< vmprotect::vm_function_t > chosen(
        std::vector< vmprotect::vm_function_t > found, const options_t& options ) {
        std::erase_if( found, [ & ]( const vmprotect::vm_function_t& f ) {
            return ( !options.m_only.empty( ) && !std::ranges::contains( options.m_only, f.m_head_rva ) )
                || std::ranges::contains( options.m_skip, f.m_head_rva );
        } );

        return found;
    }

    namespace {

        /// @brief moves @p file to another @p base
        [[nodiscard]] std::expected< binary::pe::c_file, std::string > rebased(
            const binary::pe::c_file& file, const binary::c_address base ) {
            binary::pe::c_editor editor{ file, arch::x64::k_int3 };

            if ( const auto done{ editor.rebase( base ) }; !done )
                return std::unexpected( done.error( ) );

            return binary::pe::c_file::parse( std::move( editor ).finish( ) );
        }

    } // namespace

    std::optional< binary::pe::c_file > moved_off_a_number(
        const binary::pe::c_file& file, const emulation::c_program& image ) {
        constexpr binary::c_address k_usual{ 0x1'4000'0000 };

        const auto fields{ image.relocations( ) };

        if ( !std::has_single_bit( file.base( ).value( ) ) || !fields || fields->empty( ) )
            return std::nullopt;

        auto out{ rebased( file, k_usual ) };

        return out ? std::optional{ *std::move( out ) } : std::nullopt;
    }

    namespace {

        [[nodiscard]] std::expected< result_t, std::string > moved_back(
            result_t result, const binary::c_address base ) {
            const auto made{ binary::pe::c_file::parse( std::move( result.m_file ) ) };

            if ( !made )
                return std::unexpected( made.error( ) );

            const auto back{ rebased( *made, base ) };

            if ( !back )
                return std::unexpected( back.error( ) );

            result.m_file = back->bytes( );

            return result;
        }

        /// @brief everything the workers find out, index for index with the functions
        struct findings_t {
            std::vector< function_report_t >                     m_reports{ };
            std::vector< std::optional< judge::chosen_code_t > > m_codes{ };

            /// protected_calls of each function, or what they threw
            std::vector< std::vector< judge::known_call_t > > m_expected{ };
            std::vector< std::exception_ptr >                 m_failed{ };

            explicit findings_t( const std::size_t count )
                : m_reports( count ),
                  m_codes( count ),
                  m_expected( count ),
                  m_failed( count ) {}
        };

        /// @brief calls @p find and fills in @p report. an exception counts as a failure of this function only
        [[nodiscard]] std::optional< judge::chosen_code_t > reported_code(
            function_report_t& report, const bool takes_partial, const auto& find ) {
            const auto from{ std::chrono::steady_clock::now( ) };

            std::optional< judge::chosen_code_t > out{ };

            try {
                if ( std::expected< judge::chosen_code_t, recovery::refusal_t > code{ find( ) } ) {
                    out = *std::move( code );
                }
                else {
                    report.m_why      = std::move( code.error( ).m_why );
                    report.m_callable = code.error( ).is_callable( );
                }
            }
            catch ( const std::exception& x ) {
                report.m_why = std::format( "failed: {}", x.what( ) );
                report.m_log.error( "{}", report.m_why );
            }

            if ( out ) {
                report.m_judged     = out->m_judged;
                report.m_reach      = out->m_reach;
                report.m_unknown    = out->m_unknown;
                report.m_falls_back = out->m_replacement.m_can_refuse;
                report.m_code_size  = out->m_replacement.m_code.m_bytes.size( );
                report.m_partial    = out->m_unknown != 0 || !out->m_left_out.empty( );
                report.m_native     = !report.m_partial || takes_partial;

                if ( !out->m_left_out.empty( ) )
                    report.m_why = "only some of its paths are known: " + out->m_left_out;
                else if ( report.m_partial )
                    report.m_why = std::format(
                        "its code does not know {} of {} calls the protected function answers", out->m_unknown,
                        out->m_unknown + out->m_judged );
            }

            report.m_seconds = std::chrono::duration< double >( std::chrono::steady_clock::now( ) - from ).count( );

            return out;
        }

        /// @brief takes the code for the file out of @p found, sorted by address, and the calls to compare
        [[nodiscard]] std::pair< std::vector< replacement_t >, std::vector< compared_t > > native_of(
            findings_t& found ) {
            std::vector< replacement_t > functions{ };
            std::vector< compared_t >    compared{ };

            for ( auto&& [ report, code, more ] :
                  std::views::zip( found.m_reports, found.m_codes, found.m_expected ) ) {
                if ( !report.m_native || !code )
                    continue;

                functions.push_back( std::move( code->m_replacement ) );
                compared.push_back(
                    { report.m_rva, std::move( code->m_calls ), std::move( code->m_runs ),
                      std::move( code->m_failing ) } );

                // protected_calls has no answers for called functions, so it is of no use for a function that calls
                // others. such a function has no m_calls
                if ( !compared.back( ).m_calls.empty( ) )
                    std::ranges::move( more, std::back_inserter( compared.back( ).m_calls ) );
            }

            std::ranges::sort( functions, { }, &replacement_t::m_rva );

            return { std::move( functions ), std::move( compared ) };
        }

        /// @brief searches the code of every function in @p found, several at a time
        [[nodiscard]] findings_t search_all(
            const binary::pe::c_file&                                file,
            const emulation::c_program&                              image,
            const recovery::blocks::c_vm_functions&                  known,
            const std::span< const vmprotect::vm_function_t >        found,
            const options_t&                                         options,
            const std::function< void( const function_report_t& ) >& done ) {
            const auto processors{ std::max( std::thread::hardware_concurrency( ), 1U ) };
            const auto jobs{ std::clamp< std::size_t >( options.m_jobs, 1, found.size( ) ) };

            findings_t                 out{ found.size( ) };
            std::atomic< std::size_t > next{ };
            std::mutex                 reporting{ };

            // shared by all functions, so it can use every processor
            emulation::c_emulator_pool oracles{ image, processors, emulation::e_call_mode::oracle };

            const auto search{ [ & ]( emulation::c_emulator& explorer, const std::size_t i ) {
                auto& report{ out.m_reports[ i ] };

                report.m_rva    = found[ i ].m_head_rva;
                report.m_listed = image.function_begin( report.m_rva ) == report.m_rva;

                const diagnostics::c_task task{ std::format( "{:#x}", report.m_rva ) };

                out.m_codes[ i ] = reported_code( report, options.m_partial, [ & ] {
                    return code_of( file, image, explorer, oracles, known, found[ i ], report.m_log );
                } );

                if ( done ) {
                    const std::scoped_lock lock{ reporting };
                    done( report );
                }
            } };

            const auto run_protected{ [ & ]( std::optional< emulation::c_emulator >& old_code, const std::size_t i ) {
                const diagnostics::c_task task{ std::format( "{:#x}", found[ i ].m_head_rva ) };

                try {
                    if ( !old_code )
                        old_code.emplace( image, emulation::e_call_mode::oracle );

                    out.m_expected[ i ] = protected_calls( image, *old_code, found[ i ] );
                }
                catch ( ... ) {
                    out.m_failed[ i ] = std::current_exception( );
                }
            } };

            std::vector< std::jthread > workers{ };

            for ( std::size_t w{ }; w < jobs; ++w )
                workers.emplace_back( [ & ] {
                    emulation::c_emulator                  explorer{ image };
                    std::optional< emulation::c_emulator > old_code{ };

                    // the calls for the final comparison come last. they keep workers busy while the slowest functions
                    // are still searched
                    for ( auto i{ next++ }; i < 2 * found.size( ); i = next++ )
                        if ( i < found.size( ) )
                            search( explorer, i );
                        else
                            run_protected( old_code, i - found.size( ) );
                } );

            workers.clear( );

            return out;
        }

    } // namespace

    /// @brief devirtualizes the file without moving it
    static std::expected< result_t, std::string > devirtualize_there(
        const binary::pe::c_file&                                file,
        const emulation::c_program&                              given,
        const options_t&                                         options,
        const std::function< void( const function_report_t& ) >& done ) {
        const auto  whole{ vmprotect::with_left_code( given ) };
        const auto& image{ whole ? *whole : given };
        const auto  discovered{ vmprotect::discover_vm_functions( image ) };
        const auto  found{ chosen( discovered, options ) };

        if ( found.empty( ) )
            return std::unexpected(
                discovered.empty( ) ? "no virtualized function found: the program does not run its code in a VMProtect "
                                      "VM, or it is packed"
                                    : "no virtualized function is left by --function and --skip" );

        const auto is_protected{ [ & ] {
            emulation::c_emulator probe{ image };
            return vmprotect::protection_of( image, probe, discovered ) != vmprotect::e_protection::none;
        }( ) };

        // functions that the user has named need no proof of protection
        if ( options.m_only.empty( ) && !is_protected )
            return std::unexpected(
                "not protected by VMProtect: no function runs in a VM or had its body moved out "
                "(--function <rva> takes one anyway)" );

        const recovery::blocks::c_vm_functions known{ image, discovered };

        auto findings{ search_all( file, image, known, found, options, done ) };

        auto [ functions, compared ]{ native_of( findings ) };

        rethrow_failed( found, functions, findings.m_failed );

        result_t result{ };

        result.m_functions = std::move( findings.m_reports );

        // --function does not prove that there is a VM
        result.m_vm_seen = is_protected;

        const auto kept{
            keep_right( file, image, functions, compared, options, result, [ & ]( const difference_t& different ) {
                const auto& [ rva, why ]{ different };
                auto& report{ *std::ranges::find( result.m_functions, rva, &function_report_t::m_rva ) };

                report.m_native = false;
                report.m_why    = why;
                report.m_log    = { };

                report.m_log.error( "left as it was: {}", why );

                if ( done )
                    done( report );
            } ) };

        if ( !kept )
            return std::unexpected( kept.error( ) );

        return result;
    }

    /// @brief the same for a file that may hide its imports
    static std::expected< result_t, std::string > with_imports(
        const binary::pe::c_file&                                file,
        const emulation::c_program&                              image,
        const options_t&                                         options,
        const std::function< void( const function_report_t& ) >& done ) {
        if ( !hides_imports( file, image ) )
            return devirtualize_there( file, image, options, done );

        const auto restored{ restore_imports( file, image, options.m_program ) };

        // the functions look first whether the loader has run, and without it none of them gets any further
        if ( !restored )
            return std::unexpected( restored.error( ) );

        return devirtualize_there( restored->m_file, restored->m_image, options, done )
            .transform( [ & ]( result_t result ) {
                result.m_references = restored->m_references;
                return result;
            } );
    }

    std::expected< result_t, std::string > devirtualize(
        const binary::pe::c_file&                                file,
        const emulation::c_program&                              image,
        const options_t&                                         options,
        const std::function< void( const function_report_t& ) >& done ) {
        // the new code goes into a section of its own, and so do the slots of hidden imports
        const auto sections{ hides_imports( file, image ) ? 2UZ : 1UZ };
        const auto ready{
            binary::pe::with_header_room( moved_off_a_number( file, image ).value_or( file ), sections ) };

        if ( !ready )
            return std::unexpected( ready.error( ) );

        if ( ready->bytes( ) == file.bytes( ) )
            return with_imports( file, image, options, done );

        return emulation::c_program::load( *ready )
            .and_then(
                [ & ]( const emulation::c_program& there ) { return with_imports( *ready, there, options, done ); } )
            .and_then( [ & ]( result_t result ) -> std::expected< result_t, std::string > {
                return ready->base( ) != file.base( ) ? moved_back( std::move( result ), file.base( ) )
                                                      : std::move( result );
            } );
    }

} // namespace devmp::devirt
