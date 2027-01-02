#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <expected>
#include <filesystem>
#include <format>
#include <fstream>
#include <iterator>
#include <optional>
#include <ostream>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <vector>
#include <windows.h>

#include "binary/pe/file.hpp"
#include "devirt/program.hpp"
#include "diagnostics/failure.hpp"
#include "diagnostics/journal.hpp"
#include "diagnostics/output.hpp"
#include "emulation/program.hpp"

namespace {

    constexpr std::string_view k_usage{
        "usage: devmp <protected.exe> [--out <file>] [--jobs <n>] [--function <rva>]... [--skip <rva>]... [--partial]\n"
        "             [--verbose]\n"
        "       devmp --version\n"
        "  writes the program with its virtualized functions as native code, by default <protected>.devirt.exe,\n"
        "  and how each function was studied to <out>.log\n"
        "  --jobs      functions at a time (default 4)\n"
        "  --function  only this function, by rva (repeat for more)\n"
        "  --skip      leave this function virtual, by rva (repeat for more)\n"
        "  --partial   also replace a function whose code does not answer every call: the VM does\n"
        "  --verbose   the log on the console as well\n" };

    struct arguments_t {
        std::filesystem::path    m_in{ };
        std::filesystem::path    m_out{ };
        devmp::devirt::options_t m_options{ };

        /// messages of this level and above also go to the console
        devmp::diagnostics::e_level m_console{ devmp::diagnostics::e_level::warning };
    };

    /// @brief the unsigned number in @p text, with 0x in hexadecimal. none if there is anything else in it
    template < class T >
    [[nodiscard]] std::optional< T > parse_number( std::string_view text ) noexcept {
        auto base{ 10 };

        if ( text.starts_with( "0x" ) || text.starts_with( "0X" ) ) {
            text.remove_prefix( 2 );

            base = 16;
        }

        T value{ };
        const auto [ end, error ]{ std::from_chars( text.data( ), text.data( ) + text.size( ), value, base ) };

        if ( text.empty( ) || error != std::errc{ } || end != text.data( ) + text.size( ) )
            return std::nullopt;

        return value;
    }

    [[nodiscard]] std::optional< arguments_t > parse( const std::vector< std::string_view >& args ) {
        if ( args.empty( ) )
            return std::nullopt;

        arguments_t out{ .m_in = args.front( ) };

        for ( std::size_t i{ 1 }; i < args.size( ); ++i ) {
            const auto flag{ args[ i ] };

            if ( flag == "--partial" ) {
                out.m_options.m_partial = true;
                continue;
            }

            if ( flag == "--verbose" ) {
                out.m_console = devmp::diagnostics::e_level::debug;
                continue;
            }

            if ( i + 1 == args.size( ) )
                return std::nullopt;

            const auto value{ args[ ++i ] };

            if ( flag == "--out" )
                out.m_out = value;
            else if ( const auto jobs{ parse_number< unsigned >( value ) }; flag == "--jobs" && jobs && *jobs != 0 )
                out.m_options.m_jobs = *jobs;
            else if ( const auto rva{ parse_number< std::uint32_t >( value ) }; flag == "--function" && rva )
                out.m_options.m_only.emplace_back( *rva );
            else if ( flag == "--skip" && rva )
                out.m_options.m_skip.emplace_back( *rva );
            else
                return std::nullopt;
        }

        if ( out.m_out.empty( ) )
            out.m_out = std::filesystem::path{ out.m_in }.replace_extension(
                ".devirt" + out.m_in.extension( ).string( ) );

        return out;
    }

    /// @brief how much of the new code was executed, empty if that is unknown
    [[nodiscard]] std::string reach_of( const devmp::devirt::function_report_t& f ) {
        const auto& [ reached, all ]{ f.m_reach };

        return all != 0 ? std::format( " through {} of its {} instructions", reached, all ) : std::string{ };
    }

    /// @brief whether @p f is most likely a piece of the protector. it can leave more than a hundred of them where the
    ///        import table was
    [[nodiscard]] bool is_piece( const devmp::devirt::function_report_t& f ) {
        return !f.m_callable && !f.m_listed;
    }

    /// @brief what is printed for a finished function
    [[nodiscard]] std::string line_of( const devmp::devirt::function_report_t& f ) {
        const auto why{ devmp::diagnostics::brief( f.m_why ) };

        if ( !f.m_callable )
            return std::format(
                "  {:#07x}  enters the VM, but is no function to replace (a piece of another, or code that runs only "
                "inside the program): {}",
                f.m_rva, why );

        if ( !f.m_native )
            return std::format( "  {:#07x}  stays virtual: {} ({:.0f} s)", f.m_rva, why, f.m_seconds );

        return std::format(
            "  {:#07x}  native{}, {} bytes, checked on {} calls{} ({:.0f} s){}{}", f.m_rva,
            f.m_partial ? " in part" : "", f.m_code_size, f.m_judged, reach_of( f ), f.m_seconds,
            f.m_partial ? "; the rest is virtual: " + why : "",
            f.m_falls_back && !f.m_partial ? "; an answer it does not know is the VM's" : "" );
    }

    /// @brief puts all about a finished function into @p log
    /// @param is_told whether to print a line as well
    void report( devmp::diagnostics::c_output& log, const devmp::devirt::function_report_t& f, const bool is_told ) {
        if ( is_told )
            std::println( "{}", line_of( f ) );

        const auto heading{ std::format( "{:#07x}", f.m_rva ) };

        log.write( heading, f.m_log );

        devmp::diagnostics::c_journal end{ };

        if ( f.m_native )
            end.info(
                "native{}, {} bytes, checked on {} calls{}{}{}", f.m_partial ? " in part" : "", f.m_code_size,
                f.m_judged, reach_of( f ), f.m_why.empty( ) ? "" : ": ", f.m_why );
        else
            end.info( "{}: {}", f.m_callable ? "stays virtual" : "no function to replace", f.m_why );

        log.write( heading, end );

        std::fflush( stdout );
    }

    [[nodiscard]] std::expected< std::vector< std::uint8_t >, std::string > read_file(
        const std::filesystem::path& path ) {
        std::ifstream file{ path, std::ios::binary };

        if ( !file )
            return std::unexpected( std::format( "cannot read {}", path.string( ) ) );

        return std::vector< std::uint8_t >{ std::istreambuf_iterator< char >{ file },
                                            std::istreambuf_iterator< char >{ } };
    }

    /// @brief what is needed to understand the report of a bug
    [[nodiscard]] devmp::diagnostics::c_journal described(
        const arguments_t& a, const std::size_t size, const devmp::binary::pe::c_file& file ) {
        devmp::diagnostics::c_journal out{ };

        out.info( "devmp {}, {}", DEVMP_VERSION, a.m_options.m_partial ? "--partial" : "complete functions only" );

        for ( const auto rva : a.m_options.m_only )
            out.info( "--function {:#x}", rva );

        for ( const auto rva : a.m_options.m_skip )
            out.info( "--skip {:#x}", rva );

        out.info(
            "{}, {} bytes, base {:#x}, entry {:#x}", file.is_dll( ) ? "dll" : "exe", size, file.base( ),
            file.entry( ) );

        for ( const auto& s : file.sections( ) )
            out.info(
                "section {:8} {:#08x} size {:#x}, {:#x} in the file, {:#x}", s.m_name, s.m_rva, s.m_virtual_size,
                s.m_raw_size, s.m_characteristics );

        return out;
    }

    [[nodiscard]] std::string state_of_vm( const devmp::devirt::result_t& result ) {
        if ( !result.m_still_virtual.empty( ) )
            return std::format( "the VM stays: {} point(s) still enter it", result.m_still_virtual.size( ) );

        if ( !result.m_vm_seen )
            return "no VM was seen to run, and no section was erased";

        if ( result.m_vm_kept )
            return "the VM stays: a native function falls back to it where it does not know an answer";

        if ( !result.m_vm_wiped )
            return "the VM stays: windows needs something in its section, see the log";

        return "the VM is gone";
    }

    [[nodiscard]] bool are_one_file( const std::filesystem::path& a, const std::filesystem::path& b ) {
        std::error_code failed{ };

        return std::filesystem::equivalent( a, b, failed )
            || std::filesystem::absolute( a, failed ).lexically_normal( )
                   == std::filesystem::absolute( b, failed ).lexically_normal( );
    }

    /// @brief the log goes next to the new program, and never replaces one of the two programs
    [[nodiscard]] std::filesystem::path log_of( const arguments_t& a ) {
        auto out{ std::filesystem::path{ a.m_out }.replace_extension( ".log" ) };

        for ( auto longer{ a.m_out }; are_one_file( out, a.m_in ) || are_one_file( out, a.m_out ); )
            out = longer += ".log";

        return out;
    }

    [[nodiscard]] std::expected< void, std::string > devirtualize( const arguments_t& a ) {
        if ( are_one_file( a.m_in, a.m_out ) )
            return std::unexpected( std::format( "{} is the program itself: name another file", a.m_out.string( ) ) );

        const auto bytes{ read_file( a.m_in ) };

        if ( !bytes )
            return std::unexpected( bytes.error( ) );

        const auto parsed{ devmp::binary::pe::c_file::parse( *bytes ) };
        const auto image{ parsed ? devmp::emulation::c_program::load( *parsed ) : std::unexpected( parsed.error( ) ) };

        if ( !image )
            return std::unexpected( std::format( "{}: {}", a.m_in.string( ), image.error( ) ) );

        const auto                   log_path{ log_of( a ) };
        auto                         file_log{ devmp::diagnostics::file_sink( log_path ) };
        devmp::diagnostics::c_output log{ };

        if ( !file_log )
            return std::unexpected( file_log.error( ) );

        log.add( std::move( *file_log ), devmp::diagnostics::e_level::trace );
        log.add( devmp::diagnostics::console_sink( std::string( 11, ' ' ) ), a.m_console );

        log.write( "file", described( a, bytes->size( ), *parsed ) );

        std::println( "{}: looking for virtualized functions", a.m_in.filename( ).string( ) );
        const auto t0{ std::chrono::steady_clock::now( ) };
        auto       options{ a.m_options };

        options.m_program = absolute( a.m_in );

        const auto result{
            devmp::devirt::devirtualize( *parsed, *image, options, [ & ]( const devmp::devirt::function_report_t& f ) {
                report( log, f, !options.m_only.empty( ) || !is_piece( f ) );
            } ) };

        if ( !result ) {
            devmp::diagnostics::c_journal failed{ };

            // the console gets its first line, when the program ends
            failed.info( "stopped: {}", result.error( ) );
            log.write( "file", failed );

            return std::unexpected(
                std::format(
                    "{}: {}", a.m_in.filename( ).string( ),
                    result.error( ).substr( 0, result.error( ).find( '\n' ) ) ) );
        }

        log.write( "rebuild", result->m_log );

        std::ofstream file{ a.m_out, std::ios::binary };

        file.write(
            reinterpret_cast< const char* >( result->m_file.data( ) ),
            static_cast< std::streamsize >( result->m_file.size( ) ) );

        file.close( ); // writes the last bytes, and may fail

        if ( !file )
            return std::unexpected( std::format( "cannot write {}", a.m_out.string( ) ) );

        if ( result->m_references != 0 )
            std::println( "{} hidden uses of imported functions are ordinary again", result->m_references );

        if ( const auto pieces{ std::ranges::count_if( result->m_functions, is_piece ) };
             pieces != 0 && options.m_only.empty( ) )
            std::println( "{} more places enter the VM, but are no functions of the program: see the log", pieces );

        std::println( "the code in the file gives the protected functions' answers on {} call(s)", result->m_compared );

        const auto native{
            std::ranges::count( result->m_functions, true, &devmp::devirt::function_report_t::m_native ) };
        const auto in_part{
            std::ranges::count_if( result->m_functions, []( const auto& f ) { return f.m_native && f.m_partial; } ) };
        const auto functions{
            std::ranges::count( result->m_functions, true, &devmp::devirt::function_report_t::m_callable ) };
        std::println(
            "{}: {} of {} functions native{}; {} ({:.0f} s); log in {}", a.m_out.string( ), native, functions,
            in_part != 0 ? std::format( ", {} of them in part", in_part ) : "", state_of_vm( *result ),
            std::chrono::duration< double >( std::chrono::steady_clock::now( ) - t0 ).count( ),
            log_path.filename( ).string( ) );
        return { };
    }

    /// @brief whether the console closes together with this program, as it does when a file is dropped on it in the
    ///        Explorer
    [[nodiscard]] bool own_console( ) {
        DWORD processes[ 2 ]{ };
        return GetConsoleProcessList( processes, 2 ) == 1;
    }

    int run( const std::span< const char* const > args ) {
        if ( args.size( ) == 1 && std::string_view{ args.front( ) } == "--version" ) {
            std::println( "devmp {}", DEVMP_VERSION );
            return 0;
        }

        const auto arguments{ parse( { args.begin( ), args.end( ) } ) };
        int        code{ 2 };

        if ( !arguments ) {
            std::print( stderr, "{}", k_usage );
        }
        else {
            std::expected< void, std::string > done{ };

            try {
                done = devirtualize( *arguments );
            }
            catch ( const std::exception& error ) {
                done = std::unexpected( error.what( ) );
            }

            if ( !done )
                std::println( stderr, "devmp: {}", done.error( ) );

            code = done ? 0 : 1;
        }

        if ( own_console( ) ) {
            std::println( "press Enter to close" );

            std::ignore = std::getchar( );
        }

        return code;
    }

} // namespace

int main( const int argc, const char* const* const argv ) {
    devmp::diagnostics::report_failures( );

    try {
        return run( { argv + 1, argv + argc } );
    }
    catch ( ... ) {
        // printing has failed, so this may fail as well
        std::ignore = std::fputs( "devmp: internal error\n", stderr );
        return 3;
    }
}
