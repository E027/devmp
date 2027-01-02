#include "loader.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <stdexcept>
#include <utility>

#include "emulation/answers.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/windows/process.hpp"

namespace devmp::emulation::windows {

    namespace {

        /// @brief notices when the loader hands over to the program, whose code it has restored or only protected
        class c_handover {
        public:
            /// @param process just before its entry point is called
            c_handover( c_process& process, const c_program& image, const std::optional< binary::c_rva > given )
                : m_process{ process },
                  m_image{ image },
                  m_given{ given },
                  m_loader{ image.section_at( image.entry( ) ) },
                  m_entry_rsp{ process.machine( ).address_in( e_register::rsp ) },
                  m_entered( image.sections( ).size( ) ) {
                if ( m_loader == nullptr )
                    throw std::runtime_error(
                        std::format( "the entry point 0x{:X} is in no section", image.entry( ) ) );
            }

            /// @brief the program enters a block at @p address
            void run_at( const binary::c_address address ) {
                // a handler may be outside the loader's section, but nothing is handed over there
                const auto at{ m_image.rva_of( address ) };

                if ( !at || m_process.handling_exception( ) )
                    return;

                const auto rva{ *at };

                if ( rva == m_given ) {
                    stop( rva, "reached the given original entry" );
                    return;
                }

                const auto* const section{ m_image.section_at( rva ) };

                if ( section == nullptr )
                    return;

                const auto index{ static_cast< std::size_t >( section - m_image.sections( ).data( ) ) };

                if ( m_entered[ index ] )
                    return;

                if ( !m_given && section != m_loader ) {
                    if ( called_as_entry( ) )
                        stop( rva, std::format( "entered section {} (the original entry)", section->m_name ) );

                    return;
                }

                m_entered[ index ] = true;

                m_process.log( ).debug(
                    "enter section {} at rva 0x{:X} after {} blocks{}", section->m_name, rva,
                    m_process.machine( ).steps_run( ), restored( rva ) ? " (restored)" : "" );
            }

            [[nodiscard]] binary::c_rva rva( ) const noexcept { return m_rva; }

            /// @brief why the run was stopped, empty if it was not
            [[nodiscard]] const std::string& why( ) const noexcept { return m_why; }

        private:
            void stop( const binary::c_rva rva, std::string why ) {
                m_rva = rva;
                m_why = std::move( why );

                m_process.machine( ).stop( );
            }

            /// @brief whether the code at hand is entered like the original entry point. the loader of an EXE jumps
            ///        there with the stack it was called with, that of a DLL calls DllMain( base, DLL_PROCESS_ATTACH,
            ///        ... ) from its own section. it may also call code of its own in other sections, which is no
            ///        hand-over
            [[nodiscard]] bool called_as_entry( ) const {
                const auto& machine{ m_process.machine( ) };
                const auto  rsp{ machine.address_in( e_register::rsp ) };
                const auto  from{ machine.get< binary::c_address >( rsp ).value_or( binary::c_address{ } ) };

                if ( !m_image.is_dll( ) )
                    return rsp == m_entry_rsp && from == layout::k_return;

                return machine.address_in( e_register::rcx ) == m_image.base( )
                    && machine.reg( e_register::rdx ) == 1
                    && m_image.section_of( from ) == m_loader;
            }

            /// @brief whether the run has changed the code at @p rva
            [[nodiscard]] bool restored( const binary::c_rva rva ) const {
                std::array< std::uint8_t, 64 > bytes{ };

                const auto was{ m_image.mapped( ).subspan( rva.value( ) ) };
                const auto now{ std::span{ bytes }.first( std::min( bytes.size( ), was.size( ) ) ) };

                return m_process.machine( ).read( m_image.address_of( rva ), now )
                    && !std::ranges::equal( now, was.first( now.size( ) ) );
            }

            c_process&                     m_process;
            const c_program&               m_image;
            std::optional< binary::c_rva > m_given;
            const binary::pe::section_t*   m_loader; ///< where the entry point is
            binary::c_address              m_entry_rsp;
            std::vector< bool >            m_entered; ///< by section
            binary::c_rva                  m_rva{ };
            std::string                    m_why{ };
        };

        /// @brief answers for what the simulation does not know. a system call succeeds without giving anything back,
        ///        any other function returns the same as in an analysis without a loader
        [[nodiscard]] answer_t stand_in( c_process& process, const call_t& call ) {
            const auto nt{ call.m_name.starts_with( "Nt" ) || call.m_name.starts_with( "Zw" ) };

            if ( call.m_module == "syscall" || ( call.m_module == "ntdll.dll" && nt ) ) {
                process.log( ).debug( "{}!{}: assumed to succeed", call.m_module, call.m_name );
                return { };
            }

            const auto rax{ any_answer( call.m_name, 0 ).m_rax };

            process.log( ).debug( "{}!{}: stand-in 0x{:X}", call.m_module, call.m_name, rax );

            return { rax };
        }

        /// @brief adds the end of the journal, which shows what the loader did last
        [[nodiscard]] std::string with_log( std::string why, const diagnostics::c_journal& log ) {
            constexpr std::size_t k_lines{ 24 };
            const auto            lines{ log.lines( ) };

            for ( const auto& line : lines.last( std::min( lines.size( ), k_lines ) ) )
                why += "\n    " + line.m_text;

            return why;
        }

        /// @brief what went wrong in run @p r, empty if nothing did
        [[nodiscard]] std::string wrong( const run_t& r, const c_process& process, const std::uint64_t blocks ) {
            using enum e_fault;

            const auto& f{ r.m_fault };
            const auto  at{ std::format( "(rip 0x{:X}, {} blocks)", f.m_rip, blocks ) };

            if ( !process.error( ).empty( ) )
                return std::format( "{} {}", process.error( ), at );

            switch ( f.m_kind ) {
                case none: return { };
                case unmapped_read:
                case unmapped_write:
                case unmapped_fetch:
                    return std::format(
                        "unmapped {} of {} byte(s) at 0x{:X} {}", access_of( f.m_kind ), f.m_size, f.m_address, at );
                case step_limit: return std::format( "still running {}", at );
                default:         return std::format( "stopped {}{}{}", at, r.m_reason.empty( ) ? "" : ": ", r.m_reason );
            }
        }

        /// @brief memory outside the image that its code may refer to later
        [[nodiscard]] std::vector< process_region_t > memory_of( c_process& process ) {
            std::vector< process_region_t > out{ };

            for ( const auto& [ address, size ] : process.memory( ) ) {
                process_region_t region{ address, std::vector< std::uint8_t >( static_cast< std::size_t >( size ) ) };

                if ( size != 0 && process.machine( ).read( address, region.m_bytes ) )
                    out.push_back( std::move( region ) );
            }

            return out;
        }

        [[nodiscard]] std::expected< loaded_t, std::string > run(
            const c_program& image, const loader_options_t& options ) {
            constexpr std::uint64_t k_cycles_per_block{ 25 };

            std::vector< function_t > bound{ };

            for ( const auto& i : image.imports( ) )
                bound.push_back( { i.m_dll, i.m_name } );

            c_machine machine{ { .m_mode            = e_mode::count_blocks,
                                 .m_cycles_per_step = k_cycles_per_block,
                                 .m_computer        = options.m_computer } };
            c_process process{ machine, image.pe( ), std::move( bound ), options.m_program,
                               options.m_computer.m_other_windows };

            process.api( ).on_unknown( &stand_in );
            process.enter( );

            c_handover handover{ process, image, options.m_stop_rva };

            machine.on_block( [ & ]( const binary::c_address address ) { handover.run_at( address ); } );

            const auto r{ machine.run(
                { .m_from      = image.address_of( image.entry( ) ),
                  .m_until     = layout::k_return,
                  .m_max_steps = options.m_max_steps } ) };

            if ( auto why{ wrong( r, process, machine.steps_run( ) ) }; !why.empty( ) ) {
                // whatever goes wrong is a consequence of that
                for ( const auto& dll : process.missing( ) )
                    why = std::format( "{} is neither next to the program nor in Windows; {}", dll, why );

                return std::unexpected( with_log( std::move( why ), process.log( ) ) );
            }

            std::vector< std::uint8_t > memory( image.size( ) );

            if ( !machine.read( image.base( ), memory ) )
                return std::unexpected( "reading the image back failed" );

            std::vector< import_t > resolved{ };

            for ( const auto& f : process.resolved( ) )
                resolved.push_back(
                    { { f.m_module, f.m_name },
                      k_import_stubs + ( image.imports( ).size( ) + resolved.size( ) ) * k_import_stride } );

            return image.with_memory( std::move( memory ), std::move( resolved ), memory_of( process ) )
                .transform( [ & ]( c_program&& loaded ) {
                    return loaded_t{
                        .m_image    = std::move( loaded ),
                        .m_stop_rva = handover.rva( ),
                        .m_stop_why = handover.why( ).empty( )
                                        ? std::format( "the entry returned 0x{:X}", machine.reg( e_register::rax ) )
                                        : handover.why( ),
                        .m_steps    = machine.steps_run( ),
                        .m_log      = std::move( process.log( ) ) };
                } );
        }

    } // namespace

    std::expected< loaded_t, std::string > run_loader( const c_program& image, const loader_options_t& options ) {
        // thrown if something cannot be mapped or written
        try {
            return run( image, options );
        }
        catch ( const std::runtime_error& e ) {
            return std::unexpected( e.what( ) );
        }
    }

} // namespace devmp::emulation::windows
