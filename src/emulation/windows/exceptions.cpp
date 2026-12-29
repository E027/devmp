#include "exceptions.hpp"

#include <array>
#include <cstddef>
#include <format>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/pe/image.hpp"
#include "binary/windows/exception.hpp"
#include "binary/windows/pe.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/windows/process.hpp"

namespace devmp::emulation::windows {

    using namespace binary::windows;

    namespace {

        constexpr std::uint64_t k_trap_flag{ 0x100 };

        constexpr std::uint32_t k_default_mxcsr{ 0x1F80 };
        constexpr std::uint32_t k_unwinding{ 0x2 };
        constexpr std::uint32_t k_target_unwind{ 0x20 };

    } // namespace

    void c_exceptions::put( const binary::c_address at, const auto& value ) {
        // it goes on the stack, below what the program uses of it
        if ( !m_process.machine( ).put( at, value ) )
            m_process.fail( std::format( "no room for an exception's data at 0x{:X}", at ) );
    }

    std::optional< c_exceptions::handler_t > c_exceptions::handler_of( const binary::c_address rip ) const {
        constexpr int k_handler_flags{ 0x3 }; // UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER

        const auto& machine{ m_process.machine( ) };
        const auto  base{ m_process.image( ).base( ) };
        const auto  rva{ m_process.image( ).rva_of( rip ) };
        const auto  dos{ machine.get< pe_dos_header_t >( base ) };
        const auto nt{ dos ? machine.get< pe_nt_headers64_t >( base + static_cast< std::uint64_t >( dos->m_nt_offset ) )
                           : std::nullopt };

        if ( !rva || !nt )
            return std::nullopt;

        const auto [ table, size ]{
            nt->m_optional.m_directories[ std::to_underlying( binary::pe::e_directory::exceptions ) ] };

        for ( std::uint64_t i{ }; i < size / sizeof( binary::pe::function_t ); ++i ) {
            const auto at{ base + binary::c_rva{ table } + i * sizeof( binary::pe::function_t ) };
            const auto function{ machine.get< binary::pe::function_t >( at ) };

            if ( !function || *rva < function->m_begin || *rva >= function->m_end )
                continue;

            const auto unwind{ base + function->m_unwind };
            const auto head{ machine.get< std::array< std::uint8_t, 4 > >( unwind ) };

            if ( !head || ( ( ( *head )[ 0 ] >> 3 ) & k_handler_flags ) == 0 )
                return std::nullopt;

            const auto handler{ unwind + 4 + ( ( ( ( *head )[ 2 ] + 1U ) & ~1U ) * 2ULL ) };

            return handler_t{ at, base + machine.get< binary::c_rva >( handler ).value_or( binary::c_rva{ } ),
                              handler + 4 };
        }

        return std::nullopt;
    }

    void c_exceptions::write_context( const binary::c_address at, const binary::c_address rip ) {
        const auto&     machine{ m_process.machine( ) };
        const context_t context{ .m_flags  = 0x10001F, // CONTEXT_ALL
                                 .m_mxcsr  = k_default_mxcsr,
                                 .m_cs     = 0x33,
                                 .m_ds     = 0x2B,
                                 .m_es     = 0x2B,
                                 .m_fs     = 0x53,
                                 .m_gs     = 0x2B,
                                 .m_ss     = 0x2B,
                                 .m_eflags = static_cast< std::uint32_t >(
                                     machine.reg( e_register::flags ) & ~k_trap_flag ),
                                 .m_gpr           = machine.gprs( ),
                                 .m_rip           = rip.value( ),
                                 .m_float_control = static_cast< std::uint16_t >( arch::k_x87_control ),
                                 .m_float_mxcsr   = k_default_mxcsr,
                                 .m_xmm           = machine.xmms( ) };

        put( at, context );
    }

    binary::c_address c_exceptions::read_context( const binary::c_address at ) {
        auto&      machine{ m_process.machine( ) };
        const auto context{ machine.get< context_t >( at ).value_or( context_t{ } ) };

        for ( std::size_t i{ }; i < context.m_gpr.size( ); ++i )
            machine.set_gpr( i, context.m_gpr[ i ] );

        for ( std::size_t i{ }; i < context.m_xmm.size( ); ++i )
            machine.set_xmm( i, context.m_xmm[ i ] );

        machine.set( e_register::flags, context.m_eflags );

        return binary::c_address{ context.m_rip };
    }

    void c_exceptions::call( const running_t& r, const binary::c_address below ) {
        auto&      machine{ m_process.machine( ) };
        const auto rsp{ below.align_down( arch::c_calling_convention::k_stack_alignment )
                        - 8 }; // like after a call instruction

        put( rsp, layout::k_handler_return );

        machine.set( e_register::rcx, r.m_record );
        machine.set( e_register::rdx, r.m_frame );
        machine.set( e_register::r8, r.m_context );
        machine.set( e_register::r9, r.m_dispatcher );
        machine.set( e_register::rsp, rsp );
        machine.set( e_register::rip, r.m_handler );
        machine.set( e_register::flags, machine.reg( e_register::flags ) & ~k_trap_flag );

        m_running.push_back( r );
    }

    void c_exceptions::raise( const std::uint32_t code, const binary::c_address rip ) {
        const auto handler{ handler_of( rip ) };

        if ( !handler ) {
            m_process.fail(
                std::format(
                    "exception 0x{:X} at 0x{:X}: no handler in its function (unwinding to a caller is not modeled)",
                    code, rip ) );
            return;
        }

        auto&      machine{ m_process.machine( ) };
        const auto base{ m_process.image( ).base( ) };
        const auto rsp{ machine.address_in( e_register::rsp ) };
        const auto context{ ( rsp - 0x800 - sizeof( context_t ) ).align_down( 0x40 ) };
        const auto record{ context - 0x100 };
        const auto dispatcher{ record - 0x80 };

        write_context( context, rip );

        put( record, exception_record_t{ .m_code = code, .m_address = rip.value( ) } );

        // a frame register is not looked at, so the frame is where rsp is now
        put( dispatcher, dispatcher_context_t{ .m_control_pc   = rip.value( ),
                                               .m_image_base   = base.value( ),
                                               .m_function     = handler->m_function.value( ),
                                               .m_frame        = rsp.value( ),
                                               .m_context      = context.value( ),
                                               .m_handler      = handler->m_address.value( ),
                                               .m_handler_data = handler->m_data.value( ) } );

        call(
            { .m_context    = context,
              .m_record     = record,
              .m_dispatcher = dispatcher,
              .m_frame      = rsp,
              .m_handler    = handler->m_address },
            dispatcher - 0x40 );

        m_process.log( ).debug(
            "exception 0x{:X} at 0x{:X}: handler rva 0x{:X}", code, rip, handler->m_address - base );
    }

    void c_exceptions::unwind( ) {
        auto&      machine{ m_process.machine( ) };
        const auto frame{ machine.address_in( e_register::rcx ) };

        if ( m_running.empty( ) || m_running.back( ).m_unwind || frame != m_running.back( ).m_frame ) {
            m_process.fail(
                std::format(
                    "RtlUnwindEx to frame 0x{:X}: only an unwind to the faulting frame, from its handler, is modeled",
                    frame ) );
            return;
        }

        auto r{ m_running.back( ) };

        m_running.pop_back( );

        r.m_unwind = true;
        r.m_target = machine.address_in( e_register::rdx );
        r.m_value  = machine.reg( e_register::r9 );

        const auto flags_at{ r.m_record + offsetof( exception_record_t, m_flags ) };

        put( flags_at, machine.get< std::uint32_t >( flags_at ).value_or( 0 ) | k_unwinding | k_target_unwind );
        put( r.m_dispatcher + offsetof( dispatcher_context_t, m_target ), r.m_target );

        m_process.log( ).debug( "  RtlUnwindEx: to 0x{:X}, rax 0x{:X}", r.m_target, r.m_value );

        call( r, machine.address_in( e_register::rsp ) - 0x100 );
    }

    void c_exceptions::end( ) {
        if ( m_running.empty( ) ) {
            m_process.fail( "a return to the exception handler's return address with no exception being handled" );
            return;
        }

        auto&      machine{ m_process.machine( ) };
        const auto r{ m_running.back( ) };

        m_running.pop_back( );

        // an exception handler that does not want to continue passes the exception on to the caller, which is not done
        // here
        if ( const auto disposition{ machine.reg( e_register::rax ) & 0xFFFF'FFFF }; !r.m_unwind && disposition != 0 ) {
            m_process.fail(
                std::format(
                    "an exception handler returned {} (only ExceptionContinueExecution is modeled)", disposition ) );
            return;
        }

        auto rip{ read_context( r.m_context ) };

        if ( r.m_unwind ) {
            machine.set( e_register::rsp, r.m_frame );
            machine.set( e_register::rax, r.m_value );

            rip = r.m_target;
        }

        machine.set( e_register::rip, rip );

        m_process.log( ).debug( "  handled: continue at 0x{:X}", rip );
    }

} // namespace devmp::emulation::windows
