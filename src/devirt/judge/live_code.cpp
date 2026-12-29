#include "live_code.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>
#include <format>
#include <initializer_list>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>
#include <windows.h>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/bytes.hpp"
#include "devirt/codegen/compile.hpp"

namespace devmp::devirt::judge {

    void c_live_code::release_t::operator( )( void* const block ) const {
        VirtualFree( block, 0, MEM_RELEASE );
    }

    std::expected< c_live_code, std::string > c_live_code::make( const std::string& ir, const std::string& name ) {
        auto module{ symbolic::llvm::c_module::parse( ir ) };

        if ( !module )
            return std::unexpected( module.error( ) );

        return make( std::move( *module ), name );
    }

    std::expected< c_live_code, std::string > c_live_code::make(
        symbolic::llvm::c_module module, const std::string& name ) {
        const auto object{ codegen::compile( std::move( module ) ) };

        if ( !object )
            return std::unexpected( object.error( ) );

        const auto code{
            binary::pe::object::lay_out( *object, arch::x64::k_int3 ) }; // not in an image: the module carries its data

        if ( !code )
            return std::unexpected( code.error( ) );

        return place( *code, name, { } );
    }

    std::expected< c_live_code, std::string > c_live_code::place(
        const binary::pe::object::block_t& code, const std::string& name, const surroundings_t& around ) {
        const auto at{ code.entry( name ) };

        if ( !at )
            return std::unexpected( std::format( "no function {} in the object", name ) );

        // first the copy of the image, if the code refers to it, then the code on its own pages, then the fallback
        constexpr std::size_t k_page{ 0x1000 };

        const auto constants{ code.references_to( codegen::k_image ) };
        const auto image{ constants.empty( ) ? 0 : binary::align_up( around.m_size, k_page ) };
        const auto fallback{ image + code.m_bytes.size( ) };

        std::vector< std::uint8_t > bytes( image, arch::x64::k_int3 );

        if ( image != 0 )
            for ( const auto& c : around.m_constants ) {
                const auto first{ c.m_address - around.m_base };

                if ( c.m_address < around.m_base || !binary::fits( first, c.m_bytes.size( ), image ) )
                    return std::unexpected( "constant data outside the image" );

                std::ranges::copy( c.m_bytes, bytes.begin( ) + static_cast< std::ptrdiff_t >( first ) );
            }

        bytes.append_range( code.m_bytes );
        bytes.append_range( arch::x64::c_encoder{ }.move( arch::e_gpr::a, around.m_refused ).ret( ).bytes( ) );

        for ( const auto r : constants )
            if ( !binary::write_target( bytes, image + r, code.addend( r ) ) )
                return std::unexpected( "a reference to the image outside the code" );

        for ( const auto r : code.references_to( codegen::k_fallback ) )
            if ( !binary::write_target( bytes, image + r, static_cast< std::int64_t >( fallback ) + code.addend( r ) ) )
                return std::unexpected( "a reference to the fallback outside the code" );

        c_live_code out{ };

        out.m_size = code.m_bytes.size( );
        out.m_block.reset( VirtualAlloc( nullptr, bytes.size( ), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE ) );

        if ( out.m_block == nullptr )
            return std::unexpected( "no memory for the code" );

        auto* const block{ static_cast< std::uint8_t* >( out.m_block.get( ) ) };

        std::memcpy( block, bytes.data( ), bytes.size( ) );
        DWORD before{ };

        if ( VirtualProtect( block + image, bytes.size( ) - image, PAGE_EXECUTE_READ, &before ) == FALSE )
            return std::unexpected( "the memory cannot be made executable" );

        out.m_image    = { block, image };
        out.m_function = reinterpret_cast< function_t >( block + image + *at );

        return out;
    }

    std::uint64_t c_live_code::operator( )( const function::arguments_t& arguments ) const {
        return std::apply( m_function, arguments );
    }

    namespace {

        /// the registers to go on with after a fault in guarded code of this thread. null while none runs
        thread_local CONTEXT* g_back{ };

        /// whether it has gone on with them. a local variable cannot tell: a compiler that does not know that
        /// RtlCaptureContext returns twice takes it for unchanged, even a volatile one (MSVC 14.44)
        thread_local bool g_faulted{ };

        LONG CALLBACK leave_guarded( EXCEPTION_POINTERS* const fault ) {
            if ( g_back == nullptr || fault->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION )
                return EXCEPTION_CONTINUE_SEARCH;

            *fault->ContextRecord = *std::exchange( g_back, nullptr );

            g_faulted = true;

            return EXCEPTION_CONTINUE_EXECUTION;
        }

    } // namespace

    std::optional< std::uint64_t > c_live_code::guarded( const function::arguments_t& arguments ) const {
        // the code has no unwind data here, so __except would not work. the handler restores the registers saved below
        // instead
        static const auto* const handler{ AddVectoredExceptionHandler( 1, &leave_guarded ) };

        if ( handler == nullptr )
            return std::nullopt;

        CONTEXT back{ };

        RtlCaptureContext( &back );

        if ( std::exchange( g_faulted, false ) )
            return std::nullopt;

        g_back = &back;

        const auto rax{ ( *this )( arguments ) };

        g_back = nullptr;

        return rax;
    }

    std::expected< c_live_page, std::string > c_live_page::take( const std::optional< binary::c_address > also ) {
        static std::mutex mutex{ };

        std::unique_lock held{ mutex };

        const auto reserve{ []( const std::optional< binary::c_address > at ) {
            constexpr auto k_how{ MEM_RESERVE | MEM_COMMIT };

            return static_cast< std::uint8_t* >( VirtualAlloc(
                at ? std::bit_cast< void* >( *at - k_max ) : nullptr, 3 * k_max, k_how, PAGE_READWRITE ) );
        } };

        static auto* const memory{ [ & ] {
            // far from where the system puts heaps, stacks and modules. if it is taken anyway, any address will do
            constexpr binary::c_address k_at{ 0x3A5C'0010'0000 };

            auto* const at{ reserve( k_at ) };

            return at != nullptr ? at : reserve( std::nullopt );
        }( ) };

        static std::unordered_map< binary::c_address, std::uint8_t* > others{ };

        if ( also && !others.contains( *also ) )
            others.emplace( *also, reserve( also ) );

        auto* const other{ also ? others.at( *also ) : nullptr };

        if ( memory == nullptr )
            return std::unexpected( "no memory for the code's buffer" );

        return c_live_page{ memory, other, std::move( held ) };
    }

    binary::c_address c_live_page::address( ) const {
        return binary::c_address{ std::bit_cast< std::uint64_t >( m_memory ) } + k_max;
    }

    namespace {

        /// @brief implements c_live_page::with for the memory @p all
        [[nodiscard]] bool run_in(
            const std::span< std::uint8_t > all,
            std::vector< std::uint8_t >&    page,
            const std::function< void( ) >& run,
            const std::size_t               shift ) {
            constexpr auto k_max{ c_live_page::k_max };
            const auto     buffer{ all.subspan( k_max + std::min( shift, k_max ), std::min( page.size( ), k_max ) ) };

            std::ranges::fill( all, std::uint8_t{ } );
            std::ranges::copy( std::span{ page }.first( buffer.size( ) ), buffer.begin( ) );

            run( );

            std::ranges::copy( buffer, page.begin( ) );
            std::ranges::fill( buffer, std::uint8_t{ } );

            return std::ranges::all_of( all, []( const std::uint8_t b ) { return b == 0; } );
        }

    } // namespace

    bool c_live_page::with(
        std::vector< std::uint8_t >&        page,
        const std::function< void( ) >&     run,
        const std::size_t                   shift,
        const std::optional< std::int64_t > hole ) const {
        const auto access{ [ & ]( const DWORD to ) {
            DWORD before{ };

            return VirtualProtect( m_memory + k_max + *hole, k_hole, to, &before ) != 0;
        } };
        const auto without_hole{ [ & ] {
            if ( access( PAGE_NOACCESS ) )
                run( );

            std::ignore = access( PAGE_READWRITE );
        } };

        return run_in( { m_memory, 3 * k_max }, page, hole ? std::function< void( ) >{ without_hole } : run, shift );
    }

    bool c_live_page::with_other( std::vector< std::uint8_t >& page, const std::function< void( ) >& run ) const {
        return run_in( { m_other, 3 * k_max }, page, run, 0 );
    }

} // namespace devmp::devirt::judge
