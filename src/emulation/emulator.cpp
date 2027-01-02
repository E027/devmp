#include "emulator.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <map>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/bytes.hpp"
#include "binary/windows/shared_data.hpp"
#include "binary/windows/thread_block.hpp"
#include "emulation/processor/layout.hpp"
#include "random.hpp"

namespace devmp::emulation {

    using namespace binary::windows;
    using namespace layout;

    namespace {

        static_assert( k_stack_base + k_stack_size == c_emulator::k_stack_end );
        static_assert( k_other_stack_base == ( k_stack_base + c_emulator::k_elsewhere ).align_down( k_page ) );
        static_assert( k_scratch == c_emulator::k_scratch );
        static_assert( k_stubs == k_import_stubs );

        // the image gets all three: a virtual machine keeps its context and stack in there
        constexpr auto k_data{ k_read | k_write };
        constexpr auto k_code{ k_read | k_execute };
        constexpr auto k_all{ k_data | k_code };

        /// @brief whether something of the emulator itself is among @p size bytes at @p address
        [[nodiscard]] bool meets_fixed( const binary::c_address address, const std::uint64_t size ) noexcept {
            constexpr auto k_largest{ k_stack_size + k_page };

            return std::ranges::any_of(
                std::array{ k_stack_base, k_other_stack_base, k_teb, k_return, k_scratch, k_stubs, k_lent_functions,
                            k_own_function },
                [ & ]( const binary::c_address fixed ) {
                    return binary::overlaps( address, size, fixed, k_largest );
                } );
        }

        /// @brief what Windows tells every program. invented, but the same in every run
        /// @note has to outlive the machines it is mapped into
        [[nodiscard]] std::span< const std::uint8_t > any_shared_data( ) {
            static const auto k_bytes{ [] {
                const c_random              numbers{ k_shared_data.value( ) };
                std::vector< std::uint8_t > out( k_shared_data_size );

                for ( std::size_t i{ }; i < out.size( ); ++i )
                    out[ i ] = static_cast< std::uint8_t >( numbers.peek( i ) );

                return out;
            }( ) };

            return k_bytes;
        }

        /// @brief where @p count imports are bound: functions that return at once. a program that takes one for a
        ///        variable finds a small number there, and no address
        [[nodiscard]] std::vector< std::uint8_t > make_stubs( const std::size_t count ) {
            std::vector< std::uint8_t > out( page_up( count * k_import_stride ) );

            for ( std::size_t at{ }; at < out.size( ); at += k_import_stride )
                out[ at ] = arch::x64::k_ret;

            return out;
        }

        struct registers_t {
            arch::gprs_t                           m_gprs{ };
            std::array< xmm_t, arch::k_xmm_count > m_xmms{ };
        };

        [[nodiscard]] registers_t read_registers( const c_machine& machine ) {
            return { .m_gprs = machine.gprs( ), .m_xmms = machine.xmms( ) };
        }

        void take_results( call_result_t& out, const registers_t& after ) noexcept {
            out.m_rax    = after.m_gprs[ arch::k_win64.result( ) ];
            out.m_second = after.m_gprs[ arch::k_win64.second_result( ) ];
            out.m_xmm0   = after.m_xmms[ 0 ];
        }

        // the words of the caller's frame behind the home of the register arguments
        constexpr auto k_frame_begin{ arch::k_win64.stack_begin( ) };
        constexpr auto k_frame_words{ ( c_emulator::k_stack_end - c_emulator::k_stack_arguments ) / arch::k_word };

        using frame_t = std::array< std::uint64_t, k_frame_words >;

        /// @param rsp where the return address of the call is
        [[nodiscard]] frame_t read_caller_frame( const c_machine& machine, const binary::c_address rsp ) {
            frame_t out{ };

            for ( std::size_t i{ }; i < out.size( ); ++i )
                out[ i ] = machine.get< std::uint64_t >( rsp + k_frame_begin + i * arch::k_word ).value_or( 0 );

            return out;
        }

        /// @brief what a function finds when it starts
        struct entry_state_t {
            binary::c_address m_rsp{ };
            registers_t       m_registers{ };
            frame_t           m_caller_frame{ };
        };

        [[nodiscard]] entry_state_t read_entry_state( const c_machine& machine ) {
            const auto rsp{ machine.address_in( e_register::rsp ) };

            return { rsp, read_registers( machine ), read_caller_frame( machine, rsp ) };
        }

        /// @brief registers that a function has left as they were
        [[nodiscard]] arch::c_register_set kept_since( const entry_state_t& entry, const registers_t& now ) {
            auto                 expected{ entry.m_registers };
            arch::c_register_set out{ };

            expected.m_gprs[ arch::k_rsp ] += arch::k_word; // the ret has taken the return address

            for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
                if ( expected.m_gprs[ i ] == now.m_gprs[ i ] )
                    out |= arch::c_register_set::gpr( i );

            for ( std::size_t i{ }; i < arch::k_xmm_count; ++i )
                if ( expected.m_xmms[ i ] == now.m_xmms[ i ] )
                    out |= arch::c_register_set::xmm( i );

            return out;
        }

        /// @param process see disturbed_t::m_process
        [[nodiscard]] disturbed_t disturbed_since(
            const entry_state_t& entry, const c_machine& machine, const arch::c_register_set kept, changed_t process ) {
            constexpr std::uint64_t k_direction_flag{ 0x400 };

            disturbed_t out{ .m_registers   = arch::c_register_set::every( ) - arch::k_win64.volatiles( ) - kept,
                             .m_direction   = ( machine.reg( e_register::flags ) & k_direction_flag ) != 0,
                             .m_x87_control = machine.reg( e_register::x87_control ),
                             .m_mxcsr       = machine.reg( e_register::mxcsr ) & ~std::uint64_t{ arch::k_mxcsr_seen },
                             .m_process     = std::move( process ) };

            const auto frame{ read_caller_frame( machine, entry.m_rsp ) };

            for ( std::size_t i{ }; i < frame.size( ); ++i )
                if ( frame[ i ] != entry.m_caller_frame[ i ] )
                    out.m_frame.push_back( k_frame_begin + i * arch::k_word );

            return out;
        }

        /// @brief adds the bytes to @p out that are not what they were
        /// @param was   what they were, from @p begin on
        /// @param pages those written
        void add_changed(
            const c_machine&                           machine,
            const std::span< const binary::c_address > pages,
            const binary::c_address                    begin,
            const std::span< const std::uint8_t >      was,
            changed_t&                                 out ) {
            for ( const auto page : pages ) {
                const auto from{ std::max( page, begin ) };
                const auto to{ std::min( page + k_page, begin + was.size( ) ) };

                if ( from >= to )
                    continue;

                std::vector< std::uint8_t > now( to - from );

                if ( !machine.read( from, now ) )
                    throw std::runtime_error( "the emulator could not read its memory back" );

                for ( std::size_t i{ }; i < now.size( ); ++i )
                    if ( now[ i ] != was[ from - begin + i ] )
                        out.emplace_back( from + i, now[ i ] );
            }
        }

        /// @brief why @p run has stopped before its end
        [[nodiscard]] std::string describe(
            const run_t& run, const std::uint64_t steps, const std::uint64_t max_steps ) {
            using enum e_fault;

            const auto& f{ run.m_fault };

            switch ( f.m_kind ) {
                case out_of_memory:
                    return std::format(
                        "stopped at 0x{:X} after {} steps: out of memory while recording", f.m_rip, steps );
                case step_limit:   return std::format( "still running at 0x{:X} after {} steps", f.m_rip, max_steps );
                case not_returned: return std::format( "stopped at 0x{:X} before returning", f.m_rip );
                default:           break;
            }

            const auto detail{
                unmapped( f )
                    ? std::format( " ({} of {} byte(s) at 0x{:X})", access_of( f.m_kind ), f.m_size, f.m_address )
                    : std::string{ } };

            return std::format( "stopped at 0x{:X} after {} steps: {}{}", f.m_rip, steps, run.m_reason, detail );
        }

    } // namespace

    std::uint64_t junk_t::number( const e_junk of, const std::uint64_t i ) const noexcept {
        const auto out{ m_zero ? 0 : c_random{ m_seed }.peek( std::to_underlying( of ) + i ) };
        const auto is_other{ of == m_inverted_half && arch::k_win64.volatiles( ).has_xmm( i ) };

        return m_inverted != is_other ? ~out : out;
    }

    std::string difference( const disturbed_t& now, const disturbed_t& was ) {
        if ( now.m_registers != was.m_registers )
            return std::format(
                "it leaves registers {:#x} of its caller changed, the protected one {:#x}", now.m_registers.bits( ),
                was.m_registers.bits( ) );

        if ( now.m_direction != was.m_direction )
            return "it leaves another direction flag";

        if ( now.m_x87_control != was.m_x87_control )
            return "it leaves another x87 control word";

        if ( now.m_mxcsr != was.m_mxcsr )
            return std::format( "it leaves {:#x} in mxcsr, the protected one {:#x}", now.m_mxcsr, was.m_mxcsr );

        if ( now.m_process != was.m_process ) {
            const auto [ here, there ]{ std::ranges::mismatch( now.m_process, was.m_process ) };

            return std::format(
                "it leaves something else in the memory of its process, at {:#x}",
                here != now.m_process.end( ) ? here->first : there->first );
        }

        const auto extra{ std::ranges::find_if( now.m_frame, [ & ]( const std::uint64_t at ) {
            return !std::ranges::contains( was.m_frame, at );
        } ) };

        return extra != now.m_frame.end( ) ? std::format( "it writes [rsp+{:#x}] of its caller's frame", *extra )
                                           : std::string{ };
    }

    void c_emulator::require( const bool done, const std::string_view what ) {
        if ( !done )
            throw std::runtime_error( std::format( "the emulator could not {}", what ) );
    }

    bool c_emulator::in_stack( const binary::c_address address ) noexcept {
        return address >= k_stack_base && address < k_stack_base + k_stack_size;
    }

    binary::c_address c_emulator::return_address( const e_call_mode mode ) noexcept {
        constexpr std::uint64_t k_other_caller{ 0x340 };

        return k_return + ( is_elsewhere( mode ) ? k_other_caller : 0 );
    }

    c_emulator::c_emulator( const c_program& image, const e_call_mode mode )
        : m_import_stubs{ make_stubs( image.imports( ).size( ) ) },
          m_machine{ { .m_mode     = can_record( mode ) ? e_mode::record : e_mode::count_instructions,
                       .m_computer = image.loader( ) != nullptr ? image.loader( )->m_computer : computer_t{ } } },
          m_recording{ can_record( mode ) },
          m_mode{ mode },
          m_image{ image } {
        if ( image.base( ) != image.base( ).align_down( k_page ) )
            throw std::runtime_error( "image base is not page aligned" );

        if ( meets_fixed( image.base( ), page_up( image.size( ) ) ) )
            throw std::runtime_error(
                std::format( "image at 0x{:X} overlaps the emulator's fixed regions", image.base( ) ) );

        require( m_machine.map( image.base( ), image.running( ), k_all ), "map the image" );
        require( m_machine.map( stack_base( ), stack_size( ), k_data ), "map the stack" );

        map_process_memory( );

        // hlt stops a run that goes on behind its return. so would int3, but VMProtect reads the bytes at its return
        // address and takes that one for a breakpoint of a debugger
        require( m_machine.map_filled( k_return, k_page, arch::x64::k_hlt, k_code ), "map the return page" );
        require( m_machine.map( k_scratch, k_scratch_size, k_data ), "map the scratch page" );

        if ( !m_import_stubs.empty( ) )
            require( m_machine.map( k_stubs, m_import_stubs, k_code ), "map the import stubs" );

        require( m_machine.map_filled( k_lent_functions, k_page, arch::x64::k_ret, k_code ), "map the lent functions" );
        require(
            m_machine.map_filled( k_own_function, k_page, arch::x64::k_ret, k_code ),
            "map the page calls of own functions end in" );

        // every page of the image is executable here, but only sections marked so are expected to hold code
        for ( const auto& section : image.sections( ) )
            if ( const auto begin{ image.address_of( section.m_rva ) }; section.executable( ) )
                m_machine.add_code( begin, begin + section.m_virtual_size );

        const auto at_call{ [ this ]( const binary::c_address address ) { on_outside( address ); } };

        m_machine.on_run_at( k_stubs, k_stubs + k_max_imports * k_import_stride, at_call );
        m_machine.on_run_at( lent_function( 0 ), lent_function( k_max_lent_functions ), at_call );
        m_machine.on_run_at( k_step_done, [ this ]( const binary::c_address ) { go_on_throwing( ); } );

        for ( const auto& part : image.left_code( ) )
            m_machine.on_run_at(
                image.address_of( part.m_end ),
                [ this, next = image.address_of( part.m_next ) ]( const binary::c_address ) {
                    m_machine.set( e_register::rip, next );
                } );
    }

    c_emulator::~c_emulator( ) = default;

    binary::c_address c_emulator::stack_base( ) const noexcept {
        return ( k_stack_base + stack_moved( ) ).align_down( k_page );
    }

    std::uint64_t c_emulator::stack_size( ) const noexcept {
        return page_up( k_stack_base + stack_moved( ) + k_stack_size - stack_base( ) );
    }

    void c_emulator::map_process_memory( ) {
        bool has_shared_data{ };

        for ( const auto& region : m_image.process_memory( ) ) {
            const auto address{ region.m_address };
            const auto size{ page_up( region.m_bytes.size( ) ) };
            const auto is_shared_data{ address == k_shared_data };

            if ( address == k_teb )
                continue;

            if ( address != address.align_down( k_page )
                 || binary::overlaps( m_image.base( ), page_up( m_image.size( ) ), address, size ) )
                throw std::runtime_error(
                    std::format( "process memory at 0x{:X} is not page aligned or overlaps the image", address ) );

            if ( meets_fixed( address, size ) )
                throw std::runtime_error(
                    std::format( "process memory at 0x{:X} overlaps the emulator's fixed regions", address ) );

            has_shared_data |= is_shared_data;

            require(
                m_machine.map( address, region.m_bytes, is_shared_data ? k_read : k_data ), "map the process memory" );
        }

        if ( !has_shared_data )
            require( m_machine.map( k_shared_data, any_shared_data( ), k_read ), "map the system's data" );

        m_thread_block = thread_block( );

        require( m_machine.map( k_teb, m_thread_block, k_data ), "map the TEB" );

        m_machine.set( e_register::gs_base, k_teb );
    }

    std::vector< std::uint8_t > c_emulator::thread_block( ) const {
        const auto& process{ m_image.process_memory( ) };
        const auto  left{ std::ranges::find( process, k_teb, &process_region_t::m_address ) };

        auto out{ left != process.end( ) ? left->m_bytes : std::vector< std::uint8_t >( k_page ) };

        // these are read by code of compilers, like stack probes
        std::map< std::uint64_t, binary::c_address > addresses{ { k_teb_stack_base, stack_base( ) + stack_size( ) },
                                                                { k_teb_stack_limit, stack_base( ) },
                                                                { k_teb_self, k_teb } };

        if ( m_image.thread_memory( ) != nullptr )
            addresses.emplace( k_teb_thread_variables, k_thread_table );

        for ( const auto& [ at, address ] : addresses )
            require( binary::write( std::span{ out }, at, address.value( ) ), "write the TEB" );

        if ( !is_elsewhere( m_mode ) )
            return out;

        // another thread has other numbers there
        const c_random numbers{ k_teb.value( ) };

        for ( std::uint64_t at{ }; at < k_page; at += arch::k_word )
            if ( at != k_teb_thread_variables
                 && at != k_teb_peb
                 && binary::read_number( out, at, arch::k_word ).value_or( 0 ) == 0 )
                require( binary::write( std::span{ out }, at, numbers.peek( at ) ), "write the TEB" );

        return out;
    }

    std::expected< call_result_t, std::string > c_emulator::call(
        const binary::c_rva                    rva,
        const std::span< const std::uint64_t > arguments,
        const std::uint64_t                    max_steps,
        const std::span< std::uint8_t >        scratch,
        const std::span< const image_patch_t > patches ) {
        auto p{ call_partial( rva, arguments, max_steps, scratch, patches ) };

        if ( !p.m_error.empty( ) )
            return std::unexpected( std::move( p.m_error ) );

        return std::move( p.m_result );
    }

    std::uint64_t c_emulator::steps_run( ) const noexcept {
        return m_machine.steps_run( );
    }

    std::optional< std::uint64_t > c_emulator::read( const binary::c_address address, const std::uint8_t size ) const {
        std::array< std::uint8_t, sizeof( std::uint64_t ) > bytes{ };

        if ( size == 0 || size > bytes.size( ) || !m_machine.read( address, std::span{ bytes }.first( size ) ) )
            return std::nullopt;

        return binary::read_number( bytes, 0, size );
    }

    changed_t c_emulator::changed_data( ) const {
        changed_t  out{ };
        const auto mapped{ m_image.mapped( ) };
        const auto pages{ m_machine.written_pages( ) };

        add_changed( m_machine, pages, m_image.base( ), m_image.headers( ), out );

        for ( const auto& s : m_image.sections( ) )
            if ( const auto at{ s.m_rva.value( ) }; s.variable( ) && at < mapped.size( ) )
                add_changed(
                    m_machine, pages, m_image.address_of( s.m_rva ),
                    mapped.subspan( at, std::min< std::size_t >( s.m_virtual_size, mapped.size( ) - at ) ), out );

        return out;
    }

    changed_t c_emulator::changed_process( ) const {
        changed_t  out{ };
        const auto pages{ m_machine.written_pages( ) };

        add_changed( m_machine, pages, k_teb, m_thread_block, out );

        // no program can write to the page that windows shares with it. what differs there was given for this call
        for ( const auto& region : m_image.process_memory( ) )
            if ( region.m_address != k_teb && !in_shared_data( region.m_address, 1 ) )
                add_changed( m_machine, pages, region.m_address, region.m_bytes, out );

        return out;
    }

    bool c_emulator::map_scratch( const std::size_t size ) {
        const auto pages{ std::max( std::size_t{ 1 }, ( size + k_scratch_stride - 1 ) / k_scratch_stride ) };

        for ( ; m_scratch_pages < pages; ++m_scratch_pages )
            if ( !m_machine.map( k_scratch + m_scratch_pages * k_scratch_stride, k_scratch_size, k_data ) )
                return false;

        for ( ; m_scratch_pages > pages; --m_scratch_pages )
            if ( !m_machine.unmap( k_scratch + ( m_scratch_pages - 1 ) * k_scratch_stride, k_scratch_size ) )
                return false;

        for ( std::size_t k{ }; k < k_scratch_pages; ++k ) {
            if ( m_joined[ k ] == m_joined_mapped[ k ] )
                continue;

            constexpr auto k_gap{ k_scratch_stride - k_scratch_size };

            const auto from{ k_scratch + k * k_scratch_stride + k_scratch_size };

            if ( !( m_joined[ k ] ? m_machine.map( from, k_gap, k_data ) : m_machine.unmap( from, k_gap ) ) )
                return false;

            m_joined_mapped[ k ] = m_joined[ k ];
        }

        return true;
    }

    std::expected< void, std::string > c_emulator::set_memory(
        const std::span< const std::uint8_t > scratch, const std::span< const image_patch_t > patches ) {
        if ( scratch.size( ) > k_max_scratch )
            return std::unexpected( std::format( "scratch of {} bytes is larger than its pages", scratch.size( ) ) );

        // all of them are checked first, so that a refused call changes nothing
        for ( const image_patch_t& patch : patches ) {
            const auto is_within{ [ & ]( const binary::c_address begin, const std::uint64_t size ) {
                return patch.m_address >= begin && binary::fits( patch.m_address - begin, patch.m_bytes.size( ), size );
            } };

            if ( !in_shared_data( patch.m_address, patch.m_bytes.size( ) )
                 && !is_within( m_image.base( ), m_image.size( ) )
                 && !is_within( k_stubs, m_import_stubs.size( ) )
                 && !std::ranges::any_of( m_image.process_memory( ), [ & ]( const process_region_t& region ) {
                        return is_within( region.m_address, region.m_bytes.size( ) );
                    } ) )
                return std::unexpected(
                    std::format(
                        "patch at 0x{:X} ({} bytes) is outside the image", patch.m_address, patch.m_bytes.size( ) ) );
        }

        if ( !map_scratch( scratch.size( ) ) )
            return std::unexpected( "failed to map the scratch buffer" );

        for ( std::size_t at{ }; at < scratch.size( ); at += k_scratch_stride )
            if ( !m_machine.write( k_scratch + at, scratch.subspan( at, mapped_from( at, scratch.size( ) ) ) ) )
                return std::unexpected( "failed to write the scratch buffer" );

        // what one call has written must not change the next one, or the order of calls would matter
        if ( !m_machine.reset( ) )
            return std::unexpected( "failed to reset the image" );

        for ( const image_patch_t& patch : patches )
            if ( !m_machine.patch( patch.m_address, patch.m_bytes ) )
                return std::unexpected( std::format( "failed to patch the image at 0x{:X}", patch.m_address ) );

        // the same goes for the stack. VMProtect reads 8 bytes where it has written 4, and in two runs of a function
        // that would give two numbers no input explains
        static const std::vector< std::uint8_t > k_zeros( k_stack_size + k_page );

        if ( !m_machine.write( stack_base( ), std::span{ k_zeros }.first( stack_size( ) ) ) )
            return std::unexpected( "failed to clear the stack" );

        return { };
    }

    std::expected< void, std::string > c_emulator::set_arguments( const std::span< const std::uint64_t > arguments ) {
        if ( arguments.size( ) > k_max_arguments )
            return std::unexpected( std::format( "at most {} arguments are supported", k_max_arguments ) );

        const auto rsp{ k_entry_rsp + stack_moved( ) };

        if ( !m_machine.put( rsp, return_address( m_mode ) ) )
            return std::unexpected( "failed to write the return address" );

        // nothing of the last call may be left in a register either. in the flags that could be a trap flag, and the
        // first instruction would fail
        for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
            m_machine.set_gpr( i, 0 );

        // Unicorn runs everything in kernel mode, so popfq can clear IF, which a program cannot do. VMProtect only puts
        // back what pushfq gave it
        m_machine.set( e_register::flags, arch::k_user_flags );
        m_machine.set( e_register::x87_control, arch::k_x87_control );
        m_machine.set( e_register::mxcsr, arch::k_mxcsr );

        if ( !m_junk.empty( ) )
            write_junk( arch::k_win64.volatiles( ), m_junk );

        if ( !m_junk.empty( ) && m_mode != e_call_mode::record ) {
            write_junk( arch::c_register_set::every( ) - arch::k_win64.volatiles( ), m_junk );

            // a caller passes nothing in the arithmetic flags
            m_machine.set(
                e_register::flags,
                arch::k_user_flags | ( m_junk.number( e_junk::flags_at_entry ) & arch::k_arithmetic_flags ) );

            const auto end{ stack_base( ) + stack_size( ) };

            for ( auto k{ std::max( arguments.size( ), arch::c_calling_convention::k_registers ) };
                  rsp + arch::k_win64.stack_place( k + 1 ) <= end; ++k )
                if ( !m_machine.put( rsp + arch::k_win64.stack_place( k ), m_junk.number( e_junk::caller_frame, k ) ) )
                    return std::unexpected( "failed to write the caller's frame" );
        }

        if ( m_xmm_arguments != nullptr )
            for ( std::size_t i{ }; i < m_xmm_arguments->size( ); ++i )
                m_machine.set_xmm( i, { ( *m_xmm_arguments )[ i ], m_junk.number( e_junk::xmm_high, i ) } );

        for ( std::size_t i{ }; i < arguments.size( ); ++i )
            if ( i < arch::c_calling_convention::k_registers )
                m_machine.set_gpr( arch::k_win64.register_of( i ), arguments[ i ] );
            else if ( !m_machine.put( rsp + arch::k_win64.stack_place( i ), arguments[ i ] ) )
                return std::unexpected( "failed to stage a stack argument" );

        m_machine.set( e_register::rsp, rsp );

        return { };
    }

    std::expected< void, std::string > c_emulator::begin(
        const binary::c_rva                    rva,
        const std::span< const std::uint64_t > arguments,
        const std::span< const std::uint8_t >  scratch,
        const std::span< const image_patch_t > patches ) {
        if ( auto done{ set_memory( scratch, patches ) }; !done )
            return done;

        if ( auto done{ set_arguments( arguments ) }; !done )
            return done;

        m_run = { .m_entry = m_image.address_of( rva ) };

        return { };
    }

    c_emulator::partial_t c_emulator::call_partial(
        const binary::c_rva                    rva,
        const std::span< const std::uint64_t > arguments,
        const std::uint64_t                    max_steps,
        const std::span< std::uint8_t >        scratch,
        const std::span< const image_patch_t > patches ) {
        partial_t out{ };

        const auto failed{ [ & ]( std::string why ) {
            if ( out.m_fault.m_kind == e_fault::none )
                out.m_fault.m_kind = e_fault::setup;

            out.m_error = std::move( why );

            return std::move( out );
        } };

        entry_state_t entry{ };
        run_t         run{ };

        m_watched = 0;

        do {
            if ( auto begun{ begin( rva, arguments, scratch, patches ) }; !begun )
                return failed( std::move( begun.error( ) ) );

            entry = read_entry_state( m_machine );

            try {
                run = m_machine.run(
                    {
                        .m_from      = m_run.m_entry,
                        .m_until     = return_address( m_mode ),
                        .m_max_steps = max_steps,
                        .m_record    = m_recording,
                    } );
            }
            catch ( const passage_error_t& e ) {
                // a call is only made to throw where the way out is known. an instruction may fail anywhere, even with
                // the stack overwritten
                if ( !m_run.m_raised )
                    throw;

                return failed( e.what( ) );
            }
        } while ( run.m_again );

        auto& result{ out.m_result };

        result.m_steps    = std::move( run.m_steps );
        result.m_accesses = std::move( run.m_accesses );
        result.m_outside  = std::move( m_run.m_outside );
        result.m_handled  = m_run.m_handled;
        result.m_asked    = std::move( m_run.m_asked );

        const auto after{ read_registers( m_machine ) };
        const auto kept{ kept_since( entry, after ) };

        if ( m_run.m_left != arch::e_trap::none ) {
            result.m_lets_out = m_run.m_left == arch::e_trap::thrown;

            // an instruction whose exception nobody handles ends the run like one in a function without tables
            out.m_fault = result.m_lets_out && m_run.m_raised ? *m_run.m_raised
                                                              : fault_t{ .m_kind = e_fault::called_out,
                                                                         .m_rip  = run.m_fault.m_rip,
                                                                         .m_trap = m_run.m_left };

            take_results( result, after );

            // whoever catches the exception relies on what is its own
            if ( result.m_lets_out )
                result.m_disturbed = disturbed_since( entry, m_machine, kept, changed_process( ) );

            return failed( "it is left by an exception, or by a function that does not come back" );
        }

        if ( m_run.m_stopped_at_call ) {
            out.m_fault = { .m_kind = e_fault::called_out, .m_rip = run.m_fault.m_rip };

            return failed( "it calls " + m_called );
        }

        if ( run.m_fault.m_kind != e_fault::none ) {
            out.m_fault = run.m_fault;

            return failed( describe( run, m_machine.steps_run( ), max_steps ) );
        }

        take_results( result, after );

        result.m_kept      = kept & arch::k_win64.volatiles( );
        result.m_unset     = unset_xmms( );
        result.m_disturbed = disturbed_since( entry, m_machine, kept, changed_process( ) );

        for ( std::size_t at{ }; at < scratch.size( ); at += k_scratch_stride )
            if ( !m_machine.read( k_scratch + at, scratch.subspan( at, mapped_from( at, scratch.size( ) ) ) ) )
                return failed( "failed to read the scratch buffer back" );

        return out;
    }

} // namespace devmp::emulation
