#include "machine.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <functional>
#include <new>
#include <stdexcept>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "emulation/processor/code_memory.hpp"
#include "emulation/processor/machine_state.hpp"

namespace devmp::emulation {

    namespace {

        using state_t = c_machine::state_t;

        static_assert( k_read == UC_PROT_READ && k_write == UC_PROT_WRITE && k_execute == UC_PROT_EXEC );

        /// @brief unicorn's numbers, in the order of e_register
        constexpr std::array k_ids{ UC_X86_REG_RAX,  UC_X86_REG_RCX,    UC_X86_REG_RDX,     UC_X86_REG_RBX,
                                    UC_X86_REG_RSP,  UC_X86_REG_RBP,    UC_X86_REG_RSI,     UC_X86_REG_RDI,
                                    UC_X86_REG_R8,   UC_X86_REG_R9,     UC_X86_REG_R10,     UC_X86_REG_R11,
                                    UC_X86_REG_R12,  UC_X86_REG_R13,    UC_X86_REG_R14,     UC_X86_REG_R15,
                                    UC_X86_REG_RIP,  UC_X86_REG_RFLAGS, UC_X86_REG_GS_BASE, UC_X86_REG_FPCW,
                                    UC_X86_REG_MXCSR };

        static_assert( k_ids.size( ) == std::to_underlying( e_register::mxcsr ) + std::size_t{ 1 } );

    } // namespace

    void check( const uc_err error, const char* what ) {
        if ( error != UC_ERR_OK )
            throw std::runtime_error( std::format( "unicorn: {}: {}", what, uc_strerror( error ) ) );
    }

    int id_of( const e_register r ) noexcept {
        return k_ids[ std::to_underlying( r ) ];
    }

    std::vector< std::uint8_t > bytes_at(
        uc_engine* const uc, const binary::c_address address, const std::size_t size ) {
        std::vector< std::uint8_t > bytes( size );

        while ( !bytes.empty( ) && uc_mem_read( uc, address.value( ), bytes.data( ), bytes.size( ) ) != UC_ERR_OK )
            bytes.pop_back( );

        return bytes;
    }

    binary::c_address address_of(
        const arch::x64::operand_t& op, const binary::c_address next, const arch::gprs_t& gprs ) noexcept {
        constexpr std::uint64_t k_low_half{ 0xFFFF'FFFF };

        const auto in{ [ &gprs ]( const arch::x64::register_t& r ) -> std::uint64_t {
            const auto view{ r.gpr( ) };
            return view ? gprs[ view->m_index ] : 0;
        } };

        const auto base{ op.rip_relative( ) ? next.value( ) : in( op.m_base ) };
        const auto at{ base + in( op.m_index ) * op.m_scale + static_cast< std::uint64_t >( op.m_displacement ) };

        return binary::c_address{ op.m_address_bits == 32 ? at & k_low_half : at };
    }

    std::span< const std::uint8_t > c_machine::state_t::region_t::contents_of( const std::size_t at ) const {
        const auto rest{ m_contents.subspan( std::min( at, m_contents.size( ) ) ) };
        return rest.first( std::min< std::size_t >( rest.size( ), k_page ) );
    }

    void c_machine::state_t::fail( const uc_err error ) noexcept {
        m_error = error;
        uc_emu_stop( m_uc.get( ) );
    }

    void c_machine::state_t::raise( const std::uint32_t number ) noexcept {
        m_raised = number;
        fail( UC_ERR_EXCEPTION );
    }

    void c_machine::state_t::run_over_budget( ) noexcept {
        m_overran = true;
        uc_emu_stop( m_uc.get( ) );
    }

    bool c_machine::state_t::falls_into( const binary::c_address address ) const {
        std::array< std::uint8_t, arch::x64::k_max_length > bytes{ };

        if ( m_before.m_size == 0
             || m_before.m_size > bytes.size( )
             || m_before.m_address + m_before.m_size != address
             || uc_mem_read( m_uc.get( ), m_before.m_address.value( ), bytes.data( ), m_before.m_size ) != UC_ERR_OK )
            return false;

        const auto before{ arch::x64::decode( std::span{ bytes }.first( m_before.m_size ) ) };

        return before && before->m_flow == arch::x64::e_control_flow::none;
    }

    bool c_machine::state_t::needs_closer_look( const fault_t& fault ) {
        if ( m_options.m_mode == e_mode::record
             || !m_on_fault
             || fault.m_trap == arch::e_trap::none
             || !unmapped( fault )
             || fault.m_rip != m_block_now.m_begin
             || !m_closely_watched.insert( m_block_now.m_begin.value( ) ).second )
            return false;

        // Unicorn keeps rip up to date only for instructions that have a hook, even one that does nothing
        constexpr auto k_nothing{ +[]( uc_engine*, std::uint64_t, std::uint32_t, void* ) noexcept {} };
        add_code_hook( as_hook( k_nothing ), nullptr, m_block_now );
        return true;
    }

    bool c_machine::state_t::goes_on_after( const fault_t& fault ) noexcept {
        auto handled{ false };

        if ( fault.m_trap != arch::e_trap::none && m_on_fault )
            guarded( [ & ] { handled = m_on_fault( fault ); } );

        if ( !handled || m_thrown )
            return false;

        m_error  = UC_ERR_OK;
        m_raised = std::nullopt;
        m_before = { };

        m_run->m_fault = { };

        return true;
    }

    void c_machine::state_t::ask_about( access_t access ) noexcept {
        if ( m_stage != e_failing::sought )
            return;

        access.m_step = static_cast< std::uint32_t >( m_count );

        if ( access.continues( std::exchange( m_last_access, access ) ) )
            return;

        guarded( [ & ] {
            if ( !m_is_to_fail( access ) )
                return;

            m_failing = { m_count - 1, m_instruction, access };
            m_stage   = e_failing::found;
            uc_emu_stop( m_uc.get( ) );
        } );
    }

    void c_machine::state_t::note_changed_page( const binary::c_address page ) {
        m_scanned.clear( );

        if ( !std::ranges::contains( m_changed_code, page ) )
            m_changed_code.push_back( page );
    }

    void c_machine::state_t::find_changed_code( ) {
        // there is nothing to compare with behind the contents of a region
        const auto is_known{ [ this ]( const range_t& code ) {
            return std::ranges::any_of( m_regions, [ &code ]( const region_t& r ) {
                return code.m_begin >= r.m_address && code.m_end <= r.m_address + r.m_contents.size( );
            } );
        } };

        m_changed_code_lost = m_changed_code_lost || !std::ranges::all_of( m_code, is_known );

        for ( const auto& r : m_regions )
            for ( const auto at : r.m_memory.written( ) ) {
                const auto page{ r.m_address + at };
                const auto contents{ r.contents_of( at ) };

                if ( std::ranges::any_of(
                         m_code, [ page ]( const range_t& code ) { return code.meets( page, page + k_page ); } )
                     && !std::ranges::equal( r.m_memory.bytes( ).subspan( at, contents.size( ) ), contents ) )
                    note_changed_page( page );
            }
    }

    bool c_machine::state_t::drop_translated( const range_t& code ) const noexcept {
        return uc_ctl_remove_cache( m_uc.get( ), code.m_begin.value( ), code.m_end.value( ) ) == UC_ERR_OK;
    }

    void c_machine::state_t::add_hook( const int type, void* const f ) {
        uc_hook h{ };
        check( uc_hook_add( m_uc.get( ), &h, type, f, this, 1, 0 ), "add hook" );
    }

    void c_machine::state_t::add_code_hook( void* const f, void* const user, const range_t& range ) const {
        uc_hook    h{ };
        const auto last{ range.m_end - 1U };
        check(
            uc_hook_add( m_uc.get( ), &h, UC_HOOK_CODE, f, user, range.m_begin.value( ), last.value( ) ),
            "add code hook" );

        // blocks that are translated already would not call it
        if ( !drop_translated( range ) )
            throw std::runtime_error( "unicorn: drop translated code" );
    }

    std::uint32_t c_machine::state_t::block_steps( const binary::c_address address, const std::uint32_t size ) {
        const auto key{ block_key( address, size ) };

        if ( const auto known{ m_block_steps.find( key ) }; known != m_block_steps.end( ) )
            return known->second;

        std::vector< std::uint8_t > bytes( size );
        std::uint32_t               steps{ };

        if ( size == 0 || uc_mem_read( m_uc.get( ), address.value( ), bytes.data( ), bytes.size( ) ) != UC_ERR_OK )
            steps = 1;
        else
            for ( std::size_t at{ }; at < bytes.size( ); ) {
                const auto instruction{ arch::x64::decode( std::span{ bytes }.subspan( at ) ) };

                ++steps; // whatever cannot be decoded is one more, together with the rest of the block

                // behind an instruction for the host another block starts
                if ( !instruction || instruction->m_avx )
                    break;

                at += instruction->m_length;
            }

        m_block_steps.emplace( key, steps );

        return steps;
    }

    namespace {

        /// @brief whether a callback sends the run elsewhere instead of to the instruction at @p address
        [[nodiscard]] bool is_redirected(
            const state_t::jump_callback_t& callback,
            const binary::c_address         address,
            const std::uint32_t             size ) noexcept {
            auto& s{ *callback.m_state };
            auto  out{ false };

            s.guarded( [ & ] {
                const auto is_jump{ !s.falls_into( address ) };
                const auto before{ std::exchange( s.m_before, { .m_address = address, .m_size = size } ) };

                if ( !is_jump )
                    return;

                if ( const auto to{ callback.m_f(
                         address, before.m_size != 0 ? std::optional{ before.m_address } : std::nullopt ) } ) {
                    // written in a hook, rip makes Unicorn leave its block and go on there
                    const auto rip{ to->value( ) };
                    uc_reg_write( s.m_uc.get( ), UC_X86_REG_RIP, &rip );
                    out = true;
                }
            } );

            return out;
        }

        [[nodiscard]] step_t step_at( uc_engine* const uc, const binary::c_address address, const std::uint32_t size ) {
            step_t step{ };

            step.m_address = address;
            step.m_length  = static_cast< std::uint8_t >( std::min< std::size_t >( size, step.m_bytes.size( ) ) );

            uc_mem_read( uc, address.value( ), step.m_bytes.data( ), step.m_length );

            // one batch instead of sixteen calls, since this runs for every instruction
            std::array< int, arch::k_gpr_count >   ids{ };
            std::array< void*, arch::k_gpr_count > values{ };

            for ( std::size_t i{ }; i < arch::k_gpr_count; ++i ) {
                ids[ i ]    = k_ids[ i ];
                values[ i ] = &step.m_gpr[ i ];
            }

            uc_reg_read_batch( uc, ids.data( ), values.data( ), static_cast< int >( arch::k_gpr_count ) );
            return step;
        }

        void on_code( uc_engine* uc, const std::uint64_t at, const std::uint32_t size, void* user ) noexcept {
            auto&                   s{ *static_cast< state_t* >( user ) };
            const binary::c_address address{ at };

            if ( s.m_run == nullptr )
                return;

            for ( const auto& callback : s.m_jump_callbacks )
                if ( callback.m_range.meets( address, address + 1 ) && is_redirected( callback, address, size ) )
                    return;

            s.m_instruction = address;

            if ( s.m_stage == state_t::e_failing::expected && s.m_failing && s.m_count == s.m_failing->m_step ) {
                s.m_stage = state_t::e_failing::reached;

                uc_emu_stop( uc );
                return;
            }

            if ( s.m_count++ >= s.m_max_steps ) {
                s.run_over_budget( );
                return;
            }

            if ( s.m_record )
                s.guarded( [ & ] { s.m_run->m_steps.push_back( step_at( uc, address, size ) ); } );

            // by index, because a callback may add another one
            for ( std::size_t i{ }; i < s.m_running_callbacks.size( ); ++i )
                if ( const auto& callback{ s.m_running_callbacks[ i ] };
                     callback.m_range.meets( address, address + 1 ) )
                    s.guarded( [ & ] { callback.m_f( address ); } );
        }

        // where steps are counted by blocks, only the addresses with callbacks have a hook

        void on_running_callback( uc_engine*, const std::uint64_t at, const std::uint32_t, void* user ) noexcept {
            const auto& callback{ *static_cast< const state_t::running_callback_t* >( user ) };

            if ( callback.m_state->m_run != nullptr )
                callback.m_state->guarded( [ & ] { callback.m_f( binary::c_address{ at } ); } );
        }

        void on_jump_callback( uc_engine*, const std::uint64_t at, const std::uint32_t size, void* user ) noexcept {
            const auto& callback{ *static_cast< const state_t::jump_callback_t* >( user ) };

            if ( callback.m_state->m_run != nullptr )
                std::ignore = is_redirected( callback, binary::c_address{ at }, size );
        }

        void on_counted_block( uc_engine*, const std::uint64_t at, const std::uint32_t size, void* user ) noexcept {
            auto&                   s{ *static_cast< state_t* >( user ) };
            const binary::c_address address{ at };

            if ( s.m_run == nullptr )
                return;

            s.m_block_now = { address, address + size };
            s.guarded( [ & ] {
                if ( s.finds_host_instructions( address, size ) )
                    return;

                const auto steps{ s.m_options.m_mode == e_mode::count_blocks ? 1U : s.block_steps( address, size ) };

                if ( s.m_count + steps > s.m_max_steps ) {
                    s.run_over_budget( );
                    return;
                }

                s.m_count += steps;

                if ( s.m_on_block )
                    s.m_on_block( address );
            } );
        }

        void on_recorded_block( uc_engine*, const std::uint64_t at, const std::uint32_t size, void* user ) noexcept {
            auto&                   s{ *static_cast< state_t* >( user ) };
            const binary::c_address address{ at };

            if ( s.m_run == nullptr )
                return;

            s.guarded( [ & ] {
                if ( !s.finds_host_instructions( address, size ) && s.m_on_block )
                    s.m_on_block( address );
            } );
        }

        [[nodiscard]] e_fault fault_of( const uc_mem_type type ) noexcept {
            switch ( type ) {
                case UC_MEM_READ_UNMAPPED:  return e_fault::unmapped_read;
                case UC_MEM_WRITE_UNMAPPED: return e_fault::unmapped_write;
                default:                    return e_fault::unmapped_fetch;
            }
        }

        /// @brief the address as the program has it. Unicorn cuts it to 52 bits, but the processor only takes addresses
        ///        whose upper bits are all the same
        [[nodiscard]] binary::c_address whole( const std::uint64_t address ) noexcept {
            constexpr int k_cut{ 64 - 52 };
            return binary::c_address{
                static_cast< std::uint64_t >( static_cast< std::int64_t >( address << k_cut ) >> k_cut ) };
        }

        void on_system_call_hook( uc_engine*, void* user ) noexcept {
            auto& s{ *static_cast< state_t* >( user ) };

            if ( s.m_run != nullptr )
                s.guarded( [ & ] { s.m_on_system_call( ); } );
        }

        void on_interrupt_hook( uc_engine*, const std::uint32_t number, void* user ) noexcept {
            auto& s{ *static_cast< state_t* >( user ) };

            if ( s.m_run == nullptr )
                return;

            if ( s.m_on_interrupt )
                s.guarded( [ & ] { s.m_on_interrupt( number ); } );
            else
                s.raise( number );
        }

    } // namespace

    /// @note runs before the access: the value of a write comes with the call, that of a read is still in memory
    void on_memory(
        uc_engine*          uc,
        const uc_mem_type   type,
        const std::uint64_t at,
        const int           size,
        const std::int64_t  value,
        void*               user ) noexcept {
        auto&                   s{ *static_cast< state_t* >( user ) };
        const binary::c_address address{ at };
        const auto              width{ static_cast< std::size_t >( size ) };

        if ( s.m_run == nullptr )
            return;

        // the next reset puts the code back, but uc_mem_write does not make Unicorn translate it again. that is so
        // whether anything is recorded or not
        if ( type == UC_MEM_WRITE && std::ranges::any_of( s.m_code, [ & ]( const auto& code ) {
                 return code.meets( address, address + width );
             } ) ) {
            try {
                s.note_changed_page( address.align_down( k_page ) );
            }
            catch ( const std::bad_alloc& ) {
                s.m_changed_code_lost = true;
            }
        }

        access_t access{ .m_size    = static_cast< std::uint8_t >( size ),
                         .m_write   = type == UC_MEM_WRITE,
                         .m_address = address };

        s.ask_about( access );

        if ( !s.m_record || s.m_run->m_steps.empty( ) )
            return;

        access.m_step = static_cast< std::uint32_t >( s.m_run->m_steps.size( ) - 1 );

        if ( width <= sizeof( access.m_value ) ) {
            if ( access.m_write )
                access.m_value = static_cast< std::uint64_t >( value )
                               & ( width == sizeof( value ) ? ~0ULL : ( 1ULL << ( width * 8 ) ) - 1 );
            else
                uc_mem_read( uc, at, &access.m_value, width );
        }

        s.guarded( [ & ] { s.m_run->m_accesses.push_back( access ); } );
    }

    /// @return false: nothing gets mapped on demand, the run ends
    bool on_unmapped(
        uc_engine*,
        const uc_mem_type   type,
        const std::uint64_t at,
        const int           size,
        const std::int64_t,
        void* user ) noexcept {
        auto& s{ *static_cast< state_t* >( user ) };

        if ( s.m_run != nullptr )
            s.m_run->m_fault = { .m_kind    = fault_of( type ),
                                 .m_address = whole( at ),
                                 .m_size    = static_cast< std::uint32_t >( size ) };

        return false;
    }

    c_machine::c_machine( const machine_options_t& options ) : m_state{ std::make_unique< state_t >( ) } {
        auto&      s{ *m_state };
        uc_engine* opened{ };

        commit_code_memory( );

        check( uc_open( UC_ARCH_X86, UC_MODE_64, &opened ), "open" );
        s.m_uc.reset( opened );
        s.m_options = options;

        // once for the life of the machine. adding and removing hooks around every run makes Unicorn leak until it
        // crashes
        if ( options.m_mode == e_mode::record ) {
            s.add_hook( UC_HOOK_CODE, as_hook( &on_code ) );
            s.add_hook( UC_HOOK_BLOCK, as_hook( &on_recorded_block ) );
            s.add_hook( UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, as_hook( &on_memory ) );
        }
        else {
            s.add_hook( UC_HOOK_BLOCK, as_hook( &on_counted_block ) );
        }

        s.add_hook( UC_HOOK_MEM_UNMAPPED, as_hook( &on_unmapped ) );
        s.add_hook( UC_HOOK_INTR, as_hook( &on_interrupt_hook ) );

        s.m_clock = { &s.m_count, options.m_cycles_per_step, options.m_computer.m_clock };

        if ( !hook_cpuid( opened, options.m_computer.m_processor ) || !hook_rdtsc( opened, &s.m_clock ) )
            throw std::runtime_error( "unicorn: add cpuid or rdtsc hook" );
    }

    c_machine::~c_machine( ) = default;

    bool c_machine::map( const binary::c_address address, const std::uint64_t size, const std::uint32_t use ) {
        return uc_mem_map( m_state->m_uc.get( ), address.value( ), size, use ) == UC_ERR_OK;
    }

    bool c_machine::map(
        const binary::c_address address, const std::span< const std::uint8_t > contents, const std::uint32_t use ) {
        state_t::region_t region{ address, contents, c_watched_memory{ page_up( contents.size( ) ) } };
        const auto        memory{ region.m_memory.bytes( ) };

        // zeroes are there already, and a page nobody touches takes no memory
        for ( std::size_t at{ }; at < contents.size( ); at += k_page )
            if ( const auto page{ region.contents_of( at ) }; std::ranges::any_of( page, std::identity{ } ) )
                std::ranges::copy( page, memory.subspan( at ).begin( ) );

        region.m_memory.forget( );

        // kept before Unicorn gets a pointer to its memory
        m_state->m_regions.push_back( std::move( region ) );

        if ( uc_mem_map_ptr( m_state->m_uc.get( ), address.value( ), memory.size( ), use, memory.data( ) )
             == UC_ERR_OK )
            return true;

        m_state->m_regions.pop_back( );

        return false;
    }

    bool c_machine::map_filled(
        const binary::c_address address,
        const std::uint64_t     size,
        const std::uint8_t      filler,
        const std::uint32_t     use ) {
        return map( address, size, use ) && write( address, std::vector< std::uint8_t >( size, filler ) );
    }

    bool c_machine::unmap( const binary::c_address address, const std::uint64_t size ) {
        return uc_mem_unmap( m_state->m_uc.get( ), address.value( ), size ) == UC_ERR_OK;
    }

    void c_machine::add_code( const binary::c_address begin, const binary::c_address end ) {
        m_state->m_code.emplace_back( begin, end );
    }

    bool c_machine::reset( ) {
        auto& s{ *m_state };

        for ( auto& r : s.m_regions ) {
            for ( const auto at : r.m_memory.written( ) ) {
                std::array< std::uint8_t, k_page > page{ };
                std::ranges::copy( r.contents_of( at ), page.begin( ) );

                // through Unicorn, which has to know when code changes
                if ( !write( r.m_address + at, page ) )
                    return false;
            }

            r.m_memory.forget( );
        }

        // translated blocks survive a run and a write, so changed code would run as it was before
        const auto drop{ [ &s ]( const state_t::range_t& code ) { return s.drop_translated( code ); } };

        if ( s.m_changed_code_lost && !std::ranges::all_of( s.m_code, drop ) )
            return false;

        if ( !std::ranges::all_of( s.m_changed_code, [ & ]( const binary::c_address page ) {
                 return drop( { page, page + k_page } );
             } ) )
            return false;

        if ( s.m_changed_code_lost || !s.m_changed_code.empty( ) )
            s.m_scanned.clear( );

        s.m_changed_code_lost = false;
        s.m_changed_code.clear( );

        return true;
    }

    std::vector< binary::c_address > c_machine::written_pages( ) const {
        std::vector< binary::c_address > out{ };

        for ( const auto& r : m_state->m_regions )
            for ( const auto at : r.m_memory.written( ) )
                out.push_back( r.m_address + at );

        return out;
    }

    bool c_machine::write( const binary::c_address address, const std::span< const std::uint8_t > bytes ) {
        return bytes.empty( )
            || uc_mem_write( m_state->m_uc.get( ), address.value( ), bytes.data( ), bytes.size( ) ) == UC_ERR_OK;
    }

    bool c_machine::patch( const binary::c_address address, const std::span< const std::uint8_t > bytes ) {
        auto& s{ *m_state };

        if ( !write( address, bytes ) )
            return false;

        for ( const auto& [ begin, end ] : s.m_code ) {
            const auto from{ std::max( begin, address ) };
            const auto to{ std::min( end, address + bytes.size( ) ) };

            if ( from >= to )
                continue;

            for ( auto page{ from.align_down( k_page ) }; page < to; page += k_page ) {
                if ( !s.drop_translated( { page, page + k_page } ) )
                    return false;

                s.note_changed_page( page );
            }
        }

        return true;
    }

    bool c_machine::read( const binary::c_address address, const std::span< std::uint8_t > bytes ) const {
        return bytes.empty( )
            || uc_mem_read( m_state->m_uc.get( ), address.value( ), bytes.data( ), bytes.size( ) ) == UC_ERR_OK;
    }

    std::uint64_t c_machine::reg( const e_register r ) const {
        std::uint64_t value{ };
        uc_reg_read( m_state->m_uc.get( ), id_of( r ), &value );
        return value;
    }

    void c_machine::set( const e_register r, const std::uint64_t value ) {
        uc_reg_write( m_state->m_uc.get( ), id_of( r ), &value );
    }

    arch::gprs_t c_machine::gprs( ) const {
        arch::gprs_t out{ };

        for ( std::size_t i{ }; i < out.size( ); ++i )
            out[ i ] = gpr( i );

        return out;
    }

    xmm_t c_machine::xmm( const std::size_t i ) const {
        xmm_t value{ };
        uc_reg_read( m_state->m_uc.get( ), UC_X86_REG_XMM0 + static_cast< int >( i ), value.data( ) );
        return value;
    }

    void c_machine::set_xmm( const std::size_t i, const xmm_t& value ) {
        uc_reg_write( m_state->m_uc.get( ), UC_X86_REG_XMM0 + static_cast< int >( i ), value.data( ) );
    }

    std::array< xmm_t, arch::k_xmm_count > c_machine::xmms( ) const {
        std::array< xmm_t, arch::k_xmm_count > out{ };

        for ( std::size_t i{ }; i < out.size( ); ++i )
            out[ i ] = xmm( i );

        return out;
    }

    arch::register_arguments_t< std::uint64_t > c_machine::register_arguments(
        const arch::c_calling_convention& convention ) const {
        arch::register_arguments_t< std::uint64_t > out{ };

        for ( std::size_t i{ }; i < out.size( ); ++i )
            out[ i ] = gpr( convention.register_of( i ) );

        return out;
    }

    void c_machine::on_run_at( const binary::c_address begin, const binary::c_address end, callback_t f ) {
        auto& s{ *m_state };
        auto& callback{ s.m_running_callbacks.emplace_back( &s, state_t::range_t{ begin, end }, std::move( f ) ) };

        // Unicorn only calls a code hook inside of its range, all other blocks still run chained
        if ( s.m_options.m_mode != e_mode::record )
            s.add_code_hook( as_hook( &on_running_callback ), &callback, callback.m_range );
    }

    void c_machine::on_jump_into( const binary::c_address begin, const binary::c_address end, redirect_t f ) {
        auto& s{ *m_state };
        auto& callback{ s.m_jump_callbacks.emplace_back( &s, state_t::range_t{ begin, end }, std::move( f ) ) };

        if ( s.m_options.m_mode != e_mode::record )
            s.add_code_hook( as_hook( &on_jump_callback ), &callback, callback.m_range );
    }

    void c_machine::on_block( callback_t f ) {
        m_state->m_on_block = std::move( f );
    }

    void c_machine::on_system_call( std::function< void( ) > f ) {
        auto&      s{ *m_state };
        const auto is_first{ !s.m_on_system_call };

        s.m_on_system_call = std::move( f );

        if ( uc_hook h{ }; is_first )
            check(
                uc_hook_add(
                    s.m_uc.get( ), &h, UC_HOOK_INSN, as_hook( &on_system_call_hook ), &s, 1, 0, UC_X86_INS_SYSCALL ),
                "add system call hook" );
    }

    void c_machine::on_interrupt( std::function< void( std::uint32_t ) > f ) {
        m_state->m_on_interrupt = std::move( f );
    }

    void c_machine::on_fault( std::function< bool( const fault_t& ) > f ) {
        m_state->m_on_fault = std::move( f );
    }

    void c_machine::fail_at( std::function< bool( const access_t& ) > is_it ) {
        m_state->m_is_to_fail = std::move( is_it );
        m_state->m_failing.reset( );
    }

    void c_machine::record_now( ) noexcept {
        m_state->m_record = m_state->m_options.m_mode == e_mode::record;
    }

    void c_machine::stop( ) {
        if ( m_state->m_run != nullptr )
            m_state->m_run->m_stopped = true;

        uc_emu_stop( m_state->m_uc.get( ) );
    }

    std::uint64_t c_machine::steps_run( ) const noexcept {
        return m_state->m_count;
    }

    run_t c_machine::run( const run_options_t& options ) {
        auto& s{ *m_state };
        run_t out{ };

        s.m_run         = &out;
        s.m_max_steps   = options.m_max_steps;
        s.m_count       = 0;
        s.m_record      = options.m_record && s.m_options.m_mode == e_mode::record;
        s.m_overran     = false;
        s.m_before      = { };
        s.m_thrown      = nullptr;
        s.m_error       = UC_ERR_OK;
        s.m_raised      = std::nullopt;
        s.m_last_access = { };
        s.m_block_steps.clear( );
        s.m_host_found.clear( );

        if ( s.m_failing )
            s.m_stage = state_t::e_failing::expected;
        else
            s.m_stage = s.m_is_to_fail ? state_t::e_failing::sought : state_t::e_failing::nothing;

        for ( auto from{ options.m_from };; from = address_in( e_register::rip ) ) {
            const auto error{ uc_emu_start( s.m_uc.get( ), from.value( ), options.m_until.value( ), 0, 0 ) };

            if ( s.m_thrown )
                break;

            if ( error == UC_ERR_OK && !s.m_host_found.empty( ) ) {
                s.hook_host_instructions( );
                continue;
            }

            const auto fault{ ended_or_failed( error != UC_ERR_OK ? error : s.m_error, options.m_until ) };

            out.m_fault = fault.value_or( fault_t{ } );
            out.m_again = !fault || s.needs_closer_look( *fault );

            if ( out.m_again || !s.goes_on_after( out.m_fault ) )
                break;
        }

        s.m_run = nullptr;

        if ( s.m_options.m_mode != e_mode::record && !s.m_code.empty( ) ) {
            try {
                s.find_changed_code( );
            }
            catch ( const std::bad_alloc& ) {
                s.m_changed_code_lost = true;
            }
        }

        if ( s.m_thrown )
            std::rethrow_exception( s.m_thrown );

        return out;
    }

    std::optional< fault_t > c_machine::ended_or_failed( const int error, const binary::c_address until ) {
        auto& s{ *m_state };

        if ( s.m_stage == state_t::e_failing::found )
            return std::nullopt;

        if ( s.m_stage != state_t::e_failing::reached )
            return ended_by( error, until );

        s.m_stage = state_t::e_failing::nothing;

        const auto rip{ address_in( e_register::rip ) };

        // another input or other code since: the access has to be looked for again
        if ( !s.m_failing || rip != s.m_failing->m_rip ) {
            s.m_failing.reset( );
            return std::nullopt;
        }

        const auto& access{ s.m_failing->m_access };
        return fault_t{ .m_kind    = access.m_write ? e_fault::unmapped_write : e_fault::unmapped_read,
                        .m_address = access.m_address,
                        .m_size    = access.m_size,
                        .m_rip     = rip,
                        .m_trap    = access.m_write ? arch::e_trap::write : arch::e_trap::read,
                        .m_code    = static_cast< std::uint32_t >( access.m_address.value( ) ) };
    }

    fault_t c_machine::ended_by( const int error, const binary::c_address until ) const {
        const auto& s{ *m_state };
        auto        out{ s.m_run->m_fault };

        out.m_rip = address_in( e_register::rip );

        if ( out.m_kind == e_fault::out_of_memory )
            return out;

        if ( error != UC_ERR_OK ) {
            s.m_run->m_reason = uc_strerror( static_cast< uc_err >( error ) );

            if ( !unmapped( out ) ) {
                out.m_kind = e_fault::cpu_exception;
                out.m_trap = trap_at( out.m_rip, s.m_raised );
                out.m_code = static_cast< std::uint32_t >( reg( e_register::rcx ) );
            }
            else if ( out.m_kind != e_fault::unmapped_fetch
                      && out.m_address < binary::c_address{ arch::k_lowest_mapped } ) {
                out.m_trap = out.m_kind == e_fault::unmapped_read ? arch::e_trap::read : arch::e_trap::write;
                out.m_code = static_cast< std::uint32_t >( out.m_address.value( ) );
            }
        }
        else if ( s.m_overran ) {
            out.m_kind = e_fault::step_limit;
        }
        else if ( !s.m_run->m_stopped && out.m_rip != until ) {
            // from the third division without a result on, Unicorn just stops there and reports nothing
            out.m_trap = division_at( out.m_rip );
            out.m_kind = out.m_trap != arch::e_trap::none ? e_fault::cpu_exception : e_fault::not_returned;
        }

        return out;
    }

    arch::e_trap c_machine::trap_at( const binary::c_address rip, const std::optional< std::uint32_t > raised ) const {
        if ( !raised )
            return arch::x64::trap_of( bytes_at( m_state->m_uc.get( ), rip, arch::x64::k_longest_trap ) );

        // the number says little about a division: for Unicorn no exception is ever handled, so the second one is a
        // double fault
        const auto trap{ arch::x64::trap_of_int( *raised ) };
        return trap != arch::e_trap::none ? trap : division_at( rip );
    }

    arch::e_trap c_machine::division_at( const binary::c_address rip ) const {
        using enum arch::x64::e_mnemonic;
        const auto i{ arch::x64::decode( bytes_at( m_state->m_uc.get( ), rip, arch::x64::k_max_length ) ) };

        if ( !i || ( i->m_mnemonic != div && i->m_mnemonic != idiv ) )
            return arch::e_trap::none;

        return value_of( i->m_operands[ 0 ], rip + i->m_length ) == 0U ? arch::e_trap::divide
                                                                       : arch::e_trap::divide_overflow;
    }

    std::optional< std::uint64_t > c_machine::value_of(
        const arch::x64::operand_t& op, const binary::c_address next ) const {
        const auto mask{ op.m_size >= 64 ? ~std::uint64_t{ } : ( std::uint64_t{ 1 } << op.m_size ) - 1 };

        if ( op.m_kind == arch::x64::e_operand_kind::reg ) {
            const auto view{ op.m_register.gpr( ) };
            return view ? gpr( view->m_index ) >> view->m_bit_offset & mask : 0;
        }

        return get< std::uint64_t >( address_of( op, next, gprs( ) ) ).transform( [ mask ]( const std::uint64_t word ) {
            return word & mask;
        } );
    }

} // namespace devmp::emulation
