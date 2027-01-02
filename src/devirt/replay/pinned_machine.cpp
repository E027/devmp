#include "pinned_machine.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <ranges>
#include <string>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/execute.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/operations.hpp"
#include "devirt/replay/effects.hpp"
#include "diagnostics/profile.hpp"
#include "emulation/processor/layout.hpp"
#include "symbolic/expr/value_set.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::replay {

    using arch::k_gpr_count;
    using arch::k_rcx;
    using arch::k_rsp;
    using arch::k_word;
    using arch::x64::e_mnemonic;
    using arch::x64::e_operand_kind;
    using arch::x64::instruction_t;
    using arch::x64::operand_t;
    using symbolic::c_value;
    using symbolic::e_kind;
    using symbolic::id_t;

    namespace {

        constexpr std::size_t k_max_region_cells{ 256 };
        constexpr std::size_t k_max_stack_cells{ 64 };
        constexpr std::size_t k_max_constants{ 16 };

        [[nodiscard]] std::uint64_t scale_of( const operand_t& op ) noexcept {
            return op.m_scale != 0 ? op.m_scale : 1U;
        }

        [[nodiscard]] bool is_indirect( const instruction_t& dec ) {
            return dec.m_operand_count != 0 && dec.m_operands[ 0 ].m_kind != e_operand_kind::immediate;
        }

        /// @brief whether the operand of @p dec is only the start of a string of bits, and the number of the bit moves
        ///        the address too
        [[nodiscard]] bool is_bit_string( const instruction_t& dec ) {
            return std::ranges::contains(
                std::array{ e_mnemonic::bts, e_mnemonic::btr, e_mnemonic::btc }, dec.m_mnemonic );
        }

    } // namespace

    c_pinned_machine::c_pinned_machine(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        const pinned_seed_t&        seed,
        symbolic::bindings_t&       values )
        : c_machine_base{ arena },
          m_image{ image },
          m_path{ seed.m_path_constraints },
          m_regions{ seed.m_regions },
          m_page_in_cells{ seed.m_page_in_cells },
          m_effects{ seed.m_effects },
          m_values{ values },
          m_taken{ seed.m_consumption } {
        m_memory    = seed.m_memory;
        m_entry_rsp = seed.m_entry_rsp;
        m_xmm       = seed.m_initial_xmm;

        seed_registers( arch::k_gpr_names, seed.m_fixed, seed.m_initial );

        if ( seed.m_initial_cells != nullptr )
            m_cells = *seed.m_initial_cells;

        if ( seed.m_initial_flags )
            m_flags = *seed.m_initial_flags;

        if ( seed.m_overlay != nullptr )
            for ( const auto& [ at, e ] : *seed.m_overlay )
                m_cells.store( at, e, m_arena.at( e ).m_width );

        m_flags_of_caller = seed.m_trace_base == 0 && !m_flags.m_known;

        take_first_registers( seed );
    }

    void c_pinned_machine::enter(
        const emulation::step_t&                     step,
        const std::uint32_t                          at,
        const std::span< const emulation::access_t > accesses,
        const std::optional< binary::c_address >     next ) {
        m_registers = step.m_gpr;
        m_accesses  = accesses;
        m_address   = step.m_address;
        m_length    = step.m_length;
        m_next      = next;

        m_stored.clear( );
        m_taken.enter( at, accesses );

        pin_value( m_gpr[ k_rsp ], step.m_gpr[ k_rsp ], m_rsp_pins );

        m_gpr[ k_rsp ] = m_arena.constant( step.m_gpr[ k_rsp ], k_word );

        take_gpr( k_rsp );
    }

    void c_pinned_machine::begin( const instruction_t& dec ) {
        m_cur_dec = &dec;

        if ( m_effects == nullptr )
            return;

        m_effects->stack_at( stack_top( ), m_cells );

        for ( const auto& access : m_accesses )
            if ( !access.m_write )
                m_effects->read( access.m_address, access.m_size );
    }

    void c_pinned_machine::arrive( const std::size_t path_before ) {
        auto registers{ m_gpr.values( ) };

        m_effects->arrive( registers, m_xmm, m_registers, path_before, m_cells, m_values );

        for ( std::size_t r{ }; r < k_gpr_count; ++r )
            m_gpr[ r ] = registers[ r ];

        m_flags           = { };
        m_flags_of_caller = false;
    }

    void c_pinned_machine::call_outside( const emulation::step_t& after ) {
        const auto target{ std::exchange( m_called, symbolic::k_none ) };
        auto       registers{ m_gpr.values( ) };

        m_effects->call( target, registers, m_xmm, after.m_gpr, m_path->size( ), m_cells, m_values );

        for ( std::size_t r{ }; r < k_gpr_count; ++r )
            if ( arch::k_win64.volatiles( ).has_gpr( r ) )
                m_gpr[ r ] = registers[ r ];

        if ( m_effects->error( ).empty( ) )
            m_flags = arch::x64::flags_in( { m_arena, m_effects->flags_left( m_values ) } );

        m_flags_of_caller = false;
    }

    bool c_pinned_machine::took_branch( const instruction_t& dec, const binary::c_address went_to ) {
        if ( m_path == nullptr
             || dec.m_flow != arch::x64::e_control_flow::conditional_branch
             || dec.m_operand_count == 0
             || dec.m_operands[ 0 ].m_kind != e_operand_kind::immediate )
            return true;

        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::path_cond };
        const auto                          fall_to{ m_address + m_length };
        const auto taken_to{ fall_to + static_cast< std::uint64_t >( dec.m_operands[ 0 ].m_immediate ) };

        if ( taken_to == fall_to )
            return true;

        const auto  taken{ went_to == taken_to };
        const auto  cond{ condition( dec.m_condition ).as( 1 ) };
        const auto& known{ m_arena.at( cond.id( ) ) };

        if ( known.m_kind == e_kind::constant )
            return ( ( known.m_value & 1 ) != 0 ) == taken;

        m_path->push_back( ( taken ? cond : cond ^ 1 ).id( ) );

        return true;
    }

    bool c_pinned_machine::took_repetition( const instruction_t& dec ) {
        if ( m_path == nullptr || !arch::x64::repeats( dec ).value_or( false ) )
            return true;

        const c_value left{ m_arena, m_gpr[ k_rcx ] };
        const auto    was{ m_registers[ k_rcx ] };

        take_gpr( k_rcx );

        // the last repetition has a condition of its own, because the merge cannot take two at one step
        if ( !left.constant( ) ) {
            if ( was == 1 )
                m_path->push_back( left.equals( 1 ).id( ) );
            else
                m_path->push_back( ( was != 0 ? left.differs( 0 ) : left.equals( 0 ) ).id( ) );
        }

        return was != 0;
    }

    void c_pinned_machine::end_at( const instruction_t& dec, const binary::c_address at ) {
        m_effects->set_end( m_arena.constant( at.value( ), k_word ) );

        for ( const auto& op : dec.operands( ) )
            if ( op.m_kind == e_operand_kind::memory && address_in_run( op ) == at )
                m_effects->set_end( address_of( op, at ) );
    }

    bool c_pinned_machine::is_atomic( const instruction_t& dec ) const {
        if ( dec.m_mnemonic == e_mnemonic::mfence || dec.m_mnemonic == e_mnemonic::sfence )
            return true;

        // xchg with memory is locked without the prefix. the VM also locks some of its accesses to the stack
        return ( dec.m_locked || dec.m_mnemonic == e_mnemonic::xchg )
            && std::ranges::any_of( m_accesses, []( const emulation::access_t& a ) {
                   return !emulation::c_emulator::in_stack( a.m_address );
               } );
    }

    bool c_pinned_machine::writes_to_thread( const instruction_t& dec ) const {
        return dec.m_segment != arch::x64::e_segment::none
            && std::ranges::any_of( m_accesses, []( const emulation::access_t& a ) {
                   return a.m_write && !emulation::c_emulator::in_stack( a.m_address );
               } );
    }

    bool c_pinned_machine::has_known_answer( const instruction_t& dec ) {
        if ( !m_image.has_run( ) )
            return false;

        if ( dec.m_mnemonic != e_mnemonic::cpuid )
            return dec.m_mnemonic == e_mnemonic::rdtsc;

        const auto asked{ [ this ]( const std::size_t r ) {
            return m_arena.constant_of( read_reg( { static_cast< std::uint8_t >( r ), 32, 0 } ) );
        } };

        const auto leaf{ asked( arch::k_rax ) };
        const auto has_subleaves{
            leaf && ( *leaf == 4 || *leaf == 7 || ( *leaf >= 0xB && *leaf < 0x8000'0000 ) || *leaf >= 0x8000'001D ) };

        return leaf && ( !has_subleaves || asked( k_rcx ) );
    }

    void c_pinned_machine::take_answer( const instruction_t& dec, const arch::gprs_t& after ) {
        for ( std::size_t r{ }; r < k_gpr_count; ++r )
            if ( dec.m_writes.m_registers.has_gpr( r ) )
                m_gpr[ r ] = m_arena.constant( after[ r ], k_word );

        m_taken.unrepeatable( );
    }

    void c_pinned_machine::execute( const instruction_t& dec, const bool does_something ) {
        if ( does_something ) {
            const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::semantics };

            arch::x64::execute_instruction( *this, dec );
        }

        if ( const auto& w{ dec.m_writes }; w.m_cf || w.m_pf || w.m_af || w.m_zf || w.m_sf || w.m_of )
            m_flags_of_caller = false;
    }

    const arch::x64::byte_cell_t* c_pinned_machine::stored( const binary::c_address at ) const {
        return std::ranges::contains( m_stored, at ) ? m_cells.find( at ) : nullptr;
    }

    std::optional< binary::c_address > c_pinned_machine::stored_alone( ) const {
        const auto at{ std::ranges::find_if_not( m_stored, [ & ]( const binary::c_address byte ) {
            return std::ranges::any_of( m_accesses, [ byte ]( const emulation::access_t& access ) {
                return access.m_write && access.covers( byte );
            } );
        } ) };

        return at != m_stored.end( ) ? std::optional{ *at } : std::nullopt;
    }

    void c_pinned_machine::follow_stack_pointer( const instruction_t& dec, const arch::gprs_t& after ) {
        if ( m_effects == nullptr )
            return;

        const auto value_of{ [ &after ]( const std::size_t r ) { return std::optional{ after[ r ] }; } };
        const auto word_at{ [ this ]( const binary::c_address at ) {
            return m_arena.constant_of( m_cells.load( m_arena, at, k_word ) );
        } };

        const auto set{ m_stack_pointers.follow( dec, value_of, word_at ) };
        const auto change{ set ? vmprotect::stack_change( m_image, m_address, *set ) : std::nullopt };

        if ( change && change->m_is_taken )
            m_stack_pointers.take( change->m_memory );
        else if ( change )
            m_effects->stack_at( set->m_to, m_cells );
    }

    void c_pinned_machine::empty_frame( const instruction_t& dec ) {
        if ( const auto taken{ m_stack_pointers.empty_from( dec ) }; taken && m_effects != nullptr )
            m_effects->forget_stack( taken->first, taken->second, m_cells );
    }

    void c_pinned_machine::lose_frame( ) {
        if ( std::exchange( m_frame_lost, false ) )
            m_effects->lose_frame( m_cells );
    }

    void c_pinned_machine::finish( pinned_result_t& out ) {
        out.m_gpr          = m_gpr.values( );
        out.m_xmm          = m_xmm;
        out.m_flags        = m_flags;
        out.m_address_pins = m_address_pins;
        out.m_target_pins  = m_target_pins;
        out.m_rsp_pins     = m_rsp_pins;
        out.m_cells        = std::move( m_cells );
        out.m_stopped_at   = m_address;
    }

    c_value c_pinned_machine::read( const operand_t& op, const std::uint16_t want_bits ) {
        return { m_arena, value_of( op, want_bits ) };
    }

    void c_pinned_machine::write( const operand_t& op, const c_value value ) {
        store( op, value.id( ) );
    }

    void c_pinned_machine::lea( const operand_t& dst_op, const operand_t& m ) {
        // compilers use lea for arithmetic as well, so a symbolic result must not become the address of the run
        if ( const auto e{ symbolic_pointer( m ) } ) {
            store( dst_op, *e );
            return;
        }

        store( dst_op, m_arena.constant( take_address( m ).value( ), k_word ) );
    }

    void c_pinned_machine::push( const c_value pushed ) {
        stack_store( stack_top( ) - k_word, pushed.as( k_word ).id( ) );
        move_rsp( -8 );
    }

    c_value c_pinned_machine::pop( ) {
        return { m_arena, stack_load( stack_top( ) ) };
    }

    void c_pinned_machine::push_flags( ) {
        const auto at{ stack_top( ) - k_word };
        const auto pushed{ std::ranges::find_if( m_accesses, [ & ]( const emulation::access_t& access ) {
            return access.m_write && access.m_address == at && access.m_size == k_word;
        } ) };

        move_rsp( -8 );

        if ( pushed == m_accesses.end( ) )
            return;

        // the flags of the caller are only saved here and restored at the end, like its registers
        if ( m_flags_of_caller ) {
            m_taken.bits( *pushed, ~std::uint64_t{ } );

            stack_store( at, m_arena.constant( pushed->m_value, k_word ) );
            return;
        }

        // the VM computes with flags that it has pushed. all but the arithmetic ones are the same in any run
        m_taken.bits( *pushed, ~arch::k_arithmetic_flags );

        const auto any{ [ & ] { return m_arena.unknown( 1 ); } };
        const auto f{ m_flags.m_known ? m_flags
                                      : arch::x64::flags_t{ .m_known = true,
                                                            .m_cf    = any( ),
                                                            .m_of    = any( ),
                                                            .m_zf    = any( ),
                                                            .m_sf    = any( ),
                                                            .m_pf    = any( ),
                                                            .m_width = 1 } };
        const auto word{ arch::x64::flags_word( m_arena, f, pushed->m_value & ~arch::k_arithmetic_flags ) };

        stack_store( at, word.id( ) );
    }

    void c_pinned_machine::pop_flags( ) {
        m_flags = arch::x64::flags_in( pop( ) );

        move_rsp( 8 );
    }

    bool c_pinned_machine::assume( const c_value condition ) {
        if ( const auto known{ condition.constant( ) } )
            return *known != 0;

        if ( m_path != nullptr )
            m_path->push_back( condition.id( ) );

        return true;
    }

    void c_pinned_machine::jump( const instruction_t& dec ) {
        if ( !follow_target( dec ) || m_path == nullptr || !m_next )
            return;

        // the path has the condition that the register is this address, so from now on it can be a constant
        const auto& op{ dec.m_operands[ 0 ] };

        if ( const auto r{ op.m_kind == e_operand_kind::reg ? op.m_register.gpr( ) : std::nullopt };
             r && r->m_bits == 64 && r->m_bit_offset == 0 )
            m_gpr[ r->m_index ] = m_arena.constant( m_next->value( ), k_word );
    }

    void c_pinned_machine::call( const instruction_t& dec ) {
        // before the push, the operand may be relative to rsp
        follow_target( dec );

        stack_store( stack_top( ) - k_word, m_arena.constant( ( m_address + dec.m_length ).value( ), k_word ) );
        move_rsp( -8 );
    }

    void c_pinned_machine::ret( const std::int64_t extra ) {
        // the VM also uses push and ret as an indirect jump
        if ( m_next )
            to_target( stack_load( stack_top( ) ), *m_next );

        move_rsp( 8 + extra );
    }

    void c_pinned_machine::unmodelled( const instruction_t& dec ) {
        if ( std::ranges::any_of( m_accesses, &emulation::access_t::m_write ) ) {
            for ( const auto& op : dec.operands( ) )
                if ( op.m_kind == e_operand_kind::memory )
                    std::ignore = pin_address( op );

            if ( is_bit_string( dec ) )
                for ( std::size_t r{ }; r < k_gpr_count; ++r )
                    if ( r != k_rsp && dec.m_reads.has_gpr( r ) )
                        pin_value( m_gpr[ r ], m_registers[ r ], m_address_pins );
        }

        c_machine_base::unmodelled( dec );
    }

    void c_pinned_machine::take_registers_of( const operand_t& op ) {
        if ( const auto b{ op.m_base.gpr( ) } )
            take_gpr( b->m_index );

        if ( const auto x{ op.m_index.gpr( ) } )
            take_gpr( x->m_index );
    }

    binary::c_address c_pinned_machine::take_address( const operand_t& op ) {
        if ( !op.rip_relative( ) && !is_in_segment( ) )
            take_registers_of( op );

        return address_in_run( op );
    }

    void c_pinned_machine::take_pointer(
        const operand_t& op, const binary::c_address at, const std::uint8_t size, const bool is_write ) {
        // with a set-up page the memory of the page behind the pointer is taken too
        if ( region_cells( at, size )
             && ( is_write || !m_page_in_cells )
             && m_taken.within( *region_of( at, size ), at, size, is_write ) )
            return;

        take_registers_of( op );
    }

    void c_pinned_machine::take_first_registers( const pinned_seed_t& seed ) {
        if ( !m_taken.is_on( ) || seed.m_trace.empty( ) )
            return;

        m_registers = seed.m_trace.front( ).m_gpr;

        for ( std::size_t r{ }; r < k_gpr_count; ++r )
            if ( seed.m_initial[ r ] == symbolic::k_none && seed.m_fixed.contains( arch::k_gpr_names[ r ] ) )
                take_gpr( r );
    }

    const emulation::access_t* c_pinned_machine::access_at(
        const binary::c_address at, const std::uint8_t size, const bool is_write ) const {
        for ( const auto& access : m_accesses )
            if ( access.m_write == is_write && access.has_value( ) && access.covers( at, size ) )
                return &access;

        return nullptr;
    }

    std::optional< std::uint64_t > c_pinned_machine::recorded(
        const binary::c_address at, const std::uint8_t size, const bool is_write ) const {
        const auto* const access{ access_at( at, size, is_write ) };

        return access != nullptr ? std::optional{ access->value_from( at ) & symbolic::width_mask( size ) }
                                 : std::nullopt;
    }

    void c_pinned_machine::pin_value( const id_t e, const std::uint64_t real, std::uint32_t& counter ) {
        if ( m_path == nullptr || e == symbolic::k_none || m_arena.at( e ).m_kind == e_kind::constant )
            return;

        m_path->push_back( m_arena.compare( e_kind::cmp_eq, e, m_arena.constant( real, m_arena.at( e ).m_width ) ) );
        ++counter;
    }

    binary::c_address c_pinned_machine::pin_address( const operand_t& op ) {
        const auto at{ take_address( op ) };

        if ( m_path == nullptr )
            return at;

        const auto e{ symbolic_pointer( op ) };

        if ( !e )
            return at;

        pin_value( *e, at.value( ), m_address_pins );

        // the path has the condition that base + displacement is this address. so the base is known as well, and it can
        // be a constant from now on. this does not work with an index, because the scale shifts its upper bits out, nor
        // with 32-bit addresses
        const auto b{ op.m_base.gpr( ) };

        if ( b && !op.m_index.gpr( ) && op.m_address_bits == 64 )
            m_gpr[ b->m_index ] = m_arena.constant( m_registers[ b->m_index ], k_word );

        return at;
    }

    bool c_pinned_machine::is_in_segment( ) const {
        return m_cur_dec != nullptr && m_cur_dec->m_segment != arch::x64::e_segment::none && !m_accesses.empty( );
    }

    binary::c_address c_pinned_machine::address_in_run( const operand_t& op ) const {
        // the run knows the base of the segment, so its access has the address
        if ( is_in_segment( ) )
            return m_accesses.front( ).m_address;

        auto at{ static_cast< std::uint64_t >( op.m_displacement ) };

        if ( op.rip_relative( ) )
            at += ( m_address + m_length ).value( );

        if ( const auto b{ op.m_base.gpr( ) } )
            at += m_registers[ b->m_index ];

        if ( const auto x{ op.m_index.gpr( ) } )
            at += m_registers[ x->m_index ] * scale_of( op );

        return binary::c_address{ op.m_address_bits == 32 ? static_cast< std::uint32_t >( at ) : at };
    }

    std::optional< id_t > c_pinned_machine::symbolic_pointer( const operand_t& op ) {
        const auto b{ op.m_base.gpr( ) };
        const auto x{ op.m_index.gpr( ) };
        const auto is_symbolic{ [ this ]( const std::optional< arch::x64::gpr_view_t >& view ) {
            return view && m_arena.at( m_gpr[ view->m_index ] ).m_kind != e_kind::constant;
        } };

        if ( !is_symbolic( b ) && !is_symbolic( x ) )
            return std::nullopt;

        const auto reg{ [ this ]( const arch::x64::gpr_view_t& view ) {
            return c_value{ m_arena, m_gpr[ view.m_index ] }.as( k_word );
        } };
        auto       e{ c_value::number( m_arena, static_cast< std::uint64_t >( op.m_displacement ), k_word ) };

        if ( b )
            e += reg( *b );

        if ( x )
            e += reg( *x ) * scale_of( op );

        return ( op.m_address_bits == 32 ? e.as( 4 ).as( k_word ) : e ).id( );
    }

    id_t c_pinned_machine::address_of( const operand_t& op, const binary::c_address at ) {
        return symbolic_pointer( op ).value_or( m_arena.constant( at.value( ), k_word ) );
    }

    const region_t* c_pinned_machine::region_of( const binary::c_address at, const std::uint8_t size ) const {
        const auto r{ std::ranges::find_if( m_regions, [ & ]( const region_t& of ) {
            return at >= of.m_begin && at + size <= of.m_end;
        } ) };

        return r != m_regions.end( ) ? &*r : nullptr;
    }

    bool c_pinned_machine::in_whole_region( const binary::c_address at ) const {
        return std::ranges::any_of( m_regions, [ at ]( const region_t& r ) {
            return at >= r.m_begin && at < r.m_end && r.m_whole;
        } );
    }

    std::optional< c_pinned_machine::cells_t > c_pinned_machine::region_cells(
        const binary::c_address at, const std::uint8_t size ) const {
        const auto* const r{ m_path != nullptr && std::has_single_bit( size ) ? region_of( at, size ) : nullptr };

        if ( r == nullptr )
            return std::nullopt;

        const auto first{ r->m_begin + ( at - r->m_begin ) % size };
        const auto last{ first + ( r->m_end - size - first ) / size * size };

        return ( last - first ) / size < k_max_region_cells ? std::optional{ cells_t{ first, last } } : std::nullopt;
    }

    std::optional< std::vector< binary::c_address > > c_pinned_machine::stack_addresses(
        const id_t e, const binary::c_address at, const std::uint8_t size ) const {
        const auto values{ m_path != nullptr ? symbolic::value_set( m_arena, e, k_max_stack_cells ) : std::nullopt };

        if ( !values )
            return std::nullopt;

        const auto in_frames{ [ this, size ]( const binary::c_address a ) {
            return a >= stack_top( ) && a + size <= stack_top( ) + emulation::c_emulator::k_max_frame;
        } };

        std::vector< binary::c_address > out{ };

        for ( const auto value : *values )
            out.emplace_back( value );

        if ( !std::ranges::all_of( out, in_frames ) || !std::ranges::contains( out, at ) )
            return std::nullopt;

        return out;
    }

    const binary::pe::section_t* c_pinned_machine::constant_section(
        const binary::c_address at, const std::uint8_t size ) const {
        const auto rva{ m_path != nullptr ? m_image.rva_of( at ) : std::nullopt };

        if ( !rva )
            return nullptr;

        const auto* const s{ m_image.section_at( *rva ) };

        return s != nullptr && s->constant( ) && s->contains( *rva, size ) ? s : nullptr;
    }

    bool c_pinned_machine::from_the_image( const id_t e ) const {
        symbolic::c_walk terms{ e };

        while ( const auto x{ terms.next( ) } ) {
            const auto& n{ m_arena.at( *x ) };

            if ( n.m_kind == e_kind::constant && m_image.rva_of( binary::c_address{ n.m_value } ) )
                return true;

            if ( n.m_kind == e_kind::add ) {
                terms.add( n.m_a );
                terms.add( n.m_b );
            }
        }

        return false;
    }

    bool c_pinned_machine::in_set_up_page( const binary::c_address at, const std::uint8_t size ) const {
        return m_path != nullptr && !m_image.contains( at ) && m_arena.read_constant( at.value( ), size ).has_value( );
    }

    id_t c_pinned_machine::at_a_cell( const id_t e, const cells_t& cells, const std::uint8_t size ) {
        return symbolic::at_a_cell( m_arena, e, cells.m_first.value( ), cells.m_last.value( ), size );
    }

    id_t c_pinned_machine::is_at( const id_t e, const binary::c_address at ) {
        return m_arena.compare( e_kind::cmp_eq, e, m_arena.constant( at.value( ), k_word ) );
    }

    void c_pinned_machine::assume_at_a_cell( const id_t e, const cells_t& cells, const std::uint8_t size ) {
        m_path->push_back( at_a_cell( e, cells, size ) );
        ++m_address_pins;
    }

    bool c_pinned_machine::holds( const binary::c_address at, const std::uint8_t size ) const {
        return std::ranges::all_of( binary::bytes_at( at, size ), [ this ]( const binary::c_address byte ) {
            return m_cells.holds( byte );
        } );
    }

    id_t c_pinned_machine::memory_at( const binary::c_address at, const std::uint8_t size ) {
        auto known{ m_image.read_number( at, size ) };

        if ( !known && m_memory != nullptr )
            known = arch::x64::read_snapshot( *m_memory, at, size );

        const auto got{ m_cells.load( m_arena, at, size, known.value_or( 0 ) ) };

        if ( got == symbolic::k_none )
            return known ? m_arena.constant( *known, size ) : m_arena.unknown( size );

        return known || holds( at, size ) ? m_arena.extract( got, size ) : m_arena.unknown( size );
    }

    id_t c_pinned_machine::run_load( const binary::c_address at, const std::uint8_t size ) {
        if ( emulation::is_in_missing_function( at ) )
            return m_arena.unknown( size );

        const auto* const access{ access_at( at, size, false ) };

        if ( access == nullptr )
            return memory_at( at, size );

        if ( m_taken.is_on( ) ) {
            std::uint64_t from_run{ };

            for ( const auto byte : binary::bytes_at( at, size ) )
                if ( !m_cells.holds( byte ) )
                    from_run |= std::uint64_t{ 0xFF } << ( ( byte - access->m_address ) * 8U );

            m_taken.bits( *access, from_run );
        }

        const auto was{ access->value_from( at ) & symbolic::width_mask( size ) };
        const auto got{ m_cells.load( m_arena, at, size, was ) };

        return got != symbolic::k_none ? m_arena.extract( got, size ) : m_arena.constant( was, size );
    }

    bool c_pinned_machine::of_program( const binary::c_address at, const std::uint8_t size ) const {
        return m_effects != nullptr && m_effects->has( at, size );
    }

    id_t c_pinned_machine::program_load( const id_t address, const binary::c_address at, const std::uint8_t size ) {
        if ( m_effects->in_frame( at, size ) && m_arena.at( address ).m_kind == e_kind::constant && holds( at, size ) )
            return m_cells.load( m_arena, at, size );

        const auto was{ recorded( at, size, false ) };

        return was ? m_effects->load( address, at, size, *was, m_path->size( ), m_values ) : m_arena.unknown( size );
    }

    void c_pinned_machine::program_store(
        const id_t address, const binary::c_address at, const std::uint8_t size, const id_t value ) {
        const auto stored{ m_arena.extract( value, size ) };

        m_effects->store( address, at, size, stored, recorded( at, size, true ).value_or( 0 ), m_path->size( ) );

        cell_store( at, stored, size );

        m_frame_lost = m_arena.at( address ).m_kind != e_kind::constant;
    }

    id_t c_pinned_machine::stack_load( const binary::c_address at ) {
        return of_program( at, k_word ) ? program_load( m_arena.constant( at.value( ), k_word ), at, k_word )
                                        : run_load( at, k_word );
    }

    void c_pinned_machine::stack_store( const binary::c_address at, const id_t value ) {
        cell_store( at, value, k_word );

        if ( m_effects != nullptr )
            m_effects->pushed( at, value );
    }

    void c_pinned_machine::cell_store( const binary::c_address at, const id_t value, const std::uint8_t size ) {
        if ( m_effects != nullptr )
            m_effects->written( at, size );

        m_cells.store( at, value, size );

        m_stored.append_range( binary::bytes_at( at, size ) );
    }

    id_t c_pinned_machine::value_of( const operand_t& op, const std::uint16_t want_bits ) {
        const auto size{ static_cast< std::uint8_t >( want_bits / 8 ) };

        if ( op.m_kind == e_operand_kind::immediate )
            return m_arena.constant( static_cast< std::uint64_t >( op.m_immediate ), size );

        if ( op.m_kind == e_operand_kind::memory )
            return value_in_memory( op, size );

        const auto r{ op.m_kind == e_operand_kind::reg ? read_register_operand( op ) : std::nullopt };

        return r ? *r : m_arena.unknown( size );
    }

    id_t c_pinned_machine::value_in_memory( const operand_t& op, const std::uint8_t size ) {
        const auto at{ address_in_run( op ) };

        if ( of_program( at, size ) )
            return program_load( address_of( op, at ), at, size );

        if ( const auto e{ symbolic_pointer( op ) } ) {
            take_pointer( op, at, size, false );

            if ( const auto cells{ region_cells( at, size ) } )
                return value_in_region( *e, at, *cells, size );

            if ( in_set_up_page( at, size ) && !in_whole_region( at ) )
                return value_in_page( *e, at, size );

            if ( const auto value{ value_in_constants( *e, at, size ) } )
                return *value;
        }

        return run_load( pin_address( op ), size );
    }

    id_t c_pinned_machine::value_in_region(
        const id_t e, const binary::c_address at, const cells_t& cells, const std::uint8_t size ) {
        const auto value{ chosen_cell( e, cells, size ) };

        // no condition for the path here. with one, no path would cover the inputs that read behind the buffer, and the
        // exploration would try them one after another
        if ( in_whole_region( at ) )
            return m_arena.select(
                at_a_cell( e, cells, size ), value, m_arena.symbol( std::string{ symbolic::k_past_buffer }, size ) );

        if ( m_page_in_cells && in_set_up_page( at, size ) )
            return m_arena.select( at_a_cell( e, cells, size ), value, page_load( e, size ) );

        assume_at_a_cell( e, cells, size );

        return value;
    }

    id_t c_pinned_machine::chosen_cell( const id_t e, const cells_t& cells, const std::uint8_t size ) {
        auto value{ memory_at( cells.m_last, size ) };

        for ( auto a{ cells.m_last }; a > cells.m_first; ) {
            a -= size;

            value = m_arena.select( is_at( e, a ), memory_at( a, size ), value );
        }

        return m_arena.extract( value, size );
    }

    id_t c_pinned_machine::value_in_page( const id_t e, const binary::c_address at, const std::uint8_t size ) {
        auto value{ page_load( e, size ) };

        for ( const auto& r : m_regions ) {
            const auto first{ r.m_begin + ( at >= r.m_begin ? ( at - r.m_begin ) % size : 0 ) };

            if ( r.m_whole || !in_set_up_page( r.m_begin, 1 ) || first + size > r.m_end )
                continue;

            if ( const auto cells{ region_cells( first, size ) } )
                value = m_arena.select( at_a_cell( e, *cells, size ), chosen_cell( e, *cells, size ), value );
        }

        return value;
    }

    id_t c_pinned_machine::page_load( const id_t e, const std::uint8_t size ) {
        const c_value at{ m_arena, e };
        auto          clear{ c_value::number( m_arena, 1, 1 ) };

        for ( const auto& r : m_regions ) {
            const auto below{ ( at + size ).compare( e_kind::cmp_ule, r.m_begin.value( ) ) };
            const auto above{ at.same_width( r.m_end.value( ) ).compare( e_kind::cmp_ule, at ) };

            clear = clear & ( below | above );
        }

        return m_arena.select(
            clear.id( ), m_arena.load( e, size ), m_arena.symbol( std::string{ symbolic::k_across_cells }, size ) );
    }

    std::optional< id_t > c_pinned_machine::value_in_constants(
        const id_t e, const binary::c_address at, const std::uint8_t size ) {
        const auto* const s{ constant_section( at, size ) };

        if ( s == nullptr )
            return std::nullopt;

        // a pointer that comes from somewhere else may be to any other memory in the next run
        if ( m_effects != nullptr && !from_the_image( e ) )
            if ( const auto was{ recorded( at, size, false ) } )
                return m_effects->load( e, at, size, *was, m_path->size( ), m_values );

        if ( const auto value{ one_of_few( e, size ) } )
            return value;

        const auto first{ m_arena.constant( m_image.address_of( s->m_rva ).value( ), k_word ) };

        m_path->push_back( m_arena.compare(
            e_kind::cmp_ule, m_arena.binary( e_kind::sub, e, first ),
            m_arena.constant( s->m_virtual_size - size, k_word ) ) );
        ++m_address_pins;

        return m_arena.load( e, size );
    }

    std::optional< id_t > c_pinned_machine::one_of_few( const id_t e, const std::uint8_t size ) {
        const auto places{ symbolic::value_set( m_arena, e, k_max_constants ) };

        if ( !places )
            return std::nullopt;

        std::optional< id_t > out{ };

        for ( const auto place : *places | std::views::reverse ) {
            const binary::c_address at{ place };
            const auto was{ constant_section( at, size ) != nullptr ? m_image.read_number( at, size ) : std::nullopt };

            if ( !was )
                return std::nullopt;

            const auto value{ m_arena.constant( *was, size ) };

            out = out ? m_arena.select( is_at( e, at ), value, *out ) : value;
        }

        return out;
    }

    void c_pinned_machine::store( const operand_t& op, const id_t value ) {
        if ( op.m_kind == e_operand_kind::memory )
            store_in_memory( op, value );

        if ( op.m_kind == e_operand_kind::reg )
            if ( const auto r{ op.m_register.gpr( ) } )
                write_reg( *r, value );
    }

    void c_pinned_machine::store_in_memory( const operand_t& op, const id_t value ) {
        const auto size{ static_cast< std::uint8_t >( op.m_size != 0 ? op.m_size / 8 : k_word ) };
        const auto at{ address_in_run( op ) };

        if ( m_effects != nullptr && size == k_word && m_effects->is_return_address( at, value ) ) {
            stack_store( pin_address( op ), value );
            return;
        }

        if ( of_program( at, size ) ) {
            program_store( address_of( op, at ), at, size, value );
            return;
        }

        if ( const auto e{ symbolic_pointer( op ) } ) {
            take_pointer( op, at, size, true );

            if ( store_everywhere( *e, at, value, size ) )
                return;
        }

        cell_store( pin_address( op ), m_arena.extract( value, size ), size );
    }

    bool c_pinned_machine::store_everywhere(
        const id_t e, const binary::c_address at, const id_t value, const std::uint8_t size ) {
        if ( const auto cells{ region_cells( at, size ) } ) {
            assume_at_a_cell( e, *cells, size );

            const auto stored{ m_arena.extract( value, size ) };

            for ( auto a{ cells->m_first }; a <= cells->m_last; a += size )
                store_if_there( e, at, a, stored, size );

            return true;
        }

        const auto places{ stack_addresses( e, at, size ) };

        if ( !places )
            return false;

        const auto stored{ m_arena.extract( value, size ) };

        for ( const auto a : *places )
            store_if_there( e, at, a, stored, size );

        return true;
    }

    void c_pinned_machine::store_if_there(
        const id_t              e,
        const binary::c_address at,
        const binary::c_address to,
        const id_t              stored,
        const std::uint8_t      size ) {
        const auto cell{ m_arena.select( is_at( e, to ), stored, memory_at( to, size ) ) };

        // only the store of the run is compared with the run
        if ( to == at )
            cell_store( to, cell, size );
        else
            m_cells.store( to, cell, size );
    }

    bool c_pinned_machine::follow_target( const instruction_t& dec ) {
        if ( !is_indirect( dec ) || ( !m_next && m_effects == nullptr ) )
            return false;

        // also if the run has failed at the target: m_effects wants to know where it was read
        const auto target{ value_of( dec.m_operands[ 0 ], 64 ) };

        return m_next && to_target( target, *m_next );
    }

    bool c_pinned_machine::to_target( const id_t target, const binary::c_address next ) {
        if ( m_effects != nullptr && m_image.is_outside( next ) ) {
            m_called = target;
            return false;
        }

        pin_value( target, next.value( ), m_target_pins );

        return true;
    }

} // namespace devmp::devirt::replay
