#include "machine.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <ranges>
#include <set>
#include <span>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/execute.hpp"
#include "arch/x64/flags.hpp"
#include "binary/pe/frame.hpp"
#include "binary/windows/pe.hpp"
#include "binary/windows/shared_data.hpp"
#include "binary/windows/thread_block.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator.hpp"
#include "emulation/processor/layout.hpp"
#include "symbolic/expr/value_set.hpp"
#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/values.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_operand_kind;
        using arch::x64::instruction_t;
        using arch::x64::operand_t;
        using emulation::c_emulator;
        using symbolic::c_value;
        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        using arch::k_word;

        /// places in an array on the stack that one access may go to
        constexpr std::size_t k_max_places{ 64 };

        /// targets of one computed jump
        constexpr std::size_t k_max_targets{ 16 };

        /// characters of an expression in a message
        constexpr std::size_t k_longest_text{ 300 };

        /// @brief the decided expressions, in the form that the solver takes
        [[nodiscard]] std::vector< symbolic::fact_t > facts_of(
            const std::unordered_map< id_t, std::uint64_t >& known ) {
            std::vector< symbolic::fact_t > out{ };

            out.reserve( known.size( ) );

            for ( const auto& [ e, value ] : known )
                out.emplace_back( e, value );

            return out;
        }

        [[nodiscard]] bool in_stack( const std::uint64_t address ) {
            return c_emulator::in_stack( binary::c_address{ address } );
        }

        /// @brief @p bits of the first operand of @p dec, which is memory, from its byte @p offset on
        [[nodiscard]] operand_t part_of(
            const instruction_t& dec, const std::int64_t offset, const std::uint16_t bits ) {
            auto out{ dec.m_operands[ 0 ] };

            out.m_size = bits;
            out.m_displacement += offset;

            return out;
        }

    } // namespace

    c_static_machine::c_static_machine(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        vmprotect::c_callees* const callees,
        no_return_t                 no_return )
        : c_machine_base{ arena },
          m_image{ image },
          m_callees{ callees },
          m_no_return{ std::move( no_return ) },
          m_demanded{ arena } {
        constexpr auto k_frames{ c_emulator::k_stack_end - c_emulator::k_lowest_frame };

        arena.set_addresses(
            { { .m_begin  = c_emulator::k_lowest_frame.value( ),
                .m_size   = k_frames,
                .m_step   = arch::c_calling_convention::k_stack_alignment,
                .m_halves = true },
              { .m_begin = image.base( ).value( ),
                .m_size  = image.size( ),
                .m_step  = binary::windows::k_pe_image_step } } );

        auto behind{
            false }; // the sections of the protector come behind those of the program, its first one is executable

        for ( const auto& s : image.sections( ) ) {
            behind = behind || vmprotect::is_protector_code( s );

            m_sections.push_back( { !s.writable( ), s.executable( ), behind } );
        }
    }

    const c_static_machine::section_t* c_static_machine::section_at(
        const std::uint64_t address, const std::uint8_t size ) const {
        const auto rva{ m_image.rva_of( binary::c_address{ address } ) };

        const auto* const s{ rva ? m_image.section_at( *rva ) : nullptr };

        return s != nullptr && s->contains( *rva, size )
                 ? &m_sections[ static_cast< std::size_t >( s - m_image.sections( ).data( ) ) ]
                 : nullptr;
    }

    arch::x64::flags_t c_static_machine::any_flags( ) {
        return { .m_known = true,
                 .m_cf    = garbage( 1 ),
                 .m_of    = garbage( 1 ),
                 .m_zf    = garbage( 1 ),
                 .m_sf    = garbage( 1 ),
                 .m_pf    = garbage( 1 ),
                 .m_width = 1,
                 .m_af    = garbage( 1 ) };
    }

    arch::x64::flags_t c_static_machine::flags_in( const state_t& s ) {
        using namespace arch::x64;

        const auto& f{ s.m_flags };

        if ( !f.m_known )
            return { };

        return { .m_known = true,
                 .m_cf    = carry_flag( m_arena, f ).id( ),
                 .m_of    = overflow_flag( m_arena, f ).id( ),
                 .m_zf    = zero_flag( m_arena, f ).id( ),
                 .m_sf    = sign_flag( m_arena, f ).id( ),
                 .m_pf    = parity_flag( m_arena, f ).id( ),
                 .m_width = f.m_width,
                 .m_af    = f.m_af };
    }

    state_t c_static_machine::entered( const binary::c_address at ) {
        state_t out{ };

        out.m_rip = at;

        m_entry = at;

        if ( const auto function{ m_image.rva_of( at ) } ) {
            if ( const auto by{ vmprotect::unwinder_of( m_image, *function ) } ) {
                m_unwinds     = by->acts( );
                m_unwinds_any = by->m_asynchronous;
            }

            find_save_slots( *function );
        }

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
            const auto* const name{ arch::k_gpr_names[ r ] };

            if ( arch::k_win64.argument_in( name ) )
                out.m_gpr[ r ] = m_arena.symbol( name, k_word );
            else
                out.m_gpr[ r ] = arch::k_win64.volatiles( ).has_gpr( r ) ? garbage( k_word )
                                                                         : m_arena.symbol( entry_name( r ), k_word );
        }

        out.m_gpr[ arch::k_rsp ] = m_arena.constant( c_emulator::k_entry_rsp.value( ), k_word );

        for ( std::size_t r{ }; r < arch::k_xmm_count; ++r )
            for ( std::size_t half{ }; half < 2; ++half )
                out.m_xmm[ ( 2 * r ) + half ] = r < arch::c_calling_convention::k_registers
                                                     || !arch::k_win64.volatiles( ).has_xmm( r )
                                                  ? m_arena.symbol( model::xmm_name( r, half ), k_word )
                                                  : garbage( k_word );

        out.m_flags = any_flags( );

        out.m_stack.store(
            c_emulator::k_entry_rsp, m_arena.symbol( std::string{ model::k_returns_to }, k_word ), k_word );

        for ( auto k{ arch::c_calling_convention::k_registers }; k < c_emulator::k_max_arguments; ++k )
            out.m_stack.store(
                c_emulator::stack_argument_address( k ), m_arena.symbol( arch::k_win64.name_of( k ), k_word ), k_word );

        // the home is there from the beginning, the frame is not
        if ( m_shares_early.m_from >= c_emulator::k_home )
            out.m_shared.m_from = m_shares_early.m_from;

        out.m_shared.m_arguments = m_shares_early.m_arguments;

        return out;
    }

    void c_static_machine::find_save_slots( const binary::c_rva function ) {
        const auto frame{ binary::pe::frame_t::read( m_image.pe( ), function ) };

        if ( !frame )
            return;

        const auto begin{ c_emulator::k_entry_rsp - frame->m_size };

        for ( const auto& saved : frame->m_gprs )
            m_save_slots.insert( begin + saved.m_at );

        for ( const auto& saved : frame->m_xmms )
            for ( const std::uint64_t half : { 0, 1 } )
                m_save_slots.insert( begin + saved.m_at + half * k_word );
    }

    void c_static_machine::resume( state_t state, std::vector< model::effect_t >& effects ) {
        set_pointers( state.m_pointers );

        if ( state.m_reserve != m_now.m_reserve )
            m_placed.clear( );

        m_gpr     = state.m_gpr;
        m_xmm     = state.m_xmm;
        m_flags   = state.m_flags;
        m_now     = std::move( static_cast< context_t& >( state ) );
        m_effects = &effects;

        m_returned = m_jumped = false;
        m_ended_by            = arch::e_trap::none;
        m_blamed              = k_none;

        m_error.clear( );
    }

    state_t c_static_machine::state( ) const {
        return { m_now, m_gpr, m_xmm, m_flags };
    }

    void c_static_machine::fail( std::string why, const id_t because ) {
        if ( !m_error.empty( ) )
            return;

        m_error  = std::format( "{} (at {:#x})", why, m_now.m_rip );
        m_blamed = because;

        if ( because != k_none )
            m_error += ": " + m_arena.print( because, k_longest_text );
    }

    id_t c_static_machine::equals( id_t e, std::uint64_t value ) {
        const auto width{ m_arena.at( e ).m_width };

        for ( auto n{ m_arena.at( e ) }; n.m_kind == e_kind::add; n = m_arena.at( e ) ) {
            const auto& b{ m_arena.at( n.m_b ) };
            const auto& a{ m_arena.at( n.m_a ) };

            if ( b.m_kind != e_kind::constant && a.m_kind != e_kind::constant )
                break;

            const auto right{ b.m_kind == e_kind::constant };

            value -= right ? b.m_value : a.m_value;
            e = right ? n.m_a : n.m_b;
        }

        return m_demanded.whole( m_arena.compare( e_kind::cmp_eq, e, m_arena.constant( value, width ) ) );
    }

    id_t c_static_machine::address_of( const std::string& name ) const {
        const auto at{ m_reads.find( name ) };

        return at != m_reads.end( ) ? at->second.m_address : k_none;
    }

    bool c_static_machine::is_code( const binary::c_address address ) const {
        const auto* const s{ section_at( address.value( ), 1 ) };

        return s != nullptr && s->m_code;
    }

    bool c_static_machine::may_come_back( const binary::c_address address ) const {
        const auto* const s{ section_at( address.value( ), 1 ) };

        return s != nullptr
            && s->m_code
            && !( s->m_protector && vmprotect::called_before( m_image, *m_image.rva_of( address ) ) );
    }

    bool c_static_machine::constant_at( const std::uint64_t address, const std::uint8_t size ) const {
        const auto* const s{ section_at( address, size ) };

        return s != nullptr && s->m_constant;
    }

    std::optional< std::vector< std::uint64_t > > c_static_machine::values_of(
        const id_t e, const std::size_t most, const std::size_t nodes ) const {
        return symbolic::solver::values_of( m_arena, e, facts_of( m_now.m_known ), most, nodes );
    }

    arch::e_trap c_static_machine::trap_at( const binary::c_address at, const std::size_t length ) const {
        const auto rva{ m_image.rva_of( at ) };

        return rva ? arch::x64::trap_of( m_image.mapped( ).subspan( rva->value( ), length ) ) : arch::e_trap::none;
    }

    const instruction_t* c_static_machine::fetch( ) {
        for ( const auto& part : m_image.left_code( ) )
            if ( m_now.m_rip == m_image.address_of( part.m_end ) )
                m_now.m_rip = m_image.address_of( part.m_next );

        if ( const auto known{ m_decoded.find( m_now.m_rip.value( ) ) }; known != m_decoded.end( ) )
            return &known->second;

        const auto dec{ arch::x64::decode( code_at( m_now.m_rip ) ) };

        return dec ? &m_decoded.emplace( m_now.m_rip.value( ), *dec ).first->second : nullptr;
    }

    std::span< const std::uint8_t > c_static_machine::code_at( const binary::c_address at ) const {
        const auto* const s{ section_at( at.value( ), 1 ) };

        const auto rva{ m_image.rva_of( at ) };

        if ( s == nullptr || !s->m_code || !rva )
            return { };

        const auto from{ m_image.code_at( *rva ) };

        return from.first( std::min( arch::x64::k_max_length, from.size( ) ) );
    }

    id_t c_static_machine::garbage( const std::uint8_t size ) {
        return m_arena.symbol( garbage_name( m_garbage++ ), size );
    }

    id_t c_static_machine::decided( const id_t e ) {
        const auto at{ m_now.m_known.find( e ) };

        return at != m_now.m_known.end( ) ? m_arena.constant( at->second, m_arena.at( e ).m_width ) : e;
    }

    binary::c_address c_static_machine::rsp( ) {
        const auto at{ number( m_gpr[ arch::k_rsp ] ) };

        if ( !at )
            fail( "its stack pointer depends on the input", m_gpr[ arch::k_rsp ] );

        return at ? binary::c_address{ *at } : c_emulator::k_entry_rsp;
    }

    const std::vector< open_call_t >& c_static_machine::open_calls( ) {
        std::erase_if( m_now.m_calls, [ top = rsp( ) ]( const open_call_t& c ) { return c.m_at < top; } );

        return m_now.m_calls;
    }

    id_t c_static_machine::address_of( const operand_t& op ) {
        auto e{ c_value::number( m_arena, static_cast< std::uint64_t >( op.m_displacement ), k_word ) };

        if ( op.rip_relative( ) )
            e += m_next.value( );

        if ( const auto b{ op.m_base.gpr( ) } )
            e += c_value{ m_arena, m_before[ b->m_index ] }.as( k_word );

        if ( const auto x{ op.m_index.gpr( ) } )
            e += c_value{ m_arena, m_before[ x->m_index ] }.as( k_word ) * ( op.m_scale != 0 ? op.m_scale : 1 );

        const auto whole{ m_demanded.whole( ( op.m_address_bits == 32 ? e.as( 4 ).as( k_word ) : e ).id( ) ) };
        const auto [ of, offset ]{ without_choices( whole ) };

        return ( c_value{ m_arena, of } + offset ).id( );
    }

    std::pair< id_t, std::uint64_t > c_static_machine::without_choices( id_t e ) const {
        std::uint64_t offset{ };

        while ( true ) {
            const auto& n{ m_arena.at( e ) };

            if ( const auto by{ n.m_kind == e_kind::add ? number( n.m_b ) : std::nullopt } ) {
                offset += *by;
                e = n.m_a;
            }
            else if ( const auto known{ n.m_kind == e_kind::select ? m_now.m_known.find( n.m_a )
                                                                   : m_now.m_known.end( ) };
                      known != m_now.m_known.end( ) ) {
                e = known->second != 0 ? n.m_b : n.m_c;
            }
            else {
                return { e, offset };
            }
        }
    }

    std::optional< choice_t > c_static_machine::stack_or_not( const id_t address ) const {
        const auto& n{ m_arena.at( without_choices( address ).first ) };

        if ( n.m_kind != e_kind::select || from_the_stack( n.m_b ) == from_the_stack( n.m_c ) )
            return std::nullopt;

        return choice_t{ n.m_a, { 0, 1 } };
    }

    bool c_static_machine::from_the_stack( const id_t e ) const {
        symbolic::c_walk walk{ e };

        while ( const auto part{ walk.next( ) } ) {
            const auto& n{ m_arena.at( *part ) };

            switch ( n.m_kind ) {
                case e_kind::constant:
                    if ( in_stack( n.m_value ) )
                        return true;

                    break;
                case e_kind::symbol:
                    if ( m_now.m_pointers.contains( n.m_symbol ) )
                        return true;

                    break;
                case e_kind::add:
                case e_kind::sub:
                case e_kind::bit_or:
                case e_kind::bit_and:
                case e_kind::bit_xor:
                case e_kind::nand:
                case e_kind::nor:
                    walk.add( n.m_a );
                    walk.add( n.m_b );
                    break;
                case e_kind::select:
                    walk.add( n.m_b );
                    walk.add( n.m_c );
                    break;
                default: break;
            }
        }

        return false;
    }

    std::optional< std::vector< std::uint64_t > > c_static_machine::places( const id_t e ) const {
        auto all{ symbolic::value_set( m_arena, e, k_max_places ) };

        if ( !all && from_the_stack( e ) )
            all = values_of( e, k_max_places );

        return all && std::ranges::all_of( *all, in_stack ) ? std::move( all ) : std::nullopt;
    }

    std::optional< choice_t > c_static_machine::undecided( const instruction_t& dec ) {
        m_next   = m_now.m_rip + dec.m_length;
        m_before = m_gpr;

        if ( dec.m_mnemonic == arch::x64::e_mnemonic::lea )
            return std::nullopt;

        // cmps and scas have read their operands before this, only the flags are left to look at
        if ( auto c{ m_now.m_compared ? std::nullopt : undecided_address( dec ) } )
            return c;

        if ( dec.m_flow == e_control_flow::conditional_branch && dec.m_condition != arch::x64::e_condition::none ) {
            const auto c{ condition( dec.m_condition ).as( 1 ).id( ) };

            if ( !number( c ) )
                return choice_t{ c, { 0, 1 } };
        }

        if ( const auto more{ goes_on_repeating( dec ) }; more != k_none && !number( decided( more ) ) )
            return choice_t{ more, { 0, 1 } };

        if ( auto c{ undecided_division( dec ) } )
            return c;

        const auto to{ goes_to( dec ) };

        // a handler returns the address at which the function goes on
        if ( is_handler_return( m_arena, to ) )
            return is_in_step( ) ? std::nullopt : place_of_code( m_gpr[ arch::k_win64.result( ) ] );

        return to != k_none ? place_of_code( to ) : std::nullopt;
    }

    std::optional< choice_t > c_static_machine::undecided_address( const instruction_t& dec ) {
        for ( const auto& op : dec.operands( ) ) {
            if ( op.m_kind != e_operand_kind::memory || dec.m_segment != arch::x64::e_segment::none )
                continue;

            const auto e{ address_of( op ) };

            if ( number( decided( e ) ) )
                continue;

            // this may be the address of bytecode
            if ( auto c{ place_of_code( e ) } )
                return c;

            if ( auto c{ stack_or_not( e ) } )
                return c;

            // there is nothing left that this address can be, so no input leads here
            if ( from_the_stack( e ) )
                if ( const auto all{ places( e ) }; all && all->empty( ) )
                    return choice_t{ e, { } };
        }

        return std::nullopt;
    }

    namespace {

        [[nodiscard]] bool is_division( const instruction_t& dec ) {
            return dec.m_mnemonic == arch::x64::e_mnemonic::div || dec.m_mnemonic == arch::x64::e_mnemonic::idiv;
        }

    } // namespace

    std::array< id_t, 2 > c_static_machine::no_result( const instruction_t& dec ) {
        const auto bits{ dec.m_operands[ 0 ].m_size };
        const auto divisor{ read( dec.m_operands[ 0 ], bits ) };
        const auto dividend{ read_register( arch::x64::gpr_view_t::of( arch::e_gpr::a, bits ) ) };
        const auto least{ std::uint64_t{ 1 } << ( bits - 1U ) };
        const auto overflows{ dec.m_mnemonic == arch::x64::e_mnemonic::idiv
                                  ? ( dividend.equals( dividend.same_width( least ) )
                                      & divisor.equals( divisor.same_width( ~std::uint64_t{ } ) ) )
                                        .id( )
                                  : m_arena.constant( 0, 1 ) };

        return { m_demanded.whole( divisor.equals( 0 ).id( ) ), m_demanded.whole( overflows ) };
    }

    std::optional< choice_t > c_static_machine::undecided_division( const instruction_t& dec ) {
        if ( !is_division( dec ) )
            return std::nullopt;

        for ( const auto condition : no_result( dec ) ) {
            const auto known{ number( decided( condition ) ) };

            if ( !known )
                return choice_t{ condition,
                                 values_of( condition, 2 ).value_or( std::vector< std::uint64_t >{ 0, 1 } ) };

            if ( *known != 0 )
                break;
        }

        return std::nullopt;
    }

    arch::e_trap c_static_machine::trap_of_division( const instruction_t& dec ) {
        const auto [ by_zero, overflows ]{ no_result( dec ) };

        if ( number( decided( by_zero ) ).value_or( 0 ) != 0 )
            return arch::e_trap::divide;

        return number( decided( overflows ) ).value_or( 0 ) != 0 ? arch::e_trap::divide_overflow : arch::e_trap::none;
    }

    std::optional< choice_t > c_static_machine::place_of_code( const id_t e ) {
        if ( number( decided( e ) ) )
            return std::nullopt;

        if ( auto open{ open_in( e ) } )
            return open;

        auto values{ symbolic::value_set( m_arena, e, k_max_targets ) };

        if ( !values )
            if ( auto entry{ entry_in( e ) } )
                return entry;

        // some of them may be impossible on this path
        if ( auto here{ values_of( e, k_max_targets ) }; here && !here->empty( ) )
            values = std::move( here );

        if ( !values )
            return uncounted_entry_in( e );

        // the protector puts the VM wherever there is room in the image, also between constants of the program
        const auto constant{ [ this ]( const std::uint64_t a ) { return constant_at( a, 1 ); } };

        return std::ranges::all_of( *values, constant ) ? std::optional{ choice_t{ e, *std::move( values ) } }
                                                        : std::nullopt;
    }

    id_t c_static_machine::goes_to( const instruction_t& dec ) {
        if ( dec.m_flow == e_control_flow::ret )
            return word_at( rsp( ) );

        if ( ( !dec.jumps_to_value( ) && dec.m_flow != e_control_flow::call )
             || dec.m_operand_count == 0
             || dec.m_operands[ 0 ].m_kind != e_operand_kind::reg )
            return k_none;

        const auto r{ dec.m_operands[ 0 ].m_register.gpr( ) };

        return r ? m_gpr[ r->m_index ] : k_none;
    }

    id_t c_static_machine::goes_on_repeating( const instruction_t& dec ) {
        using enum arch::x64::e_repeat;

        const auto compares{ arch::x64::compares_until( dec ) };

        if ( !compares && !arch::x64::repeats( dec ).value_or( false ) )
            return k_none;

        if ( m_now.m_compared )
            return condition( dec.m_repeat == rep ? arch::x64::e_condition::equal : arch::x64::e_condition::not_equal )
                .as( 1 )
                .id( );

        return m_demanded.whole( c_value{ m_arena, m_gpr[ arch::k_rcx ] }.differs( 0 ).id( ) );
    }

    void c_static_machine::repeat( const instruction_t& dec ) {
        const auto more{ number( decided( goes_on_repeating( dec ) ) ) != 0 };

        if ( std::exchange( m_now.m_compared, false ) ) {
            m_next   = more ? m_now.m_rip : m_next;
            m_jumped = true;

            return;
        }

        if ( !more )
            return;

        const c_value count{ m_arena, m_gpr[ arch::k_rcx ] };

        auto once{ dec };

        once.m_repeat = arch::x64::e_repeat::none;

        arch::x64::execute_instruction( *this, once );

        m_gpr[ arch::k_rcx ] = ( count - 1 ).id( );

        m_now.m_compared = arch::x64::compares_until( dec );

        // if the flags are known, there is nothing to decide and the paths do not part
        const auto again{ m_now.m_compared ? number( goes_on_repeating( dec ) ) : std::optional{ std::uint64_t{ 1 } } };

        m_now.m_compared = m_now.m_compared && !again;

        m_next   = again != 0 ? m_now.m_rip : m_next;
        m_jumped = !m_now.m_compared && !count.constant( );
    }

    void c_static_machine::step( const instruction_t& dec ) {
        m_next    = m_now.m_rip + dec.m_length;
        m_before  = m_gpr;
        m_cur_dec = &dec;
        m_jumped  = false;

        m_taken_frame.reset( );

        if ( const auto taken{ m_now.m_stack_pointers.empty_from( dec ) } )
            empty_frame( *taken );

        if ( dec.m_flow == e_control_flow::conditional_branch && dec.m_condition == arch::x64::e_condition::none ) {
            fail( "it has a jump that is not modelled" ); // it goes by rcx: loop, jrcxz
        }
        else if ( dec.m_flow == e_control_flow::conditional_branch ) {
            const auto taken{ number( condition( dec.m_condition ).as( 1 ).id( ) ) };

            if ( !taken )
                fail( "it branches on something unknown" );
            else if ( ( *taken & 1 ) != 0 )
                m_next += static_cast< std::uint64_t >( dec.m_operands[ 0 ].m_immediate );

            m_jumped = true;
        }
        else if ( goes_on_repeating( dec ) != k_none ) {
            repeat( dec );
        }
        else if ( is_atomic( dec ) ) {
            change_at_once( dec );
        }
        else if ( const auto trap{ is_division( dec ) ? trap_of_division( dec ) : arch::e_trap::none };
                  trap != arch::e_trap::none ) {
            raise( trap );
        }
        else if ( const auto asked{ trap_at( m_now.m_rip, dec.m_length ) }; asked != arch::e_trap::none ) {
            raise( asked );
        }
        else if ( dec.m_mnemonic == arch::x64::e_mnemonic::mfence || dec.m_mnemonic == arch::x64::e_mnemonic::sfence ) {
            append_change(
                { .m_kind = model::effect_t::e_kind::compute,
                  .m_code = { std::from_range, code_at( m_now.m_rip ).first( dec.m_length ) } } );
        }
        else if ( !chooses_bytes( dec ) || !compute( dec ) ) {
            arch::x64::execute_instruction( *this, dec );
        }

        follow_stack_pointer( dec );

        // a register that was written byte by byte drags along old bytes that nobody reads any more
        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( dec.m_writes.m_registers.has_gpr( r ) )
                m_gpr[ r ] = placed( m_demanded.whole( m_gpr[ r ] ) );

        if ( dec.m_mnemonic == arch::x64::e_mnemonic::nop )
            detect_fall_through( );

        m_now.m_rip = m_next;
    }

    bool c_static_machine::is_atomic( const instruction_t& dec ) {
        if ( !dec.m_locked && dec.m_mnemonic != arch::x64::e_mnemonic::xchg )
            return false;

        // other threads do not look into this stack
        return std::ranges::any_of( dec.operands( ), [ this ]( const auto& op ) {
            return op.m_kind == e_operand_kind::memory
                && !number( address_of( op ) ).transform( in_stack ).value_or( false );
        } );
    }

    void c_static_machine::change_at_once( const instruction_t& dec ) {
        using kind_t = model::effect_t::e_kind;

        // another thread may have written there in the meantime
        m_now.m_memory.clear( );

        auto&      all{ *m_effects };
        const auto before{ all.size( ) };

        arch::x64::execute_instruction( *this, dec );

        if ( all.size( ) != before + 2
             || all[ before ].m_kind != kind_t::load
             || all.back( ).m_kind != kind_t::store
             || all[ before ].m_address != all.back( ).m_address
             || all[ before ].m_size != all.back( ).m_size ) {
            fail( "it changes memory atomically" );
            return;
        }

        all.back( ).m_was = all[ before ].m_value;
        all.erase( all.begin( ) + static_cast< std::ptrdiff_t >( before ) );

        // the write fails where the read does, so its handlers are enough
        std::erase_if( m_caught, [ before ]( const caught_t& c ) { return c.m_effect == before; } );

        for ( auto& c : m_caught )
            c.m_effect = before;
    }

    void c_static_machine::fill_unwritten( const binary::c_address address, const std::uint8_t size ) {
        auto held{ 0 };

        for ( std::uint8_t i{ }; i < size; ++i )
            held += m_now.m_stack.holds( address + i ) ? 1 : 0;

        if ( held == size )
            return;

        if ( is_shared( address ) && is_shared( address + ( size - 1U ) ) ) {
            const auto read{ [ this ]( const binary::c_address at, const std::uint8_t bytes ) {
                const auto value{ read_outside( m_arena.constant( at.value( ), k_word ), bytes ) };

                m_effects->back( ).m_in_frame = at < c_emulator::k_stack_arguments;
                m_now.m_stack.store( at, value, bytes );
            } };

            if ( held == 0 ) {
                read( address, size );
                return;
            }

            for ( std::uint8_t i{ }; i < size; ++i )
                if ( !m_now.m_stack.holds( address + i ) )
                    read( address + i, 1 );

            return;
        }

        if ( address >= c_emulator::k_entry_rsp + arch::k_win64.stack_begin( ) )
            fail( "it reads its caller's stack" );

        if ( held == 0 ) {
            m_now.m_stack.store( address, garbage( size ), size );
            return;
        }

        for ( std::uint8_t i{ }; i < size; ++i )
            if ( !m_now.m_stack.holds( address + i ) )
                m_now.m_stack.store( address + i, garbage( 1 ), 1 );
    }

    id_t c_static_machine::load_stack( const binary::c_address at, const std::uint8_t size ) {
        fill_unwritten( at, size );

        return m_demanded.whole( m_arena.extract( read_stack( m_arena, m_now.m_stack, at, size ), size ) );
    }

    void c_static_machine::store_stack( const binary::c_address at, const id_t value, const std::uint8_t size ) {
        m_now.m_stack.store( at, value, size );

        write_shared( at, value, size );
    }

    id_t c_static_machine::load_outside( const id_t address, const std::uint8_t size ) {
        const auto known{ std::ranges::find_if( m_now.m_memory, [ & ]( const known_memory_t& k ) {
            return k.m_address == address && k.m_size >= size;
        } ) };

        if ( known != m_now.m_memory.end( ) )
            return m_arena.extract( known->m_value, size );

        const auto place{ number( address ) };
        auto       effect{ reading( address, size ) };
        const auto value{ effect.m_value };

        if ( place && section_at( *place, size ) != nullptr )
            m_effects->push_back( std::move( effect ) );
        else
            append_access( std::move( effect ) );

        // windows changes this page while the program runs
        if ( !place || !binary::windows::in_shared_data( binary::c_address{ *place }, size ) )
            m_now.m_memory.push_back( { address, value, size } );

        return value;
    }

    void c_static_machine::append_change( model::effect_t effect ) {
        m_now.m_memory.clear( );
        m_effects->push_back( std::move( effect ) );
    }

    id_t c_static_machine::read_outside( const id_t address, const std::uint8_t size ) {
        return m_effects->emplace_back( reading( address, size ) ).m_value;
    }

    model::effect_t c_static_machine::reading( const id_t address, const std::uint8_t size ) {
        const auto name{ std::format( "m{}_{}", m_loads++, size ) };
        const auto value{ m_arena.symbol( name, size ) };

        if ( !number( address ) )
            m_reads.emplace( name, read_t{ address, size } );

        return { .m_kind    = model::effect_t::e_kind::load,
                 .m_address = address,
                 .m_at      = binary::c_address{ number( address ).value_or( 0 ) },
                 .m_size    = size,
                 .m_value   = value };
    }

    id_t c_static_machine::load_of_thread( const id_t offset, const std::uint8_t size ) {
        if ( m_stack_limit && size == k_word && number( offset ) == binary::windows::k_teb_stack_limit )
            return m_arena.constant( m_stack_limit->value( ), size );

        const auto value{ read_outside( offset, size ) };

        m_effects->back( ).m_of_thread = true;
        m_reads.erase( m_arena.at( value ).m_symbol );

        if ( m_image.loader( ) != nullptr && number( offset ) == binary::windows::k_teb_peb ) {
            const auto to_build{ m_arena.constant( binary::windows::k_peb_build, k_word ) };

            // sums are not put in order
            m_builds.insert( m_arena.binary( e_kind::add, value, to_build ) );
            m_builds.insert( m_arena.binary( e_kind::add, to_build, value ) );
        }

        return value;
    }

    std::optional< id_t > c_static_machine::load_next_place( const id_t e, const std::vector< std::uint64_t >& at ) {
        choice_t out{ e, at, std::format( "next{}", m_loads++ ) };

        for ( const auto a : at ) {
            const auto to{ number_at( binary::c_address{ a } ) };

            if ( !to || !constant_at( *to, 1 ) )
                return std::nullopt;

            out.m_found.push_back( *to );
        }

        auto chosen{ m_arena.constant( out.m_found.front( ), k_word ) };

        for ( std::size_t k{ 1 }; k < at.size( ); ++k )
            chosen = m_arena.select( equals( e, at[ k ] ), m_arena.constant( out.m_found[ k ], k_word ), chosen );

        m_chosen.emplace( out.m_read, chosen );
        m_now.m_open.push_back( std::move( out ) );

        return m_arena.symbol( m_now.m_open.back( ).m_read, k_word );
    }

    std::optional< choice_t > c_static_machine::open_in( const id_t e ) const {
        if ( m_now.m_open.empty( ) )
            return std::nullopt;

        std::set< std::string > names{ };

        m_arena.collect_symbols( e, names );

        const auto at{
            std::ranges::find_if( m_now.m_open, [ & ]( const choice_t& c ) { return names.contains( c.m_read ); } ) };

        return at != m_now.m_open.end( ) ? std::optional{ *at } : std::nullopt;
    }

    namespace {

        using values_t = std::unordered_map< std::string, id_t >;

        /// @brief @p e with the symbols in @p to replaced
        [[nodiscard]] id_t with(
            symbolic::c_arena& arena, const id_t e, const values_t& to, std::unordered_map< id_t, id_t >& memo ) {
            return e != k_none ? arena.substitute( e, to, memo ) : k_none;
        }

        /// @brief if @p e is one of two constants and only one of them is @p value: the condition it was chosen by, and
        ///        whether that was true
        [[nodiscard]] std::optional< std::pair< id_t, bool > > chosen_by(
            const symbolic::c_arena& arena, const id_t e, const std::uint64_t value ) {
            const auto& n{ arena.at( e ) };

            if ( n.m_kind != e_kind::select )
                return std::nullopt;

            const auto& held{ arena.at( n.m_b ) };
            const auto& other{ arena.at( n.m_c ) };

            if ( held.m_kind != e_kind::constant
                 || other.m_kind != e_kind::constant
                 || ( held.m_value == value ) == ( other.m_value == value ) )
                return std::nullopt;

            return std::pair{ n.m_a, held.m_value == value };
        }

        /// @brief the number of @p size bytes that @p loader has left at @p at outside the image
        [[nodiscard]] std::optional< id_t > constant_outside(
            symbolic::c_arena&         arena,
            const emulation::loader_t& loader,
            const binary::c_address    at,
            const std::uint8_t         size ) {
            const auto value{ loader.number_outside( at, size ) };

            return value ? std::optional{ arena.constant( *value, size ) } : std::nullopt;
        }

    } // namespace

    c_static_machine::memo_t c_static_machine::decided_with( state_t& state, const id_t e ) {
        // the condition itself may be too much for the solver, but the value it has chosen tells what it was
        if ( const auto by{ chosen_by( m_arena, e, state.m_known.at( e ) ) } )
            state.m_known.emplace( by->first, by->second ? 1 : 0 );

        const auto facts{ facts_of( state.m_known ) };

        memo_t           out{ };
        symbolic::c_walk walk{ e };

        while ( const auto part{ walk.next( ) } ) {
            const auto n{ m_arena.at( *part ) };

            walk.add_range( symbolic::operands( n ) );

            if ( n.m_kind != e_kind::select || out.contains( n.m_a ) )
                continue;

            const auto width{ m_arena.at( n.m_a ).m_width };

            if ( const auto known{ state.m_known.find( n.m_a ) }; known != state.m_known.end( ) )
                out.emplace( n.m_a, m_arena.constant( known->second, width ) );
            else if ( const auto all{ symbolic::solver::values_of( m_arena, n.m_a, facts, 2 ) };
                      all && all->size( ) == 1 )
                out.emplace( n.m_a, m_arena.constant( all->front( ), width ) );
        }

        return out;
    }

    state_t c_static_machine::decide( state_t state, const choice_t& c, const std::size_t k ) {
        state.m_known[ c.m_of ] = c.m_values[ k ];

        values_t to{ };
        auto     memo{ c.m_read.empty( ) ? decided_with( state, c.m_of ) : memo_t{ } };

        if ( !c.m_read.empty( ) ) {
            const auto read{ m_reads.find( c.m_read ) };
            const auto size{ read != m_reads.end( ) ? read->second.m_size : k_word };

            to.emplace( c.m_read, m_arena.constant( c.m_found[ k ], size ) );
        }
        else if ( memo.empty( ) ) {
            return state;
        }

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            state.m_gpr[ r ] = with( m_arena, state.m_gpr[ r ], to, memo );

        for ( auto& x : state.m_xmm )
            x = with( m_arena, x, to, memo );

        for ( auto& x : state.m_upper )
            x = with( m_arena, x, to, memo );

        for ( auto& x : state.m_x87 )
            x = with( m_arena, x, to, memo );

        auto& f{ state.m_flags };

        for ( auto* const e :
              { &f.m_res, &f.m_cf, &f.m_of, &f.m_zf, &f.m_sf, &f.m_pf, &f.m_af, &f.m_left, &f.m_right } )
            *e = with( m_arena, *e, to, memo );

        const auto cells{ state.m_stack.cells( ) };

        for ( auto [ at, cell ] : cells ) {
            const auto was{ cell.m_source };

            cell.m_source = with( m_arena, cell.m_source, to, memo );

            if ( cell.m_source != was )
                state.m_stack.store_byte( at, cell );
        }

        // the VM goes on with the bytecode there
        if ( std::erase_if( state.m_open, [ & ]( const choice_t& o ) { return o.m_read == c.m_read; } ) != 0 )
            state.m_bytecode = binary::c_address{ c.m_found[ k ] };

        return state;
    }

    id_t c_static_machine::load( const id_t address, const std::uint8_t size ) {
        const auto e{ decided( address ) };

        if ( const auto known{ load_of_loader( e, size ) } )
            return *known;

        if ( const auto at{ number( e ) } )
            return in_stack( *at ) ? load_stack( binary::c_address{ *at }, size ) : load_image( *at, size );

        if ( const auto all{ places( e ) } ) {
            if ( size == k_word )
                if ( const auto next{ load_next_place( e, *all ) } )
                    return *next;

            auto out{ load_stack( binary::c_address{ all->front( ) }, size ) };

            for ( const auto a : *all | std::views::drop( 1 ) )
                out = m_arena.select( equals( e, a ), load_stack( binary::c_address{ a }, size ), out );

            return out;
        }

        if ( !from_the_stack( e ) )
            return load_outside( e, size );

        const auto from{ indexed_from( e ) };

        if ( !from ) {
            fail( "it reads its stack at an address that depends on the input", e );
            return load_outside( e, size );
        }

        share( *from );

        auto       effect{ reading( e, size ) };
        const auto value{ effect.m_value };

        // an address that may be somewhere else too may also be a bad one
        if ( !is_in_frame( e ) ) {
            append_access( std::move( effect ) );
            return value;
        }

        if ( !from->m_in_arguments ) {
            effect.m_in_frame = true;
            effect.m_at       = from->m_at;
        }

        m_effects->push_back( std::move( effect ) );

        return value;
    }

    std::optional< id_t > c_static_machine::load_of_loader( const id_t address, const std::uint8_t size ) {
        using namespace binary::windows;

        const auto* const loader{ m_image.loader( ) };

        if ( loader == nullptr )
            return std::nullopt;

        if ( const auto known{ number( address ) } ) {
            const binary::c_address at{ *known };

            // windows changes most of the shared page while the program runs
            return in_shared_data( at, size ) && at != k_shared_data + k_shared_data_build
                     ? std::nullopt
                     : constant_outside( m_arena, *loader, at, size );
        }

        if ( !m_builds.contains( address ) )
            return std::nullopt;

        return loader->number_outside( emulation::layout::k_teb + k_teb_peb, k_word )
            .and_then( [ & ]( const std::uint64_t peb ) {
                return constant_outside( m_arena, *loader, binary::c_address{ peb } + k_peb_build, size );
            } );
    }

    bool c_static_machine::answer_cpuid( ) {
        using enum arch::e_gpr;

        constexpr std::array k_answers{ a, b, c, d };

        const auto* const loader{ m_image.loader( ) };

        const auto asked{
            [ this ]( const std::size_t r ) { return number( m_arena.extract( m_gpr[ r ], k_word / 2 ) ); } };

        const auto leaf{ loader != nullptr ? asked( arch::k_rax ) : std::nullopt };

        if ( !leaf )
            return false;

        const auto answers{ loader->m_computer.m_processor(
            static_cast< std::uint32_t >( *leaf ),
            static_cast< std::uint32_t >( asked( arch::k_rcx ).value_or( 0 ) ) ) };

        for ( const auto& [ r, answer ] : std::views::zip( k_answers, answers ) )
            m_gpr[ std::to_underlying( r ) ] = m_arena.constant( answer, k_word );

        return true;
    }

    id_t c_static_machine::load_image( const std::uint64_t at, const std::uint8_t size ) {
        const auto address{ binary::c_address{ at } };
        const auto held{ m_image.read_number( address, size ).value_or( 0 ) };

        // the address of an imported function. whatever the file has there, it stands for that function
        if ( const auto rva{ m_image.rva_of( address ) };
             size == k_word && rva && m_image.import_in( *rva ) != nullptr )
            return m_arena.constant( held, size );

        const auto* const s{ section_at( at, size ) };

        if ( s == nullptr || !s->m_constant )
            return load_outside( m_arena.constant( at, k_word ), size );

        if ( const auto* const from{ section_at( m_now.m_rip.value( ), 1 ) }; from != nullptr && from->m_protector )
            m_now.m_bytecode = address;

        return m_arena.constant( held, size );
    }

    void c_static_machine::store( const id_t address, const id_t value, const std::uint8_t size ) {
        const auto e{ decided( address ) };
        const auto stored{ placed( m_demanded.whole( m_arena.extract( value, size ) ) ) };
        const auto at{ number( e ) };

        if ( at && in_stack( *at ) ) {
            store_stack( binary::c_address{ *at }, stored, size );
            return;
        }

        if ( const auto all{ at ? std::nullopt : places( e ) } ) {
            for ( const auto a : *all ) {
                const auto chosen{
                    m_arena.select( equals( e, a ), stored, load_stack( binary::c_address{ a }, size ) ) };

                store_stack( binary::c_address{ a }, chosen, size );
            }

            return;
        }

        if ( !at && from_the_stack( e ) ) {
            if ( const auto from{ indexed_from( e ) } ) {
                store_indexed( e, *from, stored, size );
                return;
            }

            fail( "it writes to its stack at an address that depends on the input", e );
        }

        const auto* const s{ at ? section_at( *at, size ) : nullptr };

        if ( s != nullptr && s->m_constant )
            fail( "it writes to constant data" );

        // whoever gets an address in the stack this way may use it later, a called function for example
        if ( const auto place{ lowest_place( stored, frame( ) ) } )
            share( *place );

        if ( m_now.m_shared.is_any( ) && may_be_shared( e ) )
            lose_shared( );

        model::effect_t effect{ .m_kind    = model::effect_t::e_kind::store,
                                .m_address = e,
                                .m_at      = binary::c_address{ at.value_or( 0 ) },
                                .m_size    = size,
                                .m_value   = stored };

        if ( s == nullptr )
            append_access( std::move( effect ) );
        else
            m_effects->push_back( std::move( effect ) );

        m_now.m_memory.clear( );
    }

    void c_static_machine::store_indexed(
        const id_t address, const lowest_place_t& from, const id_t value, const std::uint8_t size ) {
        share( from );
        lose_shared( );

        const auto in_frame{ is_in_frame( address ) };

        model::effect_t effect{ .m_kind     = model::effect_t::e_kind::store,
                                .m_address  = address,
                                .m_at       = from.m_at,
                                .m_size     = size,
                                .m_in_frame = in_frame && !from.m_in_arguments,
                                .m_value    = value };

        if ( in_frame )
            m_effects->push_back( std::move( effect ) );
        else
            append_access( std::move( effect ) );

        m_now.m_memory.clear( );
    }

    c_value c_static_machine::read( const operand_t& op, const std::uint16_t bits ) {
        const auto size{ static_cast< std::uint8_t >( bits / 8 ) };

        switch ( op.m_kind ) {
            case e_operand_kind::immediate:
                return c_value::number( m_arena, static_cast< std::uint64_t >( op.m_immediate ), size );
            case e_operand_kind::reg:
                if ( const auto r{ read_register_operand( op ) } )
                    return { m_arena, *r };

                break;
            case e_operand_kind::memory:
                if ( m_cur_dec->m_segment == arch::x64::e_segment::gs )
                    return { m_arena, load_of_thread( address_of( op ), size ) };

                if ( m_cur_dec->m_segment != arch::x64::e_segment::none )
                    fail( "it looks at its thread" );

                return { m_arena, load( address_of( op ), size ) };
            case e_operand_kind::none: break;
        }

        return c_value::unknown( m_arena, size );
    }

    void c_static_machine::write( const operand_t& op, const c_value value ) {
        if ( op.m_kind == e_operand_kind::memory ) {
            if ( m_cur_dec->m_segment != arch::x64::e_segment::none )
                fail( "it looks at its thread" );

            store( address_of( op ), value.id( ), static_cast< std::uint8_t >( op.m_size / 8 ) );
        }
        else if ( const auto r{ op.m_register.gpr( ) } ) {
            write_register( *r, value );
        }
    }

    void c_static_machine::write_register( const arch::x64::gpr_view_t view, const c_value value ) {
        auto& held{ m_gpr[ view.m_index ] };

        // in the VM the registers of the processor are not those of the function. and sil, 0F0h aligns an address, that
        // is how the VM makes room for itself
        if ( const auto is_in_vm{ m_now.m_bytecode != binary::c_address{ } };
             !is_in_vm
             && view.m_bits <= 16
             && m_cur_dec->m_mnemonic != arch::x64::e_mnemonic::bit_and
             && is_stack_address( m_arena, held ) )
            held = rest_of_address( m_arena, held );

        c_machine_base::write_register( view, value );
    }

    c_value c_static_machine::read_xmm( const std::uint8_t reg, const std::uint8_t half ) {
        auto& v{ half_at( reg, half ) };

        if ( v == k_none )
            v = garbage( k_word );

        return { m_arena, v };
    }

    void c_static_machine::write_xmm( const std::uint8_t reg, const std::uint8_t half, const c_value value ) {
        half_at( reg, half ) = value.as( k_word ).id( );
    }

    id_t& c_static_machine::half_at( const std::uint8_t reg, const std::uint8_t half ) {
        const auto of_register{ static_cast< std::size_t >( reg ) * 2 };

        return half < 2 ? m_xmm[ of_register + half ] : m_now.m_upper[ of_register + half - 2 ];
    }

    c_value c_static_machine::condition( const arch::x64::e_condition cond ) {
        const auto c{ c_machine_base::condition( cond ).as( 1 ) };

        return { m_arena, decided( m_demanded.whole( c.id( ) ) ) };
    }

    bool c_static_machine::assume( const c_value condition ) {
        if ( const auto known{ condition.constant( ) } )
            return *known != 0;

        // what looks different may still be the same, like 0 - x and the ~x + 1 that the VM makes of it
        const auto holds{ [ this ]( const id_t e ) {
            const auto all{ values_of( e, 2 ) };

            return all && all->size( ) == 1 && all->front( ) != 0;
        } };

        return holds( condition.id( ) )
            || holds( generalized( condition.id( ), e_unsolved::by_unknown ) )
            || holds( generalized( condition.id( ), e_unsolved::by_numbers_too ) );
    }

    id_t c_static_machine::generalized( const id_t e, const e_unsolved which ) {
        const auto is_unsolved{ [ this, which ]( const symbolic::node_t& n ) {
            switch ( n.m_kind ) {
                case e_kind::mul:
                    return which == e_unsolved::by_numbers_too || ( !number( n.m_a ) && !number( n.m_b ) );
                case e_kind::udiv:
                case e_kind::sdiv:
                case e_kind::umod:
                case e_kind::smod: return true;
                default:           return false;
            }
        } };

        memo_t           memo{ };
        symbolic::c_walk walk{ e };

        while ( const auto part{ walk.next( ) } ) {
            const auto n{ m_arena.at( *part ) };

            if ( is_unsolved( n ) )
                memo.emplace( *part, m_arena.symbol( std::format( "any{}", *part ), n.m_width ) );
            else
                walk.add_range( symbolic::operands( n ) );
        }

        return memo.empty( ) ? e : m_arena.substitute( e, { }, memo );
    }

    void c_static_machine::move_rsp( const std::int64_t delta ) {
        m_gpr[ arch::k_rsp ] =
            ( c_value{ m_arena, m_gpr[ arch::k_rsp ] } + static_cast< std::uint64_t >( delta ) ).id( );
    }

    void c_static_machine::lea( const operand_t& dst, const operand_t& mem ) {
        if ( const auto r{ dst.m_register.gpr( ) } )
            write_reg( *r, address_of( mem ) );
    }

    void c_static_machine::push( const c_value value ) {
        const auto at{ rsp( ) - k_word };

        store_stack( at, placed( m_demanded.whole( value.as( k_word ).id( ) ) ), k_word );
        move_rsp( -k_word );
    }

    c_value c_static_machine::pop( ) {
        return { m_arena, load_stack( rsp( ), k_word ) };
    }

    void c_static_machine::push_flags( ) {
        push(
            m_flags.m_known ? arch::x64::flags_word( m_arena, m_flags, arch::k_user_flags )
                            : c_value::unknown( m_arena, k_word ) );
    }

    void c_static_machine::pop_flags( ) {
        m_flags = arch::x64::flags_in( pop( ) );

        move_rsp( k_word );
    }

    void c_static_machine::go_to( const id_t target ) {
        const auto to{ decided( target ) };

        m_jumped = true;

        if ( auto called{ callee( to ) } ) {
            make_call( *std::move( called ) );
            return;
        }

        if ( reserve( to ) )
            return;

        if ( is_own_return_address( m_arena, to ) ) {
            m_returned = true;
            return;
        }

        if ( is_handler_return( m_arena, to ) ) {
            leave_handler( );
            return;
        }

        if ( const auto at{ number( to ) } )
            go_to_code( binary::c_address{ *at } );
        // the home of the last call belongs to the function that was called. if the return address lies there, that
        // call does not come back
        else if ( !learn_no_return( rsp( ) - k_word ) )
            fail( "it goes to an address that depends on the input", to );
    }

    void c_static_machine::go_to_code( const binary::c_address at ) {
        const auto* const from{ section_at( m_now.m_rip.value( ), 1 ) };
        const auto* const s{ section_at( at.value( ), 1 ) };

        const auto leaves_vm{ from != nullptr && from->m_protector && s != nullptr && !s->m_protector };

        m_next = at;

        // the VM keeps its data below the frames of the functions. once rsp is above a frame, the function has left it,
        // and what is below belongs to nobody
        raise_shared( rsp( ) );

        if ( leaves_vm && is_lost_behind_call( *m_image.rva_of( at ) ) && learn_no_return( rsp( ) ) )
            return;

        if ( const auto* const import{ m_image.import_at( at ) } ) {
            fail( "it calls " + import->m_name );
            return;
        }

        if ( s == nullptr || !s->m_code ) {
            fail( std::format( "it goes to {:#x}, where there is no code", at ) );
            return;
        }

        const auto to{ *m_image.rva_of( at ) };

        if ( !s->m_protector
             && handles_exceptions( to )
             && !vmprotect::loses_return_address( m_image, to )
             && !vmprotect::is_a_handler( m_image, to )
             && !vmprotect::is_between_pieces( m_image, *m_image.rva_of( m_now.m_rip ), to ) ) {
            fail( std::format( "a part of it, {:#x}, handles exceptions", to ) );
            return;
        }

        // the VM calls a function by returning to it, with the real return address behind that on the stack
        if ( leaves_vm && ( m_image.function_begin( to ) == to || m_image.is_called_at( to ) ) )
            if ( const auto back{ number_at( rsp( ) ) } )
                m_now.m_calls.push_back( { rsp( ), *back } );
    }

    void c_static_machine::jump( const instruction_t& dec ) {
        const auto& to{ dec.m_operands[ 0 ] };

        go_to(
            to.m_kind == e_operand_kind::immediate
                ? m_arena.constant( ( m_next + static_cast< std::uint64_t >( to.m_immediate ) ).value( ), k_word )
                : read( to, 64 ).id( ) );
    }

    void c_static_machine::call( const instruction_t& dec ) {
        const auto& to{ dec.m_operands[ 0 ] };
        const auto  back{ m_next.value( ) };
        const auto  target{ to.m_kind == e_operand_kind::immediate
                                ? m_arena.constant( back + static_cast< std::uint64_t >( to.m_immediate ), k_word )
                                : read( to, 64 ).id( ) };

        push( c_value::number( m_arena, back, k_word ) );

        m_now.m_calls.push_back( { rsp( ), back } );

        go_to( target );
    }

    void c_static_machine::ret( const std::int64_t extra ) {
        const auto to{ pop( ) };

        move_rsp( k_word + extra );
        go_to( to.id( ) );
    }

    std::array< id_t, 2 > c_static_machine::compute_x87(
        const std::span< const std::uint8_t > code, const std::array< id_t, 2 >& in ) {
        using enum model::effect_t::held_t::e_where;

        constexpr std::array k_registers{ arch::k_rax, arch::k_rdx };

        model::effect_t       out{ .m_kind = model::effect_t::e_kind::compute, .m_code = { std::from_range, code } };
        std::array< id_t, 2 > made{ };

        for ( const auto& [ r, given, result ] : std::views::zip( k_registers, in, made ) ) {
            const auto index{ static_cast< std::uint8_t >( r ) };

            result = m_arena.symbol( std::format( "computed{}", m_loads++ ), k_word );

            out.m_writes.push_back( { gpr, index, { result } } );

            if ( given != k_none )
                out.m_reads.push_back( { gpr, index, { given } } );
        }

        m_effects->push_back( std::move( out ) );

        return made;
    }

    void c_static_machine::push_x87( const instruction_t& dec ) {
        using enum arch::x64::e_x87;

        constexpr std::uint64_t k_integer_bit{ 0x8000'0000'0000'0000 };
        constexpr std::uint64_t k_exponent_of_one{ 0x3FFF };

        const auto top{ std::ranges::find( m_now.m_x87, k_none ) };

        if ( top == m_now.m_x87.end( ) ) {
            fail( "its x87 stack is full" );
            return;
        }

        std::array< id_t, 2 > number{ };

        if ( dec.m_x87 == load ) {
            number[ 0 ] = read( part_of( dec, 0, 64 ), 64 ).id( );
            number[ 1 ] = read( part_of( dec, k_word, 16 ), 16 ).as( k_word ).id( );
        }
        else if ( dec.m_x87 == widen ) {
            const auto bits{ dec.m_operands[ 0 ].m_size };

            // push rax; fld [ rsp ], as wide as it is; push rax; fstp xword [ rsp ]; pop rax; pop rdx; movzx edx, dx
            const std::array< std::uint8_t, 13 > code{ 0x50, bits == 64 ? std::uint8_t{ 0xDD } : std::uint8_t{ 0xD9 },
                                                       0x04, 0x24,
                                                       0x50, 0xDB,
                                                       0x3C, 0x24,
                                                       0x58, 0x5A,
                                                       0x0F, 0xB7,
                                                       0xD2 };

            number = compute_x87( code, { read( dec.m_operands[ 0 ], bits ).as( k_word ).id( ), k_none } );
        }
        else {
            const auto is_one{ dec.m_x87 == load_one };

            number = { m_arena.constant( is_one ? k_integer_bit : 0, k_word ),
                       m_arena.constant( is_one ? k_exponent_of_one : 0, k_word ) };
        }

        std::ranges::copy( number, top );
    }

    void c_static_machine::move_x87( const instruction_t& dec ) {
        using enum arch::x64::e_x87;

        constexpr std::uint64_t k_sign{ 0x8000 };

        if ( dec.m_x87 == other ) {
            fail( "it computes with the x87 stack" );
            return;
        }

        if ( dec.m_x87 == reset ) {
            m_now.m_x87.fill( k_none );
            m_effects->push_back(
                { .m_kind = model::effect_t::e_kind::compute,
                  .m_code = { std::from_range, code_at( m_now.m_rip ).first( dec.m_length ) } } );

            return;
        }

        if ( dec.m_x87 != store && dec.m_x87 != drop && dec.m_x87 != negate && dec.m_x87 != narrow ) {
            push_x87( dec );
            return;
        }

        const auto top{ std::ranges::find( m_now.m_x87, k_none ) };

        if ( top == m_now.m_x87.begin( ) ) {
            fail( "it takes from an empty x87 stack" );
            return;
        }

        auto& mantissa{ *( top - 2 ) };
        auto& sign_and_exponent{ *( top - 1 ) };

        if ( dec.m_x87 == negate ) {
            sign_and_exponent = ( c_value{ m_arena, sign_and_exponent } ^ k_sign ).id( );
            return;
        }

        if ( dec.m_x87 == store ) {
            // the upper part first, like Unicorn does it. with a bad pointer the judge compares which access was the
            // one to fail
            write( part_of( dec, k_word, 16 ), c_value{ m_arena, sign_and_exponent }.as( 2 ) );
            write( part_of( dec, 0, 64 ), { m_arena, mantissa } );
        }
        else if ( dec.m_x87 == narrow ) {
            const auto bits{ dec.m_operands[ 0 ].m_size };

            // push rdx; push rax; fld xword [ rsp ]; fstp [ rsp ], as wide as it is; pop rax; pop rdx
            const std::array< std::uint8_t, 10 > code{ 0x52, 0x50,
                                                       0xDB, 0x2C,
                                                       0x24, bits == 64 ? std::uint8_t{ 0xDD } : std::uint8_t{ 0xD9 },
                                                       0x1C, 0x24,
                                                       0x58, 0x5A };

            const auto made{ compute_x87( code, { mantissa, sign_and_exponent } ).front( ) };

            write( dec.m_operands[ 0 ], c_value{ m_arena, made }.as( static_cast< std::uint8_t >( bits / 8 ) ) );
        }

        mantissa = sign_and_exponent = k_none;
    }

    std::optional< model::effect_t::held_t > c_static_machine::read_apart(
        const instruction_t& dec, std::vector< std::uint8_t >& code ) {
        using held_t = model::effect_t::held_t;

        const auto operands{ dec.operands( ) };
        const auto from{ std::ranges::find( operands, e_operand_kind::memory, &operand_t::m_kind ) };
        const auto taken{ dec.m_reads | dec.m_writes.m_registers };

        std::uint8_t r{ };

        while ( r == arch::k_rsp || taken.has_gpr( r ) || taken.has_xmm( r ) )
            ++r;

        const auto with{ arch::x64::with_register( code, r ) };
        const auto kept{ with ? arch::x64::decode( *with ) : std::nullopt };

        if ( !kept )
            return std::nullopt;

        code = *with;

        const auto& to{ kept->m_operands[ static_cast< std::size_t >( from - operands.begin( ) ) ].m_register };
        const auto  piece{ [ & ]( const std::int64_t offset, const std::uint16_t bits ) {
            auto op{ *from };

            op.m_size = bits;
            op.m_displacement += offset;

            return read( op, bits ).as( k_word ).id( );
        } };
        constexpr std::uint16_t k_half{ 64 };
        const auto              is_whole{ from->m_size == 2 * k_half };

        return held_t{ .m_where = to.xmm( ) ? held_t::e_where::xmm : held_t::e_where::gpr,
                       .m_index = to.m_index,
                       .m_value = { piece( 0, is_whole ? k_half : from->m_size ),
                                    is_whole ? piece( k_word, k_half ) : m_arena.constant( 0, k_word ) } };
    }

    id_t c_static_machine::upper_half( const std::uint8_t r ) {
        const auto v{ read_xmm( r, 1 ).id( ) };

        // callers do not pass anything in the upper half. it comes along when a whole register is copied, but nobody
        // uses it
        for ( std::uint8_t from{ }; from < arch::k_xmm_count; ++from )
            if ( arch::k_win64.volatiles( ).has_xmm( from )
                 && v == m_arena.symbol( model::xmm_name( from, 1 ), k_word ) )
                return garbage( k_word );

        return v;
    }

    void c_static_machine::name_results( model::effect_t& effect, const arch::x64::instruction_t& by ) {
        using enum model::effect_t::held_t::e_where;

        const auto& writes{ by.m_writes };

        const auto result{ [ & ]( const std::uint8_t size ) {
            return m_arena.symbol( std::format( "computed{}", m_loads++ ), size );
        } };

        for ( std::uint8_t r{ }; r < arch::k_gpr_count; ++r )
            if ( writes.m_registers.has_gpr( r ) )
                effect.m_writes.push_back( { gpr, r, { m_gpr[ r ] = result( k_word ) } } );

        for ( std::uint8_t r{ }; r < arch::k_xmm_count; ++r )
            if ( writes.m_registers.has_xmm( r ) ) {
                const auto low{ static_cast< std::size_t >( r ) * 2 };

                const auto& made{ effect.m_writes.emplace_back(
                    model::effect_t::held_t{ xmm, r, { result( k_word ), result( k_word ) } } ) };

                m_xmm[ low ] = made.m_value[ 0 ];

                if ( !by.m_upper_half_of.has_xmm( r ) )
                    m_xmm[ low + 1 ] = made.m_value[ 1 ];

                m_now.m_upper[ low ] = m_now.m_upper[ low + 1 ] = k_none;
            }

        if ( !writes.m_zf )
            return;

        const auto at{ [ & ]( const std::uint8_t bit ) {
            return effect.m_writes.emplace_back( model::effect_t::held_t{ flag, bit, { result( 1 ) } } )
                .m_value.front( );
        } };

        m_flags = { .m_known = true,
                    .m_cf    = at( 0 ),
                    .m_of    = at( 11 ),
                    .m_zf    = at( 6 ),
                    .m_sf    = at( 7 ),
                    .m_pf    = at( 2 ),
                    .m_width = 1,
                    .m_af    = m_arena.constant( 0, 1 ) };
    }

    bool c_static_machine::chooses_bytes( const instruction_t& dec ) {
        if ( dec.m_vector != arch::x64::e_vector_op::pshufb )
            return false;

        const auto by{ dec.m_operands[ dec.m_operand_count - std::size_t{ 1 } ].m_register.xmm( ) };

        return !by || !read_xmm( *by, 0 ).constant( ) || !read_xmm( *by, 1 ).constant( );
    }

    bool c_static_machine::compute( const instruction_t& dec ) {
        using enum model::effect_t::held_t::e_where;

        const auto      code{ code_at( m_now.m_rip ).first( dec.m_length ) };
        model::effect_t out{ .m_kind = model::effect_t::e_kind::compute, .m_code = { std::from_range, code } };
        std::optional< model::effect_t::held_t > apart{ };

        // its memory operand is read beforehand, into a register that it does not use
        if ( std::ranges::contains( dec.operands( ), e_operand_kind::memory, &operand_t::m_kind ) ) {
            apart = read_apart( dec, out.m_code );

            if ( !apart )
                return false;

            out.m_reads.push_back( *apart );
        }

        const auto kept{ arch::x64::decode( out.m_code ) };

        if ( !kept || !kept->m_computes )
            return false;

        const auto is_apart{ [ & ]( const std::uint8_t r ) { return apart && apart->m_index == r; } };

        for ( std::uint8_t r{ }; r < arch::k_gpr_count; ++r )
            if ( kept->m_reads.has_gpr( r ) && !is_apart( r ) )
                out.m_reads.push_back( { gpr, r, { m_gpr[ r ] } } );

        // it may leave a part of the register that it writes
        for ( std::uint8_t r{ }; r < arch::k_xmm_count; ++r )
            if ( ( kept->m_reads | kept->m_writes.m_registers ).has_xmm( r ) && !is_apart( r ) )
                out.m_reads.push_back( { xmm, r, { read_xmm( r, 0 ).id( ), upper_half( r ) } } );

        name_results( out, *kept );

        m_effects->push_back( std::move( out ) );

        return true;
    }

    void c_static_machine::unmodelled( const instruction_t& dec ) {
        if ( dec.m_x87 != arch::x64::e_x87::none ) {
            move_x87( dec );
            return;
        }

        if ( dec.m_mnemonic == arch::x64::e_mnemonic::cpuid && answer_cpuid( ) )
            return;

        if ( dec.m_computes && compute( dec ) )
            return;

        for ( const auto& op : dec.operands( ) )
            if ( op.m_kind == e_operand_kind::memory )
                fail( "it has an instruction with memory that is not modelled" );

        if ( dec.m_flow != e_control_flow::none )
            fail( "it has a jump that is not modelled" );

        if ( !dec.is_known( ) )
            fail( "it has an instruction that is not modelled" );

        const auto& writes{ dec.m_writes };

        // this is no garbage: it does have a value, only nobody can write code for it. the name shows up in the refusal
        const auto written{ m_arena.symbol( std::format( "unmodelled_{:x}", m_now.m_rip ), k_word ) };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( writes.m_registers.has_gpr( r ) )
                m_gpr[ r ] = written;

        for ( std::size_t half{ }; half < m_xmm.size( ); ++half )
            if ( writes.m_registers.has_xmm( half / 2 ) )
                m_xmm[ half ] = m_now.m_upper[ half ] = written;

        if ( !m_flags.m_known )
            return;

        const auto flag{ m_arena.extract( written, 1 ) };

        for ( const auto& [ is_written, at ] :
              { std::pair{ writes.m_cf, &m_flags.m_cf }, std::pair{ writes.m_pf, &m_flags.m_pf },
                std::pair{ writes.m_zf, &m_flags.m_zf }, std::pair{ writes.m_sf, &m_flags.m_sf },
                std::pair{ writes.m_of, &m_flags.m_of }, std::pair{ writes.m_af, &m_flags.m_af } } )
            if ( is_written )
                *at = flag;
    }

} // namespace devmp::devirt::recovery::blocks
