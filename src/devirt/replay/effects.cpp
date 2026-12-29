#include "effects.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <tuple>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/windows/shared_data.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::replay {

    namespace {

        using emulation::c_emulator;
        using model::effect_t;

        constexpr std::string_view k_left{ "left" };
        using arch::k_word;

        /// @brief @p e as a value and a distance from it
        [[nodiscard]] std::pair< symbolic::id_t, std::uint64_t > base_of(
            const symbolic::c_arena& arena, const symbolic::id_t e ) {
            const auto& n{ arena.at( e ) };

            if ( n.m_kind == symbolic::e_kind::constant )
                return { symbolic::k_none, n.m_value };

            if ( n.m_kind == symbolic::e_kind::add ) {
                if ( const auto& a{ arena.at( n.m_a ) }; a.m_kind == symbolic::e_kind::constant )
                    return { n.m_b, a.m_value };
                if ( const auto& b{ arena.at( n.m_b ) }; b.m_kind == symbolic::e_kind::constant )
                    return { n.m_a, b.m_value };
            }

            return { e, 0 };
        }

        [[nodiscard]] bool is_frame_address( const std::uint64_t value ) noexcept {
            const binary::c_address at{ value };

            return at >= c_emulator::k_lowest_frame && at < c_emulator::k_stack_arguments;
        }

    } // namespace

    bool is_leftover( const std::string_view name ) noexcept {
        if ( name.starts_with( k_left ) )
            return true;

        return arch::gpr_named( name ) && !arch::k_win64.argument_in( name );
    }

    std::string left_prefix( const std::size_t call ) {
        return std::format( "{}{}.", k_left, call );
    }

    std::string left_flags( const std::size_t call ) {
        return left_prefix( call ) + "flags";
    }

    c_effects::c_effects(
        symbolic::c_arena&                 arena,
        const emulation::c_program&        image,
        const emulation::call_result_t&    run,
        c_heads&                           heads,
        const std::span< const arrival_t > arrivals )
        : m_arena{ arena },
          m_image{ image },
          m_accesses{ run.m_accesses },
          m_calls{ run.m_outside },
          m_heads{ heads },
          m_arrivals{ arrivals } {
        for ( const auto& s : image.sections( ) )
            if ( vmprotect::holds_variables( image, s ) )
                m_ranges.emplace_back( image.address_of( s.m_rva ), image.address_of( s.m_rva ) + s.m_virtual_size );

        m_ranges.emplace_back(
            binary::windows::k_shared_data, binary::windows::k_shared_data + binary::windows::k_shared_data_size );

        if ( const auto* const own{ image.thread_memory( ) } )
            m_ranges.emplace_back( own->m_address, own->m_address + own->m_bytes.size( ) );

        for ( std::size_t i{ }; i < m_entry.size( ); ++i )
            m_entry[ i ] = m_arena.symbol( model::xmm_name( i / 2, i % 2 ), k_word );

        m_there = m_entry;
    }

    bool c_effects::in_frame( const binary::c_address at, const std::uint8_t size ) const noexcept {
        const auto locals{ at >= m_frame && at + size <= c_emulator::k_entry_rsp };
        const auto home{ at >= c_emulator::k_entry_rsp + k_word && at + size <= c_emulator::k_stack_arguments };

        return m_shared && ( locals || home );
    }

    bool c_effects::has( const binary::c_address at, const std::uint8_t size ) const noexcept {
        return c_emulator::in_scratch( at )
            || in_frame( at, size )
            || std::ranges::any_of( m_ranges, [ & ]( const auto& r ) {
                   return at >= r.first && at + size <= r.second;
               } );
    }

    bool c_effects::may_change( const known_t& k, const symbolic::id_t address, const std::uint8_t size ) const {
        const auto [ a, from ]{ base_of( m_arena, k.m_address ) };
        const auto [ b, to ]{ base_of( m_arena, address ) };

        // the distance is known: they overlap if either reaches into the other
        return a != b || ( to - from < k.m_size ) || ( from - to < size );
    }

    symbolic::id_t c_effects::load(
        const symbolic::id_t    address,
        const binary::c_address at,
        const std::uint8_t      size,
        const std::uint64_t     was,
        const std::size_t       path_before,
        symbolic::bindings_t&   bind ) {
        const auto [ base, offset ]{ base_of( m_arena, address ) };

        for ( const auto& k : m_known )
            if ( const auto [ its, begin ]{ base_of( m_arena, k.m_address ) };
                 its == base && offset - begin < k.m_size && offset - begin + size <= k.m_size )
                return m_arena.extract(
                    m_arena.binary(
                        symbolic::e_kind::shr, k.m_value, m_arena.constant( 8 * ( offset - begin ), k.m_size ) ),
                    size );

        const auto name{ std::format( "m{}_{}", m_loads++, size ) };
        const auto value{ m_arena.symbol( name, size ) };

        bind[ name ]     = was;
        m_loaded[ name ] = was;

        // another read there may find another value
        if ( !binary::windows::in_shared_data( at, size ) )
            m_known.push_back( { address, at, size, value } );

        m_run.m_effects.push_back(
            { .m_kind        = effect_t::e_kind::load,
              .m_path_before = path_before,
              .m_address     = address,
              .m_at          = at,
              .m_size        = size,
              .m_in_frame    = in_frame( at, size ),
              .m_value       = value } );

        return value;
    }

    void c_effects::store(
        const symbolic::id_t    address,
        const binary::c_address at,
        const std::uint8_t      size,
        const symbolic::id_t    value,
        const std::uint64_t     was,
        const std::size_t       path_before ) {
        const auto own{ in_frame( at, size ) };

        if ( size == k_word && is_frame_address( was ) ) {
            m_given = m_given || !own;
            give( was );
        }

        std::erase_if( m_known, [ & ]( const known_t& k ) { return may_change( k, address, size ); } );

        m_known.push_back( { address, at, size, value } );

        record_store(
            { .m_kind        = effect_t::e_kind::store,
              .m_path_before = path_before,
              .m_address     = address,
              .m_at          = at,
              .m_size        = size,
              .m_in_frame    = own,
              .m_value       = value } );
    }

    void c_effects::record_store( effect_t e ) {
        if ( e.m_in_frame )
            m_stores.emplace( e.m_at, m_run.m_effects.size( ) );

        m_run.m_effects.push_back( std::move( e ) );
    }

    bool c_effects::is_return_address( const binary::c_address at, const symbolic::id_t value ) const {
        const auto& n{ m_arena.at( value ) };

        if ( n.m_kind != symbolic::e_kind::constant
             || at < c_emulator::k_lowest_frame
             || at >= c_emulator::k_entry_rsp )
            return false;

        return vmprotect::is_return_address( m_image, binary::c_address{ n.m_value } );
    }

    bool c_effects::returns_to_program( const binary::c_address at, const symbolic::id_t value ) const {
        return is_return_address( at, value )
            && vmprotect::has_usual_name(
                   *m_image.section_at( *m_image.rva_of( binary::c_address{ m_arena.at( value ).m_value } ) ) );
    }

    void c_effects::pushed( const binary::c_address at, const symbolic::id_t value ) {
        if ( returns_to_program( at, value ) )
            m_returns.insert( at );
        else
            m_returns.erase( at );

        for ( std::uint8_t i{ }; i < k_word; ++i ) {
            m_pushed.insert( at + i );

            m_word_of[ at + i ] = at;
        }

        m_read.erase( at );
        m_callers.erase( at );

        if ( !in_frame( at, k_word ) )
            return;

        const auto address{ m_arena.constant( at.value( ), k_word ) };

        std::erase_if( m_known, [ & ]( const known_t& k ) { return may_change( k, address, k_word ); } );
    }

    void c_effects::lose_frame( arch::x64::c_memory& cells ) {
        if ( !m_shared )
            return;

        m_lost = true;

        cells.forget( m_frame, c_emulator::k_entry_rsp, [ this ]( const binary::c_address at ) {
            return is_saved( at );
        } );
        cells.forget( c_emulator::k_entry_rsp + k_word, c_emulator::k_stack_arguments );
    }

    void c_effects::raise_frame( const binary::c_address to, arch::x64::c_memory& cells ) {
        forget_stack( m_frame, to, cells );

        m_frame = to;
    }

    void c_effects::forget_stack(
        const binary::c_address begin, const binary::c_address end, arch::x64::c_memory& cells ) {
        const auto gone{ [ & ]( const binary::c_address at ) { return at >= begin && at < end; } };

        cells.forget( begin, end );

        std::erase_if( m_known, [ & ]( const known_t& k ) { return gone( k.m_at ); } );
        std::erase_if( m_pushed, gone );
        std::erase_if( m_pointed, gone );
        std::erase_if( m_callers, gone );

        const auto first{ m_stores.lower_bound( begin ) };
        const auto last{ m_stores.lower_bound( end ) };

        for ( const auto e : std::ranges::subrange( first, last ) | std::views::values )
            m_run.m_effects[ e ].m_lasts_until = m_made_calls;

        m_stores.erase( first, last );
    }

    bool c_effects::is_saved( const binary::c_address at ) const {
        const auto word{ m_word_of.find( at ) };

        if ( word == m_word_of.end( ) || !is_pushed( at, 1 ) )
            return false;

        const auto returns{ m_returns.contains( word->second ) };

        for ( std::uint8_t i{ }; i < k_word; ++i )
            if ( ( !returns && m_pointed.contains( word->second + i ) ) || !m_pushed.contains( word->second + i ) )
                return false;

        return !m_read.contains( word->second );
    }

    bool c_effects::is_callers( const symbolic::id_t value ) const {
        const auto& n{ m_arena.at( value ) };

        if ( n.m_kind != symbolic::e_kind::symbol )
            return false;

        const auto reg{ arch::gpr_named( n.m_symbol ) };

        return reg && !arch::k_win64.volatiles( ).has_gpr( *reg );
    }

    bool c_effects::is_worth_saving( const symbolic::id_t value ) const {
        const auto& n{ m_arena.at( value ) };

        return n.m_kind != symbolic::e_kind::symbol
            || is_callers( value )
            || !( std::ranges::contains( arch::k_gpr_names, n.m_symbol ) || is_leftover( n.m_symbol ) );
    }

    void c_effects::release(
        const binary::c_address frame, const std::size_t path_before, arch::x64::c_memory& cells ) {
        std::set< binary::c_address > words{ };

        for ( const auto at : m_pushed )
            if ( const auto word{ m_word_of.at( at ) }; word >= frame )
                words.insert( word );

        for ( const auto word : words ) {
            const auto value{ cells.load( m_arena, word, k_word ) };

            if ( value == symbolic::k_none || ( !m_read.contains( word ) && is_worth_saving( value ) ) )
                continue;

            // a return address of the VM. it is forgotten, but it was no write of the function
            if ( is_return_address( word, value ) ) {
                m_read.insert( word );
                continue;
            }

            written( word, k_word );

            // the rest of the frame is written when it is shared
            if ( m_shared && word >= m_frame )
                std::ignore = write_word( word, k_word, path_before, cells );
        }
    }

    void c_effects::read( const binary::c_address at, const std::uint8_t size ) {
        for ( std::uint8_t i{ }; i < size; ++i )
            if ( m_pushed.contains( at + i ) )
                m_read.insert( m_word_of.at( at + i ) );
    }

    void c_effects::give( const std::uint64_t value ) {
        if ( is_frame_address( value ) )
            m_pointed.insert( binary::c_address{ value } );
    }

    void c_effects::written( const binary::c_address at, const std::uint8_t size ) {
        for ( std::uint8_t i{ }; i < size; ++i )
            m_pushed.erase( at + i );

        for ( auto word{ at.align_down( k_word ) }; word < at + size; word += k_word )
            m_callers.erase( word );
    }

    bool c_effects::is_pushed( const binary::c_address at, const std::uint8_t size ) const {
        for ( std::uint8_t i{ }; i < size; ++i )
            if ( m_pushed.contains( at + i ) )
                return true;

        return false;
    }

    bool c_effects::write_word(
        const binary::c_address at,
        const std::uint8_t      size,
        const std::size_t       path_before,
        arch::x64::c_memory&    cells ) {
        for ( std::uint8_t i{ }; i < size; ++i )
            if ( !cells.holds( at + i ) )
                return false;

        if ( is_pushed( at, size ) )
            return size == 1; // a part of it may be written since

        const auto value{ m_arena.extract( cells.load( m_arena, at, size ), size ) };

        if ( is_callers( value ) )
            m_callers.insert( at );

        record_store(
            { .m_kind        = effect_t::e_kind::store,
              .m_path_before = path_before,
              .m_address     = m_arena.constant( at.value( ), k_word ),
              .m_at          = at,
              .m_size        = size,
              .m_in_frame    = true,
              .m_value       = value } );

        return true;
    }

    void c_effects::write_frame(
        const binary::c_address from,
        const binary::c_address to,
        const std::size_t       path_before,
        arch::x64::c_memory&    cells ) {
        const std::array ranges{ std::pair{ from, std::min( to, c_emulator::k_entry_rsp ) },
                                 std::pair{ c_emulator::k_entry_rsp + k_word, to } };

        for ( const auto& [ begin, end ] : ranges )
            for ( auto at{ begin }; at < end; at += k_word )
                if ( !write_word( at, k_word, path_before, cells ) )
                    for ( const auto half : { at, at + 4 } )
                        if ( !write_word( half, 4, path_before, cells ) )
                            for ( std::uint8_t b{ }; b < 4; ++b )
                                std::ignore = write_word( half + b, 1, path_before, cells );
    }

    symbolic::id_t c_effects::xmm_argument( const std::size_t k, const symbolic::id_t value ) {
        if ( value == m_there[ 2 * k ] )
            return symbolic::k_none;

        if ( value == symbolic::k_none || m_arena.at( value ).m_kind == symbolic::e_kind::unknown ) {
            m_error = "it may pass a floating-point value the analysis does not follow";
            return symbolic::k_none;
        }

        return value;
    }

    bool c_effects::has_upper_half( const std::size_t r, const symbolic::id_t value ) const {
        if ( value == m_there[ 2 * r + 1 ] )
            return false;

        if ( value == symbolic::k_none )
            return true;

        const auto& n{ m_arena.at( value ) };

        // a load of a scalar leaves zero there, a copy of a register what happened to be in that one
        return n.m_kind == symbolic::e_kind::constant
                 ? n.m_value != 0
                 : n.m_kind != symbolic::e_kind::symbol
                       || !(
                           std::ranges::contains( m_entry, value )
                           || is_leftover( n.m_symbol )
                           || n.m_symbol.starts_with( model::k_answers_in_xmm0[ 1 ] ) );
    }

    std::optional< model::effect_t > c_effects::callee( const symbolic::id_t target ) const {
        const auto& made{ m_calls[ m_made_calls ] };
        effect_t    out{ .m_kind = effect_t::e_kind::call, .m_rsp = made.m_rsp };

        if ( target != symbolic::k_none && m_arena.at( target ).m_kind != symbolic::e_kind::constant ) {
            out.m_import = "a function it has a pointer to";
            out.m_target = target;
        }
        else if ( made.m_import != nullptr ) {
            out.m_import = made.m_import->m_name;
            out.m_slot   = made.m_import->m_slot_rva;
        }
        else if ( made.m_own ) {
            out.m_import = emulation::name_of( made );
            out.m_own    = made.m_own;
        }
        else {
            return std::nullopt;
        }

        return out;
    }

    symbolic::id_t c_effects::stack_argument(
        const std::size_t k, const std::size_t path_before, arch::x64::c_memory& cells, symbolic::bindings_t& bind ) {
        const auto& made{ m_calls[ m_made_calls ] };
        const auto  at{ made.m_rsp + arch::k_win64.stack_place( k ) };

        // a word of the stack may be written in part
        for ( auto size{ k_word }; size != 0; size /= 2 )
            if ( !is_pushed( at, size ) )
                if ( const auto value{ cells.load( m_arena, at, size ) }; value != symbolic::k_none )
                    // the VM saves with moves, not pushes
                    return is_callers( value ) ? symbolic::k_none : value;

        // a tail call: the callee finds this function's own stack arguments
        if ( made.m_rsp == c_emulator::k_entry_rsp )
            return m_arena.symbol( arch::k_win64.name_of( k ), k_word );

        if ( m_lost && in_frame( at, k_word ) && !is_pushed( at, k_word ) && !m_callers.contains( at ) )
            return load(
                m_arena.constant( at.value( ), k_word ), at, k_word, made.m_arguments[ k ], path_before, bind );

        return symbolic::k_none;
    }

    void c_effects::call(
        const symbolic::id_t  target,
        registers_t&          registers,
        xmms_t&               xmms,
        const arch::gprs_t&   after,
        const std::size_t     path_before,
        arch::x64::c_memory&  cells,
        symbolic::bindings_t& bind ) {
        if ( m_made_calls >= m_calls.size( ) ) {
            m_error = "the run has more calls than were recorded";
            return;
        }

        auto e{ callee( target ) };

        if ( !e ) {
            m_error = "it calls a function nothing leads to";
            return;
        }

        const auto& made{ m_calls[ m_made_calls ] };
        const auto  frame{ made.m_rsp + k_word };

        if ( made.m_import != nullptr && arch::is_vectorcall( made.m_import->m_name ) )
            m_error = std::format( "it calls {}, which takes whole vectors", made.m_import->m_name );

        for ( std::size_t k{ }; k < made.m_arguments.size( ); ++k ) {
            const auto in_register{ k < arch::c_calling_convention::k_registers };

            // beyond its own return address the function has nothing to pass
            if ( !in_register
                 && made.m_rsp != c_emulator::k_entry_rsp
                 && made.m_rsp + arch::k_win64.stack_place( k ) + k_word > c_emulator::k_entry_rsp )
                break;

            auto value{ symbolic::k_none };

            if ( !in_register )
                value = stack_argument( k, path_before, cells, bind );
            else if ( const auto r{ arch::k_win64.register_of( k ) }; !made.m_unread.has_gpr( r ) )
                value = registers[ r ];

            // this address is the home of the callee's arguments. only setjmp gets it, and it would return into this
            // very frame, which the new code does not have
            if ( in_register && value != symbolic::k_none && made.m_arguments[ k ] == frame.value( ) )
                m_error = "it gives the address of its whole frame away, as setjmp takes it";

            if ( value != symbolic::k_none && is_frame_address( made.m_arguments[ k ] ) ) {
                m_given = true;
                give( made.m_arguments[ k ] );
            }

            e->m_arguments.push_back( value );
        }

        for ( std::size_t k{ }; k < e->m_xmms.size( ); ++k )
            if ( e->m_xmms[ k ] = xmm_argument( k, xmms[ 2 * k ] ); e->m_xmms[ k ] != symbolic::k_none
                                                                    && made.m_vectors.has_xmm( k )
                                                                    && has_upper_half( k, xmms[ 2 * k + 1 ] ) )
                m_error = std::format( "it passes a vector in xmm{}, and only its low half is followed", k );

        if ( m_given )
            share_frame( frame, path_before, cells );

        // the home of the register arguments belongs to the called function
        cells.forget( frame, frame + arch::k_win64.home_slots( ) * k_word );
        m_known.clear( );

        m_lost = false;

        const auto symbol{ [ & ]( std::string name, const std::uint64_t value ) {
            bind[ name ] = value;
            return m_arena.symbol( std::move( name ), k_word );
        } };

        leave_registers( registers, xmms, after, bind );

        e->m_kept        = made.m_kept;
        e->m_value       = symbol( std::format( "call{}", m_made_calls ), made.m_rax );
        e->m_path_before = path_before;

        registers[ arch::k_win64.result( ) ] = e->m_value;

        if ( made.m_second )
            registers[ arch::k_win64.second_result( ) ] = e->m_second =
                symbol( model::second_name( m_made_calls ), *made.m_second );

        for ( std::size_t half{ }; half < e->m_xmm0.size( ); ++half )
            m_there[ half ] = xmms[ half ] = e->m_xmm0[ half ] =
                symbol( model::answer_name( m_made_calls, half ), made.m_xmm0[ half ] );

        ++m_made_calls;
        m_run.m_effects.push_back( std::move( *e ) );
    }

    void c_effects::share_frame(
        const binary::c_address frame, const std::size_t path_before, arch::x64::c_memory& cells ) {
        release( frame, path_before, cells );

        if ( !m_shared )
            write_frame( frame, c_emulator::k_stack_arguments, path_before, cells );
        else if ( frame < m_frame )
            write_frame( frame, m_frame, path_before, cells );

        m_frame  = m_shared ? std::min( frame, m_frame ) : frame;
        m_shared = true;

        lose_frame( cells );
    }

    void c_effects::leave_registers(
        registers_t& registers, xmms_t& xmms, const arch::gprs_t& after, symbolic::bindings_t& bind ) {
        const auto left{ left_prefix( m_made_calls ) };
        const auto changed{ arch::k_win64.volatiles( ) - m_calls[ m_made_calls ].m_kept };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( changed.has_gpr( r ) ) {
                const auto name{ left + arch::k_gpr_names[ r ] };

                registers[ r ] = m_arena.symbol( name, k_word );
                bind[ name ] = m_left[ name ] = after[ r ];
            }

        for ( std::size_t i{ }; i < xmms.size( ); ++i )
            if ( changed.has_xmm( i / 2 ) )
                m_there[ i ] = xmms[ i ] = m_arena.symbol( left + model::xmm_name( i / 2, i % 2 ), k_word );
    }

    symbolic::id_t c_effects::flags_left( symbolic::bindings_t& bind ) {
        const auto call{ m_made_calls - 1 };
        const auto name{ left_flags( call ) };

        bind[ name ] = m_left[ name ] = m_calls[ call ].m_flags;

        return m_arena.symbol( name, k_word );
    }

    struct c_effects::arriving_t {
        std::size_t           m_head{ };
        std::size_t           m_step{ };
        effect_t              m_effect{ };
        symbolic::bindings_t& m_bind;
    };

    bool c_effects::is_of_inputs( const symbolic::id_t e ) {
        const auto [ it, added ]{ m_of_inputs.emplace( e, false ) };

        if ( !added )
            return it->second;

        if ( m_arena.at( e ).m_kind == symbolic::e_kind::constant )
            return it->second = true;

        std::set< std::string > names{ };

        m_arena.collect_symbols( e, names );

        const auto is_input{ []( const std::string& name ) {
            return std::ranges::contains( arch::k_gpr_names, name )
                || name.starts_with( "arg_" )
                || name.starts_with( "xmm" );
        } };

        // no symbols does not mean constant: it may be an unknown
        return it->second = !names.empty( ) && std::ranges::all_of( names, is_input );
    }

    std::uint64_t c_effects::seen_at(
        const binary::c_address at, const std::uint8_t size, const std::size_t step ) const {
        std::uint64_t       out{ };
        std::vector< bool > is_seen( size );
        auto                left{ size };

        for ( auto a{ std::ranges::lower_bound( m_accesses, step, { }, &emulation::access_t::m_step ) };
              a != m_accesses.end( ) && left != 0; ++a ) {
            if ( a->m_address >= at + size || at >= a->m_address + a->m_size )
                continue;

            for ( std::uint8_t i{ }; i < size; ++i )
                if ( !is_seen[ i ] && a->covers( at + i ) ) {
                    is_seen[ i ] = true;

                    --left;

                    if ( !a->m_write && a->has_value( ) )
                        out |= std::uint64_t{ a->byte_at( at + i ) } << ( 8U * i );
                }
        }

        return out;
    }

    symbolic::id_t c_effects::arrived(
        arriving_t&                          at,
        const std::size_t                    part,
        const symbolic::id_t                 value,
        const std::optional< std::uint64_t > real ) {
        const auto size{ m_heads[ at.m_head ].m_parts[ part ].m_place.m_size };
        const auto was{ value != symbolic::k_none ? m_arena.evaluate( value, at.m_bind, m_values ) : real };
        const auto unknown{ value != symbolic::k_none && !was && m_arena.may_lack_value( value ) };

        if ( m_heads.stays( at.m_head, part, value, value != symbolic::k_none && !unknown && is_of_inputs( value ) ) )
            return value;

        auto name{ state_name( m_visits, at.m_head, part, size ) };

        if ( was ) {
            at.m_bind[ name ] = *was;

            m_state[ name ] = *was;
        }

        const auto symbol{ m_arena.symbol( std::move( name ), size ) };

        at.m_effect.m_state.resize( std::max( at.m_effect.m_state.size( ), part + 1 ) );
        at.m_effect.m_state[ part ] = { .m_symbol = symbol,
                                        .m_value  = unknown ? model::lost_value( m_arena, size ) : value };

        // what is not known here is not known after it
        return unknown ? m_arena.unknown( size ) : symbol;
    }

    void c_effects::arrive_memory( arriving_t& at, arch::x64::c_memory& cells ) {
        // the words with a byte of the function's own in them, and which bytes
        std::map< binary::c_address, std::uint8_t > words{ };
        const auto                                  is_memory{ [ this ]( const binary::c_address byte ) {
            return has( byte, 1 ) && !( in_frame( byte, 1 ) && is_pushed( byte, 1 ) );
        } };

        for ( const auto& [ byte, cell ] : cells.cells( ) )
            if ( const auto word{ byte.align_down( k_word ) }; !is_memory( byte ) )
                words[ word ] |= static_cast< std::uint8_t >( 1U << ( byte - word ) );

        // what the program's memory holds is read there
        if ( m_shared ) {
            const auto kept{ [ & ]( const binary::c_address at_byte ) { return is_pushed( at_byte, 1 ); } };

            m_lost = true;

            cells.forget( m_frame, c_emulator::k_entry_rsp, kept );
            cells.forget( c_emulator::k_entry_rsp + k_word, c_emulator::k_stack_arguments, kept );
        }

        for ( const auto& [ word, held ] : words )
            m_heads.cover( at.m_head, word, k_word, held );

        for ( std::size_t p{ }; p < m_heads[ at.m_head ].m_parts.size( ); ++p ) {
            const auto& part{ m_heads[ at.m_head ].m_parts[ p ] };
            const auto  where{ part.m_place };

            if ( where.m_kind != state_place_t::e_kind::memory || part.m_split )
                continue;

            // another visit had a word there. after this one nothing may use it
            if ( is_memory( where.m_address ) ) {
                std::ignore = arrived( at, p, m_arena.unknown( where.m_size ), std::nullopt );
                continue;
            }

            const auto value{ cells.load( m_arena, where.m_address, where.m_size ) };
            const auto now{ arrived(
                at, p, value,
                value == symbolic::k_none ? std::optional{ seen_at( where.m_address, where.m_size, at.m_step ) }
                                          : std::nullopt ) };

            if ( now != value )
                cells.store( where.m_address, now, where.m_size );
        }
    }

    std::vector< std::pair< binary::c_address, std::uint64_t > > c_effects::returns(
        const arch::x64::c_memory& cells ) const {
        std::set< binary::c_address > words{ };

        for ( const auto& [ byte, word ] : m_word_of )
            if ( byte == word && is_pushed( word, k_word ) )
                words.insert( word );

        std::vector< std::pair< binary::c_address, std::uint64_t > > out{ };

        for ( const auto word : words ) {
            const auto value{ cells.load( m_arena, word, k_word ) };

            if ( value == symbolic::k_none || m_arena.at( value ).m_kind != symbolic::e_kind::constant )
                continue;

            const auto to{ m_arena.at( value ).m_value };
            const auto rva{ m_image.rva_of( binary::c_address{ to } ) };

            if ( rva && m_image.is_code( *rva ) )
                out.emplace_back( word, to );
        }

        return out;
    }

    void c_effects::arrive(
        registers_t&          registers,
        xmms_t&               xmms,
        const arch::gprs_t&   real,
        const std::size_t     path_before,
        arch::x64::c_memory&  cells,
        symbolic::bindings_t& bind ) {
        const auto& arrival{ m_arrivals[ m_visits ] };
        const auto  head{ m_heads.at(
            { .m_position = arrival.m_position,
              .m_rsp      = binary::c_address{ real[ arch::k_rsp ] },
              .m_frame    = m_frame,
              .m_given    = m_given,
              .m_shared   = m_shared,
              .m_returns  = returns( cells ) } ) };
        arriving_t  at{ .m_head = head, .m_step = arrival.m_step, .m_bind = bind };

        at.m_effect.m_kind        = effect_t::e_kind::arrive;
        at.m_effect.m_path_before = path_before;
        at.m_effect.m_head        = head;

        for ( std::uint8_t r{ }; r < arch::k_gpr_count; ++r )
            if ( r != arch::k_rsp )
                registers[ r ] = arrived(
                    at, m_heads.part( head, { .m_kind = state_place_t::e_kind::gpr, .m_index = r } ), registers[ r ],
                    std::nullopt );

        for ( std::size_t i{ }; i < xmms.size( ); ++i ) {
            const auto untouched{ xmms[ i ] == m_there[ i ] };
            const auto part{ m_heads.part(
                head, { .m_kind = state_place_t::e_kind::xmm, .m_index = static_cast< std::uint8_t >( i ) } ) };
            const auto touched{ m_heads.is_touched( head, part, !untouched ) };

            xmms[ i ] = arrived(
                at, part, xmms[ i ] != symbolic::k_none ? xmms[ i ] : m_arena.unknown( k_word ), std::nullopt );

            if ( !touched )
                m_there[ i ] = xmms[ i ];
        }

        arrive_memory( at, cells );

        m_heads[ head ].m_met = true;
        m_known.clear( );
        m_run.m_effects.push_back( std::move( at.m_effect ) );

        ++m_visits;
    }

    model::effect_run_t c_effects::finish(
        std::vector< symbolic::id_t >              path,
        const symbolic::id_t                       rax,
        const std::span< const symbolic::id_t, 2 > halves ) {
        if ( m_error.empty( ) && m_made_calls != m_calls.size( ) )
            m_error = std::format(
                "{} of the {} calls of a run are not recorded", m_calls.size( ) - m_made_calls, m_calls.size( ) );

        // an untouched low half means that the upper half was not touched either
        const auto is_there{ halves.front( ) == m_there[ 0 ] };

        for ( std::size_t half{ }; half < m_run.m_xmm0.size( ); ++half ) {
            const auto v{ halves[ half ] };

            if ( ( half != 0 && is_there ) || v == m_there[ half ] )
                continue;

            if ( m_error.empty( ) && ( v == symbolic::k_none || m_arena.at( v ).m_kind == symbolic::e_kind::unknown ) )
                m_error = half == 0 ? "it may return a floating-point value the analysis does not follow"
                                    : "it may return a vector the analysis does not follow";

            m_run.m_xmm0[ half ] = v;
        }

        m_run.m_path = std::move( path );
        m_run.m_rax  = rax;

        return std::move( m_run );
    }

} // namespace devmp::devirt::replay
