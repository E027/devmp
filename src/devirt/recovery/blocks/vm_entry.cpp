#include "vm_entry.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <ranges>
#include <string>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/vmprotect/discover.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::recovery::blocks {

    using emulation::c_emulator;
    using symbolic::e_kind;
    using symbolic::id_t;
    using symbolic::k_none;

    namespace {

        /// @brief the symbol of what the GPR @p r holds at the entry of a function. empty if the function cannot rely
        ///        on it
        [[nodiscard]] std::string name_of( const std::size_t r ) {
            const auto* const name{ arch::k_gpr_names[ r ] };

            if ( arch::k_win64.argument_in( name ) )
                return name;

            return arch::k_win64.volatiles( ).has_gpr( r ) ? std::string{ } : entry_name( r );
        }

        [[nodiscard]] std::optional< binary::c_address > in_stack( const symbolic::c_arena& arena, const id_t e ) {
            const auto number{ arena.constant_of( e ) };

            if ( !number || !c_emulator::in_stack( binary::c_address{ *number } ) )
                return std::nullopt;

            return binary::c_address{ *number };
        }

        /// @brief the highest address in the stack that a register has in @p s: the one closest to the caller
        [[nodiscard]] std::optional< binary::c_address > highest_in_stack(
            const symbolic::c_arena& arena, const state_t& s ) {
            std::optional< binary::c_address > out{ };

            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                if ( const auto at{ in_stack( arena, s.m_gpr[ r ] ) }; at && *at <= c_emulator::k_entry_rsp )
                    out = std::max( out, at );

            return out;
        }

        /// @brief what a function is given in registers, and what it has to preserve
        [[nodiscard]] std::set< std::string > names_at_entry( ) {
            std::set< std::string > out{ };

            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                if ( const auto name{ name_of( r ) }; r != arch::k_rsp && !name.empty( ) )
                    out.insert( name );

            return out;
        }

        /// @brief whether the VM has all registers of the caller on the stack from @p from on. it puts them there to go
        ///        from one block of bytecode to another
        [[nodiscard]] bool has_registers_on_stack(
            symbolic::c_arena& arena, const state_t& s, const binary::c_address from ) {
            auto missing{ names_at_entry( ) };

            for ( auto at{ from }; at < c_emulator::k_entry_rsp; at += k_word )
                if ( const auto held{ s.m_stack.load( arena, at, k_word ) };
                     held != k_none && arena.at( held ).m_kind == e_kind::symbol )
                    missing.erase( arena.at( held ).m_symbol );

            return missing.empty( );
        }

        /// @brief whether something there is computed from these registers. a byte of one, wherever it is now, is not
        [[nodiscard]] bool has_computed_on_stack(
            c_static_machine& machine, const state_t& s, const binary::c_address from ) {
            const auto&             arena{ machine.arena( ) };
            const auto&             cells{ s.m_stack.cells( ) };
            const auto              end{ cells.lower_bound( c_emulator::k_entry_rsp ) };
            std::set< id_t >        seen{ };
            std::set< std::string > used{ };

            for ( auto cell{ cells.lower_bound( from ) }; cell != end; ++cell )
                if ( const auto source{ machine.in_whole( cell->second ).m_source };
                     arena.at( source ).m_kind != e_kind::symbol && seen.insert( source ).second )
                    arena.collect_symbols( source, used );

            return std::ranges::any_of( names_at_entry( ), [ &used ]( const auto& name ) {
                return used.contains( name );
            } );
        }

        /// @brief how far the stack of a call is from the one of the first state
        struct shift_t {
            binary::c_address m_from{ }; ///< the registers of the caller begin here
            std::uint64_t     m_registers{ };
            std::uint64_t     m_below{ }; ///< the same for the data of the VM below them
        };

        /// @brief the values that the symbols of the entry have in a call
        class c_bindings {
        public:
            c_bindings( const symbolic::c_arena& arena, const shift_t& shift ) : m_arena{ arena }, m_shift{ shift } {}

            /// @brief whether @p now, found in the call, can stand for @p was from the first state
            [[nodiscard]] bool take( const id_t was, const id_t now ) {
                const auto& a{ m_arena.at( was ) };

                if ( was == now )
                    return a.m_kind != e_kind::symbol || bind( a.m_symbol, now );

                if ( now == k_none )
                    return false;

                if ( a.m_kind == e_kind::symbol )
                    return is_garbage( a.m_symbol ) || bind( a.m_symbol, now );

                const auto& b{ m_arena.at( now ) };

                if ( a.m_kind != e_kind::constant || b.m_kind != e_kind::constant || a.m_width != b.m_width )
                    return false;

                const binary::c_address at{ a.m_value };

                return c_emulator::in_stack( at )
                    && b.m_value == a.m_value + ( at >= m_shift.m_from ? m_shift.m_registers : m_shift.m_below );
            }

            [[nodiscard]] id_t of( const std::string& name ) const {
                const auto known{ m_values.find( name ) };

                return known != m_values.end( ) ? known->second : k_none;
            }

        private:
            [[nodiscard]] bool bind( const std::string& name, const id_t value ) {
                return m_values.try_emplace( name, value ).first->second == value;
            }

            const symbolic::c_arena&                m_arena;
            shift_t                                 m_shift{ };
            std::unordered_map< std::string, id_t > m_values{ };
        };

    } // namespace

    state_t c_vm_entry::begin( state_t state ) {
        m_first = state;

        if ( m_idle.empty( ) )
            return state;

        state.m_flags = m_machine.flags_in( state );

        for ( const auto& l : m_idle )
            if ( l.m_where == location_t::e_where::gpr )
                state.m_gpr[ static_cast< std::size_t >( l.m_at ) ] = m_machine.garbage( k_word );
            else if ( l.m_where == location_t::e_where::flag )
                state.m_flags.*k_flags[ l.m_at ] = m_machine.garbage( 1 );
            else
                state.m_stack.forget( binary::c_address{ l.m_at }, binary::c_address{ l.m_at } + l.m_size );

        return state;
    }

    std::expected< c_vm_entry::call_t, id_t > c_vm_entry::call( const state_t& now ) {
        // the VM puts the registers on the stack last. its own data is further down
        const auto rsp{ in_stack( m_arena, m_first.m_gpr[ arch::k_rsp ] ) };
        const auto highest{ highest_in_stack( m_arena, m_first ) };
        id_t       unknown{ k_none };

        if ( !rsp || !highest || *highest <= *rsp )
            return std::unexpected( k_none );

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
            const auto to{ in_stack( m_arena, now.m_gpr[ r ] ) };

            if ( r == arch::k_rsp || in_stack( m_arena, m_first.m_gpr[ r ] ) != highest || !to || *to > *highest )
                continue;

            auto out{ call_from( now, *highest, to->value( ) - highest->value( ) ) };

            if ( out ) {
                m_base = r;
                return out;
            }

            if ( out.error( ) != k_none )
                unknown = out.error( );
        }

        return std::unexpected( unknown );
    }

    std::set< location_t > c_vm_entry::others_below(
        const state_t& now, const binary::c_address from, const std::uint64_t by ) {
        const auto             rsp{ *in_stack( m_arena, m_first.m_gpr[ arch::k_rsp ] ) };
        const auto&            cells{ m_first.m_stack.cells( ) };
        std::set< location_t > out{ };

        for ( auto cell{ cells.lower_bound( rsp ) }; cell != cells.end( ) && cell->first < from; ++cell )
            if ( const auto at{ cell->first };
                 m_first.m_stack.load( m_arena, at, 1 ) != now.m_stack.load( m_arena, at + by, 1 ) )
                out.insert( { location_t::e_where::stack, at.value( ), 1 } );

        const auto flags{ m_machine.flags_in( m_first ) };
        const auto flags_now{ m_machine.flags_in( now ) };

        for ( std::size_t f{ }; f < k_flags.size( ); ++f )
            if ( flags.*k_flags[ f ] != flags_now.*k_flags[ f ] )
                out.insert( { location_t::e_where::flag, f, 1 } );

        return out;
    }

    std::expected< c_vm_entry::call_t, id_t > c_vm_entry::call_from(
        const state_t& now, const binary::c_address from, const std::uint64_t by ) {
        const auto rsp{ in_stack( m_arena, m_first.m_gpr[ arch::k_rsp ] ) };
        const auto rsp_now{ in_stack( m_arena, now.m_gpr[ arch::k_rsp ] ) };

        if ( !rsp || !rsp_now )
            return std::unexpected( k_none );

        const auto below{ rsp_now->value( ) - rsp->value( ) };
        call_t     out{ .m_other = others_below( now, from, below ) };
        c_bindings bindings{ m_arena, { .m_from = from, .m_registers = by, .m_below = below } };

        for ( auto at{ from }; at <= c_emulator::k_entry_rsp; at += k_word )
            if ( const auto was{ m_first.m_stack.load( m_arena, at, k_word ) };
                 was != k_none && !bindings.take( was, now.m_stack.load( m_arena, at + by, k_word ) ) )
                out.m_other.insert( { location_t::e_where::stack, at.value( ), k_word } );

        const auto back{ now.m_stack.load( m_arena, c_emulator::k_entry_rsp + by, k_word ) };

        if ( !is_own_return_address( m_arena, back ) ) {
            const auto number{ m_arena.constant_of( back ) };

            if ( !number )
                return std::unexpected( back );

            // pieces of the protector begin inside of the VM as well, with any number in that place
            if ( !m_machine.may_come_back( binary::c_address{ *number } ) )
                return std::unexpected( k_none );
        }

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r ) {
            if ( r == arch::k_rsp ) {
                out.m_gpr[ r ] = m_arena.constant( c_emulator::k_entry_rsp.value( ) + by, k_word );
                continue;
            }

            const auto name{ name_of( r ) };

            out.m_gpr[ r ] = name.empty( ) ? m_machine.garbage( k_word ) : bindings.of( name );

            if ( out.m_gpr[ r ] == k_none )
                return std::unexpected( k_none );
        }

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( !bindings.take( m_first.m_gpr[ r ], now.m_gpr[ r ] ) )
                out.m_other.insert( { location_t::e_where::gpr, r, k_word } );

        return out;
    }

    bool c_vm_entry::holds_something( const binary::c_address word ) const {
        for ( std::uint64_t i{ }; i < k_word; ++i )
            if ( const auto held{ m_first.m_stack.load( m_arena, word + i, 1 ) };
                 held != k_none && !m_idle.contains( { location_t::e_where::stack, ( word + i ).value( ), 1 } ) )
                return true;

        return false;
    }

    std::optional< emulation::inner_entry_t > c_vm_entry::inner( ) const {
        const auto from{ in_stack( m_arena, m_first.m_gpr[ m_base ] ) };

        if ( m_base == arch::k_rsp || !from )
            return std::nullopt;

        emulation::inner_entry_t out{ .m_function = m_function,
                                      .m_at       = m_first.m_rip,
                                      .m_base     = m_base,
                                      .m_return   = c_emulator::k_entry_rsp - *from };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( const auto& n{ m_arena.at( m_first.m_gpr[ r ] ) };
                 n.m_kind == e_kind::constant
                 && !in_stack( m_arena, m_first.m_gpr[ r ] )
                 && !m_idle.contains( { location_t::e_where::gpr, r, k_word } ) )
                out.m_registers.emplace_back( r, n.m_value );

        out.m_depth = *from - in_stack( m_arena, m_first.m_gpr[ arch::k_rsp ] ).value_or( *from );

        for ( std::uint64_t down{ k_word }; down < out.m_depth + k_word; down += k_word )
            if ( holds_something( *from - down ) )
                out.m_held.push_back( down );

        for ( auto at{ *from }; at < c_emulator::k_entry_rsp; at += k_word ) {
            const auto held{ m_first.m_stack.load( m_arena, at, k_word ) };

            if ( held == k_none || m_arena.at( held ).m_kind != e_kind::symbol )
                continue;

            const auto& name{ m_arena.at( held ).m_symbol };

            if ( is_garbage( name ) )
                out.m_words.push_back( at - *from );

            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                if ( r != arch::k_rsp && !arch::k_win64.volatiles( ).has_gpr( r ) && name == entry_name( r ) )
                    out.m_saved.emplace_back( at - *from, r );
        }

        return out;
    }

    bool c_vm_entry::admits( const call_t& call ) {
        const auto size{ m_idle.size( ) };

        m_idle.insert( call.m_other.begin( ), call.m_other.end( ) );

        return m_idle.size( ) == size;
    }

    bool only_looks( const std::span< const model::effect_t > effects ) {
        return std::ranges::all_of( effects, &model::effect_t::m_of_thread );
    }

    namespace {

        /// @brief runs the instruction at which @p machine is. false if there is more than one way to go on, or none
        [[nodiscard]] bool goes_on( c_static_machine& machine ) {
            const auto* const dec{ machine.fetch( ) };

            if ( dec == nullptr || machine.undecided( *dec ) )
                return false;

            machine.step( *dec );

            return machine.error( ).empty( ) && !machine.returned( ) && machine.ended_by( ) == arch::e_trap::none;
        }

        /// @brief whether the VM has gone to another block of bytecode, from @p before to @p now. within a block it
        ///        reads a few bytes at a time
        [[nodiscard]] bool is_other_block( const binary::c_address before, const binary::c_address now ) noexcept {
            return std::max( before, now ) - std::min( before, now ) > 2UZ * k_word;
        }

        /// @brief follows the bytecode from @p first, where it begins, for as long as there is one way and the program
        ///        does nothing. gives the beginning of the last block for which the VM has the registers of the caller
        ///        where it was entered with them, untouched
        /// @param effects of @p machine
        [[nodiscard]] state_t last_untouched(
            c_static_machine& machine, const std::vector< model::effect_t >& effects, state_t first ) {
            constexpr std::size_t k_max_steps{ 200'000 };

            auto& arena{ machine.arena( ) };

            const auto registers_at{ highest_in_stack( arena, first ).value_or( c_emulator::k_entry_rsp ) };
            auto       bytecode{ first.m_bytecode };
            auto       is_begun{ true }; ///< the block has done something already
            auto       out{ std::move( first ) };

            for ( std::size_t k{ }; k < k_max_steps && only_looks( effects ) && goes_on( machine ); ++k ) {
                if ( !machine.jumped( ) )
                    continue;

                auto now{ machine.state( ) };

                if ( is_other_block( std::exchange( bytecode, now.m_bytecode ), now.m_bytecode ) )
                    is_begun = false;

                if ( !is_begun
                     && highest_in_stack( arena, now ) == registers_at
                     && has_registers_on_stack( arena, now, registers_at )
                     && !has_computed_on_stack( machine, now, registers_at )
                     && now.m_xmm == out.m_xmm ) {
                    is_begun = true;
                    out      = std::move( now );
                }
            }

            return out;
        }

    } // namespace

    std::optional< path_to_vm_t > path_to_vm( c_static_machine& machine, const binary::c_address function ) {
        constexpr std::size_t k_max_passed{ 20'000 };

        std::vector< model::effect_t > effects{ };
        path_to_vm_t                   out{ };

        machine.resume( machine.entered( function ), effects );

        while ( !machine.jumped( ) || machine.bytecode( ) == binary::c_address{ } ) {
            if ( out.m_passed.size( ) >= k_max_passed || !goes_on( machine ) )
                return std::nullopt;

            out.m_passed.push_back( machine.rip( ) );
        }

        out.m_state = machine.state( );

        if ( machine.image( ).loader( ) != nullptr )
            out.m_state = last_untouched( machine, effects, std::move( out.m_state ) );

        return out;
    }

    std::vector< emulation::inner_entry_t > moved(
        const std::span< const emulation::inner_entry_t > entries,
        const emulation::c_program&                       there,
        const std::uint64_t                               distance ) {
        std::vector< emulation::inner_entry_t > out{ };

        for ( auto entry : entries ) {
            symbolic::c_arena arena{ };
            c_static_machine  machine{ arena, there, nullptr, { } };

            entry.m_function += distance;
            entry.m_at += distance;

            const auto path{ path_to_vm( machine, entry.m_function ) };

            if ( !path )
                continue;

            for ( auto& [ r, value ] : entry.m_registers )
                value = arena.constant_of( path->m_state.m_gpr[ r ] ).value_or( value );

            out.push_back( std::move( entry ) );
        }

        return out;
    }

    c_vm_functions::c_vm_functions(
        const emulation::c_program& image, const std::span< const vmprotect::vm_function_t > found ) {
        std::set< binary::c_rva > heads{ };

        for ( const auto& entry : vmprotect::scan_vm_entries( image ) )
            if ( const auto at{ entry.m_site_rva }; image.function_begin( at ) == at || image.is_called_at( at ) )
                heads.insert( at );

        add( image, heads );
        add( image,
             found | std::views::transform( &vmprotect::vm_function_t::m_head_rva ) | std::ranges::to< std::set >( ) );
    }

    void c_vm_functions::add( const emulation::c_program& image, const std::set< binary::c_rva >& heads ) {
        std::map< decltype( m_functions )::key_type, std::set< binary::c_address > > begun{ };
        std::set< binary::c_address >                                                passed{ };

        for ( const auto at : heads ) {
            if ( vmprotect::loses_return_address( image, at ) )
                continue;

            symbolic::c_arena arena{ };
            c_static_machine  machine{ arena, image, nullptr, { } };

            const auto function{ image.address_of( at ) };

            if ( const auto path{ path_to_vm( machine, function ) } ) {
                begun[ { path->m_state.m_rip, path->m_state.m_bytecode } ].insert( function );
                passed.insert_range( path->m_passed );
            }
        }

        for ( auto& [ place, functions ] : begun ) {
            // this may be a piece of the code with which another function enters the VM
            std::erase_if( functions, [ & ]( const auto at ) { return passed.contains( at ); } );

            m_functions.try_emplace(
                place, functions.size( ) == 1 ? std::optional{ *functions.begin( ) } : std::nullopt );
        }
    }

    std::optional< binary::c_address > c_vm_functions::at(
        const binary::c_address rip, const binary::c_address bytecode ) const {
        const auto found{ m_functions.find( { rip, bytecode } ) };

        return found != m_functions.end( ) ? found->second : std::nullopt;
    }

} // namespace devmp::devirt::recovery::blocks
