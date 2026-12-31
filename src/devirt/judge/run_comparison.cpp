#include "run_comparison.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <format>
#include <map>
#include <optional>
#include <ranges>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "devirt/judge/watched_run.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::judge {

    using emulation::c_emulator;

    using arch::k_word;
    using enum differing_word_t::e_what;

    namespace {

        constexpr unsigned      k_half_bits{ 32 };
        constexpr std::uint64_t k_half{ symbolic::low_bits( k_half_bits ) };

        /// @brief the forms in which the VM keeps an address: as it is, negated, complemented
        constexpr std::array< std::uint64_t ( * )( std::uint64_t ), 3 > k_forms{
            []( const std::uint64_t v ) { return v; },
            []( const std::uint64_t v ) { return 0 - v; },
            []( const std::uint64_t v ) { return ~v; },
        };

        /// @brief whether the half of @p was that begins at bit @p at is the same in @p here, or belongs to an address
        ///        in the frame that has moved by @p by. addresses that belong to the caller move by @p stack_moved only
        [[nodiscard]] bool is_half_moved(
            const seen_value_t& was,
            const std::uint64_t here,
            const unsigned      at,
            const std::uint64_t by,
            const std::uint64_t stack_moved ) {
            if ( ( ( was.m_value ^ here ) >> at & was.m_known >> at & k_half ) == 0 )
                return true;

            // the other half is the same for every address on the stack
            const auto end{ c_emulator::k_entry_rsp.value( ) };
            const auto whole{ at == 0 ? ( end & ~k_half ) | ( was.m_value & k_half )
                                      : ( was.m_value & ~k_half ) | ( end & k_half ) };

            return ( was.m_known >> at & k_half ) == k_half
                && is_frame_address( whole )
                && ( by == stack_moved || !is_of_caller( binary::c_address{ whole } ) )
                && ( ( whole + by ) >> at & k_half ) == ( here >> at & k_half );
        }

        [[nodiscard]] std::uint64_t differing_bytes_of( const seen_value_t& was, const std::uint64_t here ) noexcept {
            return differing_bytes( was.m_value, here ) & was.m_known;
        }

    } // namespace

    seen_value_t& differing_word_t::in( seen_run_t& run ) const {
        switch ( m_what ) {
            case argument: return run.m_calls[ m_call ].m_arguments[ m_index ];
            case xmm:      return run.m_calls[ m_call ].m_xmms[ m_index ];
            case frame:    return run.m_calls[ m_call ].m_frame[ m_index ];
            case memory:   return run.m_calls[ m_call ].m_memory[ m_index ].second;
            case at_end:   return run.m_memory[ m_index ].second;
            case rax:      return run.m_rax;
            case second:   return run.m_second;
            case xmm0:     break;
        }

        return run.m_xmm0[ m_index ];
    }

    std::vector< std::uint64_t > c_run_comparison::moves_of_rsp( const seen_run_t& was, const seen_run_t& now ) {
        std::vector out{ now.m_stack_moved };

        for ( const auto& [ before, here ] : std::views::zip( was.m_calls, now.m_calls ) )
            out.push_back( here.m_rsp - before.m_rsp );

        return out;
    }

    std::string c_run_comparison::difference( const arch::c_register_set kept ) {
        const auto& was{ m_known.m_seen };

        if ( !m_seen.m_error.empty( ) )
            return m_seen.m_error;

        if ( const auto& fails{ m_known.m_input.m_given.m_fails } ) {
            // without a handler nothing shows which of several accesses has failed
            if ( !was.m_handled )
                return m_seen.m_handled
                         ? std::format(
                               "it runs something where [{:#x}] is not there, the protected one does not",
                               fails->m_address )
                         : std::string{ };

            // it was not made. a function called inside the VM may have new code too, which reads something once that
            // was read twice before
            if ( !m_seen.m_handled && !is_access( m_seen.m_trap ) )
                return { };
        }

        if ( auto d{ in_calls( ) }; !d.empty( ) )
            return d;

        m_moved.look_at( nullptr );

        if ( m_seen.m_trap != was.m_trap )
            return "only one ends the program, or they end it differently";

        if ( auto d{ in_memory( was.m_memory, m_seen.m_memory, { .m_what = at_end } ) }; !d.empty( ) )
            return "at its end " + d;

        if ( auto d{ in_results( ) }; !d.empty( ) )
            return d;

        return in_registers( kept );
    }

    std::string c_run_comparison::in_calls( ) {
        const auto& was{ m_known.m_seen };

        if ( m_seen.m_asked != was.m_asked )
            return std::format(
                "it asks others whether they catch an exception: {} function(s) instead of {}", m_seen.m_asked.size( ),
                was.m_asked.size( ) );

        if ( m_seen.m_calls.size( ) != was.m_calls.size( ) )
            return std::format( "it makes {} call(s) instead of {}", m_seen.m_calls.size( ), was.m_calls.size( ) );

        for ( std::size_t c{ }; c < was.m_calls.size( ); ++c )
            if ( const auto d{ in_call( c ) }; !d.empty( ) )
                return std::format( "call {}, of {}: {}", c + 1, was.m_calls[ c ].m_import, d );

        return { };
    }

    std::string c_run_comparison::in_call( const std::size_t c ) {
        constexpr auto k_registers{ arch::c_calling_convention::k_registers };

        const auto& was{ m_known.m_seen.m_calls[ c ] };
        const auto& now{ m_seen.m_calls[ c ] };

        m_moved.look_at( &was );

        // imports are compared by name, their stubs may be elsewhere in another image
        if ( now.m_import != was.m_import || ( was.m_import.empty( ) && now.m_at != was.m_at ) )
            return std::format( "it calls {}", now.m_import.empty( ) ? "another function" : now.m_import );

        if ( auto d{ in_arguments( c ) }; !d.empty( ) )
            return d;

        for ( std::size_t k{ }; k < was.m_xmms.size( ); ++k )
            if ( const auto here{ now.m_xmms[ k ].m_value };
                 !same_or_excused( was.m_xmms[ k ], here, { .m_what = xmm, .m_call = c, .m_index = k } ) )
                return std::format(
                    "{}xmm{} holds {:#x}, not {:#x}", k < k_registers ? "" : "the upper half of ", k % k_registers,
                    here, was.m_xmms[ k ].m_value );

        if ( auto d{ in_memory( was.m_memory, now.m_memory, { .m_what = memory, .m_call = c } ) }; !d.empty( ) )
            return d;

        return in_frame( c );
    }

    std::string c_run_comparison::in_arguments( const std::size_t c ) {
        constexpr auto k_in_registers{ arch::c_calling_convention::k_registers };

        const auto& was{ m_known.m_seen.m_calls[ c ] };
        const auto& now{ m_seen.m_calls[ c ] };

        // arguments have no gaps, so the first word of the stack without a value ends them. except for functions of the
        // program itself: a compiler that knows the called function does not set arguments it ignores
        const auto may_have_gaps{ was.m_import.starts_with( emulation::k_own_prefix ) };

        for ( std::size_t k{ }; k < was.m_arguments.size( ); ++k ) {
            const auto on_stack{ k >= k_in_registers };
            const auto size{ argument_size( c, k ) };
            auto       known{ was.m_arguments[ k ] };

            known.m_known &= size != 0 ? symbolic::width_mask( size ) : 0;

            if ( known.m_known == 0 && on_stack && !may_have_gaps )
                break;
            if ( known.m_known == 0 || is_written_in_parts( c, k ) )
                continue;

            const auto exists{ k < now.m_arguments.size( ) };
            const auto here{ exists ? now.m_arguments[ k ].m_value : 0 };
            const auto at{ on_stack ? was.m_rsp + arch::k_win64.stack_place( k ) : binary::c_address{ } };

            if ( ( !exists || !same( known, here ) )
                 && !is_excused( { argument, c, k, at, differing_bytes_of( known, here ) } ) )
                return std::format( "argument {} is {:#x}, not {:#x}", k + 1, here, was.m_arguments[ k ].m_value );
        }

        return { };
    }

    std::string c_run_comparison::in_results( ) {
        const auto& was{ m_known.m_seen };

        if ( !same_or_excused( was.m_rax, m_seen.m_rax.m_value, { .m_what = rax } ) )
            return std::format( "it returns {:#x}, not {:#x}", m_seen.m_rax.m_value, was.m_rax.m_value );

        if ( !same_or_excused( was.m_second, m_seen.m_second.m_value, { .m_what = second } ) )
            return std::format(
                "it returns {:#x} as the second result, not {:#x}", m_seen.m_second.m_value, was.m_second.m_value );

        for ( std::size_t half{ }; half < was.m_xmm0.size( ); ++half )
            if ( const auto here{ m_seen.m_xmm0[ half ].m_value };
                 !same_or_excused( was.m_xmm0[ half ], here, { .m_what = xmm0, .m_index = half } ) )
                return std::format(
                    "it leaves {:#x} in the {} half of xmm0, not {:#x}", here, half == 0 ? "low" : "high",
                    was.m_xmm0[ half ].m_value );

        return { };
    }

    std::string c_run_comparison::in_registers( const arch::c_register_set kept ) const {
        const auto& was{ m_known.m_seen };

        if ( const auto lost{ kept - m_seen.m_kept }; !lost.empty( ) && was.m_trap == arch::e_trap::none )
            return std::format( "it changes registers {:#x} the protected one keeps", lost.bits( ) );

        auto disturbed{ was.m_disturbed };

        // if an instruction of the VM raises the exception, some registers hold values of the VM at that moment, and
        // they stay when the function is left or the exception is caught
        if ( is_frame_written( )
             || was.m_handled
             || ( was.m_trap != arch::e_trap::none && was.m_trap != arch::e_trap::thrown ) )
            disturbed.m_registers &= m_seen.m_disturbed.m_registers;

        return emulation::difference( m_seen.m_disturbed, disturbed );
    }

    std::string c_run_comparison::in_memory(
        const seen_memory_t& was, const seen_memory_t& now, differing_word_t word ) {
        const std::map< binary::c_address, seen_value_t > there{ now.begin( ), now.end( ) };

        for ( std::size_t k{ }; k < was.size( ); ++k ) {
            const auto& [ at, value ]{ was[ k ] };
            const auto here{ there.find( at ) };

            word.m_index = k;
            word.m_at    = at;

            if ( here == there.end( ) && value.m_known == 0 )
                continue;

            if ( here == there.end( ) ) {
                if ( const auto before{ initial_word( at ) }; before && same_or_excused( value, *before, word ) )
                    continue;

                return std::format( "[{:#x}] is not changed", at );
            }

            if ( !same_or_excused( value, here->second.m_value, word ) )
                return std::format( "[{:#x}] is {:#x}, not {:#x}", at, here->second.m_value, value.m_value );
        }

        for ( const auto& [ at, value ] : now )
            if ( !std::ranges::binary_search( was, at, { }, &seen_memory_t::value_type::first ) )
                return std::format( "[{:#x}] is changed", at );

        return { };
    }

    std::string c_run_comparison::in_frame( const std::size_t c ) {
        const auto known{ m_moved.distances( ).size( ) };
        auto       out{ in_known_frame( c ) };

        // a later word may have shown a distance that an earlier one was compared without
        return out.empty( ) && m_moved.distances( ).size( ) != known ? in_known_frame( c ) : out;
    }

    std::string c_run_comparison::in_known_frame( const std::size_t c ) {
        for ( std::size_t next{ };
              const auto& [ w, value ] :
              std::views::zip( m_known.m_input.written_before( c ), m_known.m_seen.m_calls[ c ].m_frame ) ) {
            const auto index{ next++ };

            if ( value.m_known == 0 )
                continue;

            const auto is_found{ !m_moved.distances_of( w.m_at ).empty( ) };

            // no called function can get to this word
            if ( m_moved.is_unowned( w ) || ( !is_found && !m_gives_frame ) )
                continue;
            if ( !is_found )
                return "it gives no address of its frame away";

            if ( auto d{ in_word( c, index, w, value ) }; !d.empty( ) )
                return d;
        }

        return { };
    }

    std::string c_run_comparison::in_word(
        const std::size_t c, const std::size_t index, const frame_word_t& w, const seen_value_t& was ) {
        auto out{ std::format( "its frame has no [{:#x}]", w.m_at ) };

        for ( const auto by : m_moved.distances_of( w.m_at ) ) {
            const auto here{ stack_word( m_seen.m_calls[ c ], w.m_at + by, w.m_size ) };

            if ( !here )
                continue;

            if ( same( was, *here )
                 || is_cookie( was, *here )
                 || is_excused( { frame, c, index, w.m_at, differing_bytes_of( was, *here ) } ) )
                return { };

            out = std::format( "[{:#x}] of its frame is {:#x}, not {:#x}", w.m_at, *here, was.m_value );
        }

        return out;
    }

    bool c_run_comparison::is_frame_written( ) const {
        return std::ranges::any_of( m_known.m_input.m_given.m_answers, []( const emulation::answer_t& answer ) {
            return std::ranges::any_of( answer.m_writes, []( const auto& write ) {
                return c_emulator::in_stack( write.m_place.m_address );
            } );
        } );
    }

    std::uint8_t c_run_comparison::argument_size( const std::size_t c, const std::size_t k ) const {
        if ( k < arch::c_calling_convention::k_registers )
            return k_word;

        const auto& calls{ m_known.m_input.m_calls };

        if ( c >= calls.size( ) || k >= calls[ c ].m_arguments.size( ) )
            return 0;

        return calls[ c ].m_arguments[ k ];
    }

    bool c_run_comparison::is_written_in_parts( const std::size_t c, const std::size_t k ) const {
        if ( k < arch::c_calling_convention::k_registers )
            return false;

        const auto& was{ m_known.m_seen.m_calls[ c ] };
        const auto  place{ was.m_rsp + arch::k_win64.stack_place( k ) };

        return std::ranges::any_of(
            std::views::zip( m_known.m_input.written_before( c ), was.m_frame ), [ place ]( const auto& both ) {
                const auto& [ w, value ]{ both };

                return w.m_at == place
                    && w.m_size == k_word
                    && value.m_known != 0
                    && value.m_known != ~std::uint64_t{ };
            } );
    }

    std::optional< std::uint64_t > c_run_comparison::initial_word( const binary::c_address at ) const {
        const auto& scratch{ m_known.m_input.m_given.m_scratch };

        return at >= c_emulator::k_scratch ? binary::read_number( scratch, at - c_emulator::k_scratch, k_word )
                                           : std::nullopt;
    }

    bool c_run_comparison::same_or_excused( const seen_value_t& was, const std::uint64_t here, differing_word_t word ) {
        if ( same( was, here ) )
            return true;

        word.m_bytes = differing_bytes_of( was, here );

        return is_excused( word );
    }

    bool c_run_comparison::is_excused( const differing_word_t& word ) {
        if ( !m_excuse || word.m_bytes == 0 )
            return false;

        // an argument on the stack belongs to the function it was passed to. bytes excused there have no meaning in
        // later calls either
        const auto covers{ [ & ]( const differing_word_t& before ) {
            return before.m_what == argument && before.m_at == word.m_at && ( word.m_bytes & ~before.m_bytes ) == 0;
        } };
        const auto passed{ word.in_register( ) ? m_excused.end( ) : std::ranges::find_if( m_excused, covers ) };

        auto out{ word };

        out.m_bytes = passed != m_excused.end( ) ? passed->m_bytes : m_excuse( word );

        if ( ( word.m_bytes & ~out.m_bytes ) != 0 )
            return false;

        m_excused.push_back( out );

        return true;
    }

    bool c_run_comparison::same( const seen_value_t& was, const std::uint64_t here ) {
        if ( !is_alike( was, here ) )
            return false;

        // a leftover address leads nobody to the frame. of some values only zero bytes are known, these do not count
        // either
        if ( ( was.m_value & was.m_known ) != 0 && m_moved.is_its_own( was.m_value ) )
            m_gives_frame = true;

        return true;
    }

    bool c_run_comparison::is_alike( const seen_value_t& was, const std::uint64_t here ) {
        const auto all_known{ was.m_known == ~std::uint64_t{ } };

        for ( const auto [ from, to ] : { std::pair{ was.m_value, here }, std::pair{ 0 - was.m_value, 0 - here } } )
            if ( all_known && is_frame_address( from ) && is_frame_address( to - m_seen.m_stack_moved ) )
                return m_moved.fits( from, to );

        return ( ( was.m_value ^ here ) & was.m_known ) == 0
            || ( !all_known && is_rest_of_address( was, here ) )
            || has_half_of_address( was, here );
    }

    bool c_run_comparison::has_half_of_address( const seen_value_t& was, const std::uint64_t here ) {
        // the low half of an address may be the first thing that shows how far the frame has moved
        if ( ( was.m_known & k_half ) == k_half ) {
            const auto high{ c_emulator::k_entry_rsp.value( ) & ~k_half };
            const auto from{ high | ( was.m_value & k_half ) };
            const auto to{ high | ( ( here - m_seen.m_stack_moved ) & k_half ) };

            if ( m_moved.distances_of( binary::c_address{ from } ).empty( )
                 && from != to
                 && is_frame_address( from )
                 && is_frame_address( to ) )
                std::ignore = m_moved.fits( from, to + m_seen.m_stack_moved );
        }

        const auto is_moved_by{ [ & ]( const std::uint64_t by ) {
            return by != 0 && std::ranges::any_of( k_forms, [ & ]( const auto form ) {
                       const seen_value_t a{ form( was.m_value ), was.m_known };

                       return is_half_moved( a, form( here ), 0, by, m_seen.m_stack_moved )
                           && is_half_moved( a, form( here ), k_half_bits, by, m_seen.m_stack_moved );
                   } );
        } };

        return is_moved_by( m_seen.m_stack_moved ) || std::ranges::any_of( m_moved.distances( ), is_moved_by );
    }

    bool c_run_comparison::is_rest_of_address( const seen_value_t& was, const std::uint64_t here ) const {
        if ( was.m_known == 0 )
            return false;

        const auto lost{ static_cast< unsigned >( std::countr_zero( was.m_known ) ) % 64U };

        if ( was.m_known != ~std::uint64_t{ } << lost
             || !is_frame_address( was.m_value )
             || !is_frame_address( here - m_seen.m_stack_moved ) )
            return false;

        const auto by{ static_cast< std::int64_t >( ( here >> lost ) - ( was.m_value >> lost ) ) };

        return std::ranges::any_of(
            m_moved.distances_of( binary::c_address{ was.m_value } ), [ & ]( const std::uint64_t distance ) {
                const auto moved{ static_cast< std::int64_t >( distance ) >> lost };

                // the lost bytes may have had a carry
                return by == moved || by == moved + 1;
            } );
    }

    bool c_run_comparison::is_cookie( const seen_value_t& was, const std::uint64_t here ) const {
        if ( was.m_known != ~std::uint64_t{ } )
            return false;

        const auto differs{ was.m_value ^ here };

        for ( auto at{ c_emulator::k_lowest_frame }; at < c_emulator::k_stack_arguments; at += k_word )
            for ( const auto by : m_moved.distances( ) )
                if ( ( at.value( ) ^ ( at.value( ) + by ) ) == differs )
                    return true;

        return false;
    }

} // namespace devmp::devirt::judge
