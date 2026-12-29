#include "merge_state.hpp"

#include <format>
#include <set>

#include "arch/calling_convention.hpp"
#include "symbolic/expr/value.hpp"

namespace devmp::devirt::recovery {

    using symbolic::id_t;
    using symbolic::k_none;

    namespace {

        [[nodiscard]] id_t value_of( symbolic::c_arena& arena, const arch::x64::byte_cell_t& cell ) {
            const symbolic::c_value source{ arena, cell.m_source };

            return ( cell.m_byte == 0 ? source : source >> cell.m_byte * 8 ).as( 1 ).id( );
        }

        /// @brief every address that one of the two stored to
        [[nodiscard]] std::set< binary::c_address > stored_in( const merge_state_t& a, const merge_state_t& b ) {
            std::set< binary::c_address > out{ };

            for ( const auto* const memory : { &a.m_memory, &b.m_memory } )
                for ( const auto& [ address, cell ] : memory->cells( ) )
                    out.insert( address );

            return out;
        }

        [[nodiscard]] arch::x64::byte_cell_t joined_byte(
            symbolic::c_arena&      arena,
            const id_t              condition,
            const followed_t&       a,
            const followed_t&       b,
            const binary::c_address address ) {
            const auto* const in_a{ a.m_state->m_memory.find( address ) };
            const auto* const in_b{ b.m_state->m_memory.find( address ) };

            // the choice is made between the whole values, so that the bytes of a word stay one word
            if ( in_a != nullptr
                 && in_b != nullptr
                 && in_a->m_byte == in_b->m_byte
                 && arena.at( in_a->m_source ).m_width == arena.at( in_b->m_source ).m_width )
                return { arena.select( condition, in_a->m_source, in_b->m_source ), in_a->m_byte };

            const auto yes{ byte_at( arena, a, address ) };
            const auto no{ byte_at( arena, b, address ) };

            return { arena.select( condition, yes, no ), 0 };
        }

        /// @brief a byte as the inputs of the trace make it
        [[nodiscard]] std::optional< std::uint64_t > number_at(
            const symbolic::c_arena& arena, const followed_t& side, const binary::c_address address ) {
            if ( const auto* const cell{ side.m_state->m_memory.find( address ) } )
                return arena.evaluate( cell->m_source, side.m_trace->m_inputs )
                    .transform( [ & ]( const std::uint64_t v ) { return v >> cell->m_byte * 8 & 0xFF; } );

            const auto& before{ side.m_trace->m_first_reads };
            const auto  it{ before.find( address ) };

            return it == before.end( ) ? std::nullopt : std::optional< std::uint64_t >{ it->second };
        }

        [[nodiscard]] std::string text_of( const std::optional< std::uint64_t >& number ) {
            return number ? std::format( "{:#x}", *number ) : "unknown";
        }

    } // namespace

    merge_state_t state_at_entry(
        symbolic::c_arena& arena, const std::vector< merge_input_t >& inputs, const merge_trace_t& first ) {
        merge_state_t out{ };
        const auto    step{ first.m_call.m_steps.front( ) };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            out.m_gpr[ r ] = arena.constant( step.m_gpr[ r ], sizeof( std::uint64_t ) );

        for ( const auto& in : inputs ) {
            const auto symbol{ arena.symbol( in.m_name, in.m_size ) };

            if ( in.m_gpr )
                out.m_gpr[ *in.m_gpr ] = symbol;
            else
                out.m_memory.store( in.m_address, symbol, in.m_size );
        }

        return out;
    }

    id_t byte_at( symbolic::c_arena& arena, const followed_t& side, const binary::c_address address ) {
        if ( const auto* const cell{ side.m_state->m_memory.find( address ) } )
            return value_of( arena, *cell );

        const auto& before{ side.m_trace->m_first_reads };

        if ( const auto it{ before.find( address ) }; it != before.end( ) )
            return arena.constant( it->second, 1 );

        return arena.unknown( 1 );
    }

    merge_state_t joined( symbolic::c_arena& arena, const id_t condition, const followed_t& a, const followed_t& b ) {
        const auto&   yes{ *a.m_state };
        const auto&   no{ *b.m_state };
        const auto    choice{ arena.extract( condition, 1 ) };
        merge_state_t out{ };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            out.m_gpr[ r ] = arena.select( choice, yes.m_gpr[ r ], no.m_gpr[ r ] );

        // flags that differ are unknown from here on. a branch on them is refused when it comes
        if ( yes.m_flags == no.m_flags )
            out.m_flags = yes.m_flags;

        if ( yes.m_at_head != k_none && no.m_at_head != k_none )
            out.m_at_head = arena.select( choice, yes.m_at_head, no.m_at_head );

        for ( const auto address : stored_in( yes, no ) )
            out.m_memory.store_byte( address, joined_byte( arena, choice, a, b, address ) );

        return out;
    }

    void report_differences(
        const symbolic::c_arena&                           arena,
        const followed_t&                                  a,
        const followed_t&                                  b,
        const std::function< void( const std::string& ) >& report ) {
        const auto& yes{ *a.m_state };
        const auto& no{ *b.m_state };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( yes.m_gpr[ r ] != no.m_gpr[ r ] )
                report(
                    std::format(
                        "{} differs: {} / {}", arch::k_gpr_names[ r ],
                        text_of( arena.evaluate( yes.m_gpr[ r ], a.m_trace->m_inputs ) ),
                        text_of( arena.evaluate( no.m_gpr[ r ], b.m_trace->m_inputs ) ) ) );

        for ( const auto address : stored_in( yes, no ) ) {
            const auto in_a{ number_at( arena, a, address ) };
            const auto in_b{ number_at( arena, b, address ) };

            if ( in_a != in_b )
                report(
                    std::format( "the byte at {:#x} differs: {} / {}", address, text_of( in_a ), text_of( in_b ) ) );
        }
    }

    std::optional< std::string > mismatch(
        symbolic::c_arena&                  arena,
        const std::vector< merge_input_t >& inputs,
        const followed_t&                   side,
        const std::size_t                   step ) {
        const auto& state{ *side.m_state };
        const auto& trace{ *side.m_trace };
        const auto& call{ trace.m_call };

        const auto compare{
            [ & ]( const std::string& name, const id_t e, const std::uint64_t real, const bool must_be_known )
                -> std::optional< std::string > {
                const auto value{ e == k_none ? std::nullopt : arena.evaluate( e, trace.m_inputs ) };

                if ( value ? *value == real : !must_be_known )
                    return std::nullopt;

                return std::format(
                    "the merged {} at step {} is {}, the trace had {:#x}", name, step, text_of( value ), real );
            } };

        if ( step >= call.m_steps.size( ) ) {
            if ( auto wrong{ compare( "rax", state.m_gpr[ arch::k_rax ], call.m_rax, true ) } )
                return wrong;
        }
        else {
            const auto real{ call.m_steps[ step ] };

            for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
                if ( auto wrong{
                         compare( std::string{ arch::k_gpr_names[ r ] }, state.m_gpr[ r ], real.m_gpr[ r ], false ) } )
                    return wrong;
        }

        for ( const auto& in : inputs ) {
            if ( in.m_gpr )
                continue;

            const auto value{ state.m_memory.load( arena, in.m_address, in.m_size ) };

            if ( auto wrong{ compare( "memory input " + in.m_name, value, trace.input_at( in, step ), true ) } )
                return wrong;
        }

        return std::nullopt;
    }

} // namespace devmp::devirt::recovery
