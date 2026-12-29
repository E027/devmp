#include "vector_use.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <ranges>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"

namespace devmp::devirt::judge {

    namespace {

        using arch::k_word;

        /// @brief whether two runs on the same input do the same, as far as a caller or a called function can see
        /// @param run nothing has been taken out of its known values yet
        /// @param with_frame the frame counts too: words that may be arguments, and those that a called function may
        ///        have been given the address of
        [[nodiscard]] bool does_the_same( const seen_run_t& run, const seen_run_t& other, const bool with_frame ) {
            constexpr std::uint64_t k_all{ ~std::uint64_t{ } };

            // an instruction that writes a float leaves the rest of the register as it was
            constexpr std::uint64_t k_float{ 0xFFFF'FFFF };

            const auto is_same{ []( const std::uint64_t bits ) {
                return [ bits ]( const seen_value_t& a, const seen_value_t& b ) {
                    return ( ( a.m_value ^ b.m_value ) & a.m_known & bits ) == 0;
                };
            } };

            const auto is_same_memory{ [ & ]( const seen_memory_t& a, const seen_memory_t& b ) {
                return std::ranges::equal( a | std::views::keys, b | std::views::keys )
                    && std::ranges::equal( a | std::views::values, b | std::views::values, is_same( k_all ) );
            } };

            constexpr auto k_in_registers{ std::views::take( arch::c_calling_convention::k_registers ) };
            constexpr auto k_behind_these{ std::views::drop( arch::c_calling_convention::k_registers ) };

            const auto is_same_frame{ [ & ]( const seen_run_t::call_t& a, const seen_run_t::call_t& b ) {
                return std::ranges::equal(
                           a.m_arguments | k_behind_these, b.m_arguments | k_behind_these, is_same( k_float ) )
                    && std::ranges::equal( a.m_frame, b.m_frame, is_same( k_float ) );
            } };

            const auto is_same_call{ [ & ]( const seen_run_t::call_t& a, const seen_run_t::call_t& b ) {
                return std::ranges::equal(
                           a.m_arguments | k_in_registers, b.m_arguments | k_in_registers, is_same( k_all ) )
                    && std::ranges::equal( a.m_xmms | k_in_registers, b.m_xmms | k_in_registers, is_same( k_float ) )
                    && std::ranges::equal( a.m_xmms | k_behind_these, b.m_xmms | k_behind_these, is_same( k_all ) )
                    && is_same_memory( a.m_memory, b.m_memory )
                    && ( !with_frame || is_same_frame( a, b ) );
            } };

            return goes_alike( run, other )
                && is_same( k_all )( run.m_rax, other.m_rax )
                && is_same( k_all )( run.m_second, other.m_second )
                && is_same( k_float )( run.m_xmm0.front( ), other.m_xmm0.front( ) )
                && is_same_memory( run.m_memory, other.m_memory )
                && std::ranges::equal( run.m_calls, other.m_calls, is_same_call );
        }

    } // namespace

    c_vectors_in_frame::c_vectors_in_frame( const emulation::junk_t& junk ) {
        // every frame has zeros of its own
        if ( junk.empty( ) || junk.m_zero )
            return;

        for ( const auto& from : { junk, junk.left_by_calls( ) } )
            for ( std::size_t r{ }; r < arch::k_xmm_count; ++r )
                if ( arch::k_win64.volatiles( ).has_xmm( r ) ) {
                    const auto [ low, high ]{ from.xmm( r ) };

                    m_low.push_back( static_cast< std::uint32_t >( low ) );
                    m_high.push_back( high );
                }
    }

    bool c_vectors_in_frame::are_for( const seen_run_t::call_t& call ) const {
        const auto begin{ call.frame_begin( ) - call.m_rsp };

        for ( auto at{ begin }; at < call.m_stack.size( ); at += sizeof( std::uint32_t ) )
            if ( const auto word{ binary::read< std::uint32_t >( call.m_stack, at ) };
                 word && std::ranges::contains( m_low, *word ) )
                return true;

        return std::ranges::any_of( call.m_arguments, [ & ]( const seen_value_t& argument ) {
            const auto high{ argument.m_value + k_word - call.m_rsp.value( ) };
            const auto word{ high > begin ? binary::read< std::uint64_t >( call.m_stack, high ) : std::nullopt };

            return word && std::ranges::contains( m_high, *word );
        } );
    }

    bool depends_on_vectors(
        const seen_run_t& run, const seen_run_t& inverted, const emulation::junk_t& junk, const run_with_t& run_with ) {
        using enum emulation::e_junk;

        // a number of the program may equal some junk by chance, but not both times
        if ( run.m_by_vector && inverted.m_by_vector )
            return true;

        // whatever depends on a part of the junk also changes when all of it is inverted
        if ( !run.m_error.empty( ) || does_the_same( run, inverted, true ) )
            return false;

        return std::ranges::any_of( std::array{ xmm_low, xmm_high }, [ & ]( const emulation::e_junk half ) {
            auto other{ junk };

            other.m_inverted_half = half;

            // a register is often saved as a whole, even if only its lower half means something
            return !does_the_same( run, run_with( other ), half == xmm_low );
        } );
    }

} // namespace devmp::devirt::judge
