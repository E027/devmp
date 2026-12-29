#include "replacement.hpp"

#include <array>
#include <optional>
#include <ranges>

#include "random.hpp"
#include "symbolic/expr/compiled.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::symbolic::solver {

    namespace {

        /// @brief a value of the bits @p mask: small, near one of the limits, or anything
        [[nodiscard]] std::uint64_t sample( c_random& random, const std::uint64_t mask ) {
            const auto r{ random( ) };
            const auto little{ r >> 8 & 0xF };

            switch ( r % 8 ) {
                case 0:  return little & mask;
                case 1:  return ( mask - little ) & mask;
                case 2:  return ( ( mask >> 1 ) + ( little & 3 ) ) & mask;
                default: return ( r >> 8 ^ random( ) ) & mask;
            }
        }

    } // namespace

    e_equality equality( const c_arena& arena, const id_t original, const id_t candidate ) {
        constexpr int         k_samples{ 2048 };
        constexpr std::size_t k_max_nodes{ 200'000 };

        if ( arena.may_lack_value( original ) )
            return e_equality::refuted;

        const c_compiled code{ arena, std::array{ original, candidate } };
        c_random         random{ 0x5EED11U ^ original };
        values_t         inputs( code.symbols( ).size( ) );
        values_t         values{ };

        for ( int s{ }; s < k_samples; ++s ) {
            for ( const auto& [ input, symbol ] : std::views::zip( inputs, code.symbols( ) ) )
                input = sample( random, width_mask( symbol.m_width ) );

            code.run( inputs, arena.constant_memory( ), values );

            if ( code.root( 0, values ) != code.root( 1, values ) )
                return e_equality::refuted;
        }

        c_bit_blaster blaster{ arena, symbols_t{ std::from_range, code.symbols( ) }, k_max_nodes };
        const auto    is_equal{ blaster.equivalent( original, candidate ) };

        if ( !is_equal )
            return e_equality::sampled;

        return *is_equal ? e_equality::proven : e_equality::refuted;
    }

} // namespace devmp::symbolic::solver
