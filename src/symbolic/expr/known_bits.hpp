#pragma once

#include <bit>
#include <cstddef>
#include <cstdint>
#include <unordered_map>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief the bits of a value that are the same whatever its inputs are
    struct known_bits_t {
        std::uint64_t m_zeros{ }; ///< all above the width are among them
        std::uint64_t m_ones{ };

        [[nodiscard]] constexpr std::uint64_t known( ) const noexcept { return m_zeros | m_ones; }

        [[nodiscard]] constexpr std::uint64_t maybe_ones( ) const noexcept { return ~m_zeros; }
    };

    /// @brief the low bits of @p held that were cleared to make room for a value with the bits @p ones: a half, a word
    ///        or a byte of a register, or no more than the value takes. 0 if there is something left where it goes
    [[nodiscard]] constexpr std::uint64_t cleared_in( const std::uint64_t held, const std::uint64_t ones ) noexcept {
        for ( const auto width : { 32, 16, 8, std::bit_width( ones ) } )
            if ( const auto part{ low_bits( width ) }; ( ones & ~part ) == 0 && ( held & part ) == 0 )
                return part;

        return 0;
    }

    class c_known_bits {
    public:
        /// @param most how many nodes one question may look at. beyond them nothing is known, for later questions
        ///        either
        c_known_bits( const c_arena& arena, const std::size_t most ) noexcept : m_arena{ arena }, m_most{ most } {}

        [[nodiscard]] known_bits_t of( id_t e );

    private:
        /// @brief those of @p n from its operands, which are in m_done
        [[nodiscard]] known_bits_t computed( const node_t& n ) const;

        const c_arena&                           m_arena;
        std::size_t                              m_most{ };
        std::unordered_map< id_t, known_bits_t > m_done{ };
    };

} // namespace devmp::symbolic
