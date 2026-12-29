#pragma once

#include <cstdint>
#include <limits>

namespace devmp {

    /// @brief the finalizer of splitmix64: one-to-one, every input bit flips about half of the output bits
    [[nodiscard]] constexpr std::uint64_t scramble( std::uint64_t x ) noexcept {
        x = ( x ^ ( x >> 30 ) ) * 0xBF58'476D'1CE4'E5B9ULL;
        x = ( x ^ ( x >> 27 ) ) * 0x94D0'49BB'1331'11EBULL;

        return x ^ ( x >> 31 );
    }

    /// @brief splitmix64. the numbers depend on the seed alone, so a failed run can be repeated on another machine
    class c_random {
    public:
        using result_type = std::uint64_t;

        static constexpr std::uint64_t k_step{ 0x9E37'79B9'7F4A'7C15ULL }; ///< 2^64 / golden ratio, made odd

        constexpr explicit c_random( const std::uint64_t seed ) noexcept : m_state{ seed } {}

        [[nodiscard]] static constexpr result_type min( ) noexcept { return 0; }

        [[nodiscard]] static constexpr result_type max( ) noexcept {
            return std::numeric_limits< result_type >::max( );
        }

        constexpr result_type operator( )( ) noexcept { return scramble( m_state += k_step ); }

        /// @brief the number @p i steps ahead without moving the stream, 0 being the next one
        [[nodiscard]] constexpr result_type peek( const std::uint64_t i ) const noexcept {
            return scramble( m_state + ( i + 1 ) * k_step );
        }

    private:
        std::uint64_t m_state;
    };

    // the first two outputs of the reference implementation for seed 0
    static_assert( c_random{ 0 }( ) == 0xE220'A839'7B1D'CDAFULL );
    static_assert( c_random{ 0 }.peek( 1 ) == 0x6E78'9E6A'A1B9'65F4ULL );

} // namespace devmp
