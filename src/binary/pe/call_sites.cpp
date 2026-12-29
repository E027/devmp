#include "call_sites.hpp"

#include <algorithm>
#include <tuple>

#include "binary/bytes.hpp"

namespace devmp::binary::pe {

    namespace {

        // encodings, DW_EH_PE_ in DWARF
        constexpr std::uint8_t k_omitted{ 0xFF };
        constexpr std::uint8_t k_uleb128{ 0x01 };
        constexpr std::uint8_t k_four_bytes{ 0x03 };
        constexpr std::uint8_t k_by_pointer{ 0x9B }; ///< pc-relative, indirect, 4 bytes: how types are written on x64

        /// @brief 7 bits per byte, the low ones first; the top bit says that more follow
        [[nodiscard]] std::uint32_t uleb128( c_cursor& in ) {
            constexpr std::uint8_t k_bits{ 7 };
            constexpr std::uint8_t k_more{ 1U << k_bits };

            std::uint64_t out{ };

            for ( std::uint8_t shift{ }; shift < 32; shift += k_bits ) {
                const auto b{ in.take< std::uint8_t >( ) };

                out |= std::uint64_t{ b & ( k_more - 1U ) } << shift;

                if ( ( b & k_more ) == 0 && out <= UINT32_MAX )
                    return static_cast< std::uint32_t >( out );
            }

            in.fail( );

            return 0;
        }

        [[nodiscard]] std::uint32_t number( c_cursor& in, const std::uint8_t encoding ) {
            return encoding == k_uleb128 ? uleb128( in ) : in.take< std::uint32_t >( );
        }

    } // namespace

    std::optional< c_call_sites > c_call_sites::read(
        const std::span< const std::uint8_t > data, const std::uint32_t size ) {
        c_cursor in{ data };

        // base of the landing pads, only the default one is supported: the start of the function
        if ( in.take< std::uint8_t >( ) != k_omitted )
            return std::nullopt;

        // distance to the types that are caught
        const auto types{ in.take< std::uint8_t >( ) };

        if ( types != k_omitted )
            std::ignore = uleb128( in );

        const auto encoding{ in.take< std::uint8_t >( ) };

        if ( in.failed( ) )
            return std::nullopt;

        if ( encoding != k_uleb128 && encoding != k_four_bytes )
            return types == k_by_pointer ? std::optional{ c_call_sites{ } } : std::nullopt;

        const auto length{ uleb128( in ) };
        const auto end{ in.at( ) + length };

        if ( in.failed( ) )
            return std::nullopt;

        c_call_sites  out{ };
        std::uint32_t before{ };

        out.m_sound = true;

        while ( out.m_sound && in.at( ) < end ) {
            const call_site_t one{ number( in, encoding ), number( in, encoding ), number( in, encoding ) };

            // which types it catches does not matter here
            std::ignore = uleb128( in );

            out.m_sound = !in.failed( )
                       && in.at( ) <= end
                       && one.m_begin >= before
                       && fits( one.m_begin, one.m_size, size )
                       && one.m_landing < size;

            before = one.m_begin + one.m_size;

            out.m_sites.push_back( one );
        }

        return out;
    }

    e_passing c_call_sites::after( const std::uint32_t distance ) const {
        // a call may be the last instruction of its range, and @p distance is where it returns to
        const auto one{ std::ranges::find_if( m_sites, [ distance ]( const call_site_t& s ) {
            return s.m_begin < distance && distance <= s.m_begin + s.m_size;
        } ) };

        if ( one == m_sites.end( ) )
            return e_passing::ends;

        return one->m_landing == 0 ? e_passing::passes : e_passing::lands;
    }

} // namespace devmp::binary::pe
