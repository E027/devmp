#include "encoder.hpp"

#include <algorithm>
#include <concepts>

namespace devmp::arch::x64 {

    namespace {

        /// @brief the three bits modrm and the opcodes have for a register
        [[nodiscard]] constexpr std::uint8_t low( const e_gpr r ) noexcept {
            return static_cast< std::uint8_t >( r ) & 7U;
        }

        /// @brief the fourth one, which goes into REX
        [[nodiscard]] constexpr std::uint8_t high( const e_gpr r ) noexcept {
            return static_cast< std::uint8_t >( r ) >> 3U;
        }

        [[nodiscard]] constexpr auto code( const std::integral auto... b ) noexcept {
            return std::array{ static_cast< std::uint8_t >( b )... };
        }

        /// @brief an instruction that ends with the distance to @p target and begins with @p opcode
        template < std::size_t Size >
        [[nodiscard]] std::optional< std::array< std::uint8_t, Size + sizeof( binary::distance_t ) > > leading_to(
            const std::array< std::uint8_t, Size >& opcode, const binary::c_rva at, const binary::c_rva target ) {
            std::array< std::uint8_t, Size + sizeof( binary::distance_t ) > out{ };

            std::ranges::copy( opcode, out.begin( ) );

            return binary::write_target( out, Size, target - at ) ? std::optional{ out } : std::nullopt;
        }

    } // namespace

    std::optional< std::array< std::uint8_t, k_branch_size > > jump(
        const binary::c_rva at, const binary::c_rva target ) {
        return leading_to( code( k_jump ), at, target );
    }

    std::optional< std::array< std::uint8_t, k_branch_through_size > > call_through(
        const binary::c_rva at, const binary::c_rva slot ) {
        return leading_to( code( 0xFF, 0x15 ), at, slot );
    }

    std::optional< std::array< std::uint8_t, k_branch_through_size > > jump_through(
        const binary::c_rva at, const binary::c_rva slot ) {
        return leading_to( code( 0xFF, 0x25 ), at, slot );
    }

    std::optional< std::array< std::uint8_t, k_load_through_size > > load_through(
        const binary::c_rva at, const e_gpr to, const binary::c_rva slot ) {
        return leading_to( code( k_rex_w | high( to ) << 2U, 0x8B, 0x05 | low( to ) << 3U ), at, slot );
    }

    std::optional< std::array< std::uint8_t, k_push_address_size > > push_address(
        const binary::c_rva at, const binary::c_rva target ) {
        constexpr std::size_t k_distance{ 5 };

        std::array< std::uint8_t, k_push_address_size > out{
            0x50,                               // push rax
            0x50,                               // push rax
            0x48, 0x8D, 0x05, 0,    0,    0, 0, // lea rax, [ target ]
            0x48, 0x89, 0x44, 0x24, 0x08,       // mov [ rsp + 8 ], rax
            0x58                                // pop rax
        };

        return binary::write_target( out, k_distance, target - at ) ? std::optional{ out } : std::nullopt;
    }

    c_encoder& c_encoder::move( const e_gpr to, const std::uint64_t value ) {
        m_bytes.append_range( code( k_rex_w | high( to ), 0xB8 | low( to ) ) );

        binary::append( m_bytes, value );

        return *this;
    }

    c_encoder& c_encoder::store_on_stack( const std::int8_t at, const e_gpr from ) {
        // rsp as a base needs a sib byte
        m_bytes.append_range( code( k_rex_w | high( from ) << 2U, 0x89, 0x44 | low( from ) << 3U, 0x24, at ) );

        return *this;
    }

    c_encoder& c_encoder::move_rsp( const std::int8_t by ) {
        m_bytes.append_range( code( k_rex_w, 0x83, 0xC4, by ) );

        return *this;
    }

    c_encoder& c_encoder::call( const e_gpr to ) {
        m_bytes.append_range( code( 0x40 | high( to ), 0xFF, 0xD0 | low( to ) ) );

        return *this;
    }

    c_encoder& c_encoder::ret( ) {
        m_bytes.push_back( k_ret );

        return *this;
    }

    c_encoder& c_encoder::pad( const std::size_t size ) {
        m_bytes.resize( std::max( m_bytes.size( ), size ), k_int3 );

        return *this;
    }

} // namespace devmp::arch::x64
