#pragma once

#include <compare>
#include <cstdint>
#include <format>
#include <functional>
#include <optional>
#include <ranges>
#include <type_traits>
#include <utility>

namespace devmp::binary {

    /// @brief offset of a byte from the start of its image
    class c_rva {
    public:
        constexpr c_rva( ) = default;

        constexpr explicit c_rva( const std::uint32_t value ) noexcept : m_value{ value } {}

        /// @brief none if @p distance does not fit in 32 bits: an address far from the image must not wrap around into
        ///        one of its sections
        [[nodiscard]] static constexpr std::optional< c_rva > from( const std::int64_t distance ) noexcept {
            return std::in_range< std::uint32_t >( distance )
                     ? std::optional{ c_rva{ static_cast< std::uint32_t >( distance ) } }
                     : std::nullopt;
        }

        [[nodiscard]] constexpr std::uint32_t value( ) const noexcept { return m_value; }

        constexpr auto operator<=>( const c_rva& ) const = default;

        [[nodiscard]] friend constexpr c_rva operator+( const c_rva rva, const std::uint32_t size ) noexcept {
            return c_rva{ rva.m_value + size };
        }

        constexpr c_rva& operator+=( const std::uint32_t size ) noexcept { return *this = *this + size; }

        /// @brief negative if @p to is before @p from
        [[nodiscard]] friend constexpr std::int64_t operator-( const c_rva to, const c_rva from ) noexcept {
            return std::int64_t{ to.m_value } - from.m_value;
        }

    private:
        std::uint32_t m_value{ };
    };

    // tables of a file are read straight into it
    static_assert( sizeof( c_rva ) == sizeof( std::uint32_t ) && std::is_trivially_copyable_v< c_rva > );

    /// @brief address of a byte of the analysed program. it does not convert to a pointer on purpose: the bytes are
    ///        read through the image or the emulator, which check the range
    class c_address {
    public:
        constexpr c_address( ) = default;

        constexpr explicit c_address( const std::uint64_t value ) noexcept : m_value{ value } {}

        [[nodiscard]] constexpr std::uint64_t value( ) const noexcept { return m_value; }

        constexpr auto operator<=>( const c_address& ) const = default;

        [[nodiscard]] friend constexpr c_address operator+( const c_address base, const c_rva rva ) noexcept {
            return c_address{ base.m_value + rva.value( ) };
        }

        [[nodiscard]] friend constexpr c_address operator+(
            const c_address address, const std::uint64_t size ) noexcept {
            return c_address{ address.m_value + size };
        }

        [[nodiscard]] friend constexpr c_address operator-(
            const c_address address, const std::uint64_t size ) noexcept {
            return c_address{ address.m_value - size };
        }

        constexpr c_address& operator+=( const std::uint64_t size ) noexcept { return *this = *this + size; }

        constexpr c_address& operator-=( const std::uint64_t size ) noexcept { return *this = *this - size; }

        /// @brief rounded down to @p alignment, a power of two
        [[nodiscard]] constexpr c_address align_down( const std::uint64_t alignment ) const noexcept {
            return c_address{ m_value & ~( alignment - 1 ) };
        }

        /// @brief wraps around if @p to is before @p from, and is then larger than any object
        [[nodiscard]] friend constexpr std::uint64_t operator-( const c_address to, const c_address from ) noexcept {
            return to.m_value - from.m_value;
        }

    private:
        std::uint64_t m_value{ };
    };

    /// @brief whether the two ranges have a byte in common
    [[nodiscard]] constexpr bool overlaps(
        const c_address a, const std::uint64_t a_size, const c_address b, const std::uint64_t b_size ) noexcept {
        return a < b + b_size && b < a + a_size;
    }

    /// @brief the address of each of @p size bytes
    [[nodiscard]] constexpr auto bytes_at( const c_address address, const std::size_t size ) noexcept {
        return std::views::iota( std::size_t{ }, size )
             | std::views::transform( [ address ]( const std::size_t i ) { return address + i; } );
    }

    /// @brief a few bytes of memory that hold one value
    struct cell_t {
        c_address    m_address{ };
        std::uint8_t m_size{ };

        [[nodiscard]] constexpr auto operator<=>( const cell_t& ) const noexcept = default;

        [[nodiscard]] constexpr bool has( const c_address address ) const noexcept {
            return address >= m_address && address < m_address + m_size;
        }
    };

    [[nodiscard]] constexpr auto bytes_of( const cell_t& cell ) noexcept {
        return bytes_at( cell.m_address, cell.m_size );
    }

} // namespace devmp::binary

template <>
struct std::hash< devmp::binary::c_address > {
    [[nodiscard]] std::size_t operator( )( const devmp::binary::c_address address ) const noexcept {
        return std::hash< std::uint64_t >{ }( address.value( ) );
    }
};

template <>
struct std::formatter< devmp::binary::c_rva > : std::formatter< std::uint32_t > {
    auto format( const devmp::binary::c_rva rva, std::format_context& context ) const {
        return std::formatter< std::uint32_t >::format( rva.value( ), context );
    }
};

template <>
struct std::formatter< devmp::binary::c_address > : std::formatter< std::uint64_t > {
    auto format( const devmp::binary::c_address address, std::format_context& context ) const {
        return std::formatter< std::uint64_t >::format( address.value( ), context );
    }
};
