#pragma once

#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace devmp::binary {

    /// @brief whether @p size bytes at @p offset are within @p total, safe against overflow
    [[nodiscard]] constexpr bool fits(
        const std::uint64_t offset, const std::uint64_t size, const std::uint64_t total ) noexcept {
        return offset <= total && size <= total - offset;
    }

    /// @brief a @p T at @p offset, none if it is not entirely inside. a copy, because fields of a file are not aligned
    template < class T >
        requires std::is_trivially_copyable_v< T >
    [[nodiscard]] std::optional< T > read(
        const std::span< const std::uint8_t > bytes, const std::uint64_t offset ) noexcept {
        if ( !fits( offset, sizeof( T ), bytes.size( ) ) )
            return std::nullopt;

        T value{ };
        std::memcpy( &value, bytes.data( ) + offset, sizeof( T ) );

        return value;
    }

    /// @brief the same for a little-endian number of up to 8 bytes
    [[nodiscard]] inline std::optional< std::uint64_t > read_number(
        const std::span< const std::uint8_t > bytes, const std::uint64_t offset, const std::size_t size ) noexcept {
        std::uint64_t value{ };

        if ( size > sizeof( value ) || !fits( offset, size, bytes.size( ) ) )
            return std::nullopt;

        std::memcpy( &value, bytes.data( ) + offset, size );
        return value;
    }

    /// @brief @p count structures in a row, all or none. an empty table may be said to be anywhere
    template < class T >
        requires std::is_trivially_copyable_v< T >
    [[nodiscard]] std::optional< std::vector< T > > read_table(
        const std::span< const std::uint8_t > bytes, const std::uint64_t offset, const std::uint32_t count ) {
        if ( count == 0 )
            return std::vector< T >{ };

        const auto size{ std::uint64_t{ count } * sizeof( T ) };

        if ( !fits( offset, size, bytes.size( ) ) )
            return std::nullopt;

        std::vector< T > out( count );
        std::memcpy( out.data( ), bytes.data( ) + offset, size );

        return out;
    }

    /// @brief false if @p value does not fit there, nothing is written then
    template < class T >
        requires std::is_trivially_copyable_v< T >
    [[nodiscard]] bool write(
        const std::span< std::uint8_t > bytes, const std::uint64_t offset, const T& value ) noexcept {
        if ( !fits( offset, sizeof( T ), bytes.size( ) ) )
            return false;

        std::memcpy( bytes.data( ) + offset, &value, sizeof( T ) );
        return true;
    }

    /// @brief the same for the low @p size bytes of @p value, up to 8
    [[nodiscard]] inline bool write_number(
        const std::span< std::uint8_t > bytes,
        const std::uint64_t             offset,
        const std::uint64_t             value,
        const std::size_t               size ) noexcept {
        if ( size > sizeof( value ) || !fits( offset, size, bytes.size( ) ) )
            return false;

        std::memcpy( bytes.data( ) + offset, &value, size );
        return true;
    }

    /// @brief rel32: a signed distance counted from the end of its own field
    using distance_t = std::int32_t;

    /// @brief the offset the distance_t at @p field leads to, possibly outside of @p bytes. none if the field itself is
    [[nodiscard]] inline std::optional< std::int64_t > read_target(
        const std::span< const std::uint8_t > bytes, const std::uint64_t field ) noexcept {
        const auto distance{ read< distance_t >( bytes, field ) };

        return distance ? std::optional{ static_cast< std::int64_t >( field + sizeof( distance_t ) ) + *distance }
                        : std::nullopt;
    }

    /// @brief makes the distance_t at @p field lead to @p target. false if that is too far or the field is outside,
    ///        nothing is written then
    [[nodiscard]] inline bool write_target(
        const std::span< std::uint8_t > bytes, const std::uint64_t field, const std::int64_t target ) noexcept {
        const auto distance{ target - static_cast< std::int64_t >( field + sizeof( distance_t ) ) };

        return std::in_range< distance_t >( distance ) && write( bytes, field, static_cast< distance_t >( distance ) );
    }

    /// @brief rounded up to a multiple of @p alignment, which need not be a power of two
    [[nodiscard]] constexpr std::uint64_t align_up(
        const std::uint64_t value, const std::uint64_t alignment ) noexcept {
        return ( value + alignment - 1 ) / alignment * alignment;
    }

    template < class T >
        requires std::is_trivially_copyable_v< T >
    void append( std::vector< std::uint8_t >& bytes, const T& value ) {
        bytes.append_range( std::bit_cast< std::array< std::uint8_t, sizeof( T ) > >( value ) );
    }

    /// @brief reads one value after another. a failure sticks, so asking for it once at the end is enough
    class c_cursor {
    public:
        explicit c_cursor( const std::span< const std::uint8_t > bytes, const std::uint64_t at = 0 ) noexcept
            : m_bytes{ bytes },
              m_at{ at } {}

        [[nodiscard]] std::uint64_t at( ) const noexcept { return m_at; }

        [[nodiscard]] bool failed( ) const noexcept { return m_failed; }

        /// @brief for a value that is there but makes no sense
        void fail( ) noexcept { m_failed = true; }

        /// @brief all zeros if it is not entirely inside
        template < class T >
        [[nodiscard]] T take( ) noexcept {
            const auto out{ read< T >( m_bytes, m_at ) };

            m_at += sizeof( T );

            m_failed = m_failed || !out;

            return out.value_or( T{ } );
        }

    private:
        std::span< const std::uint8_t > m_bytes;
        std::uint64_t                   m_at{ };
        bool                            m_failed{ };
    };

} // namespace devmp::binary
