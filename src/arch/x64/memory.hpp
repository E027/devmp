#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <unordered_map>

#include "binary/address.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::arch::x64 {

    /// @brief one byte of an expression, byte 0 being the lowest
    struct byte_cell_t {
        symbolic::id_t m_source{ };
        std::uint8_t   m_byte{ };
    };

    /// @brief memory a recorded run was seen to use
    using snapshot_t = std::unordered_map< binary::c_address, std::uint8_t >;

    /// @brief @p bytes bytes, little-endian. none if only some of them were seen: a value is never made up in part
    [[nodiscard]] inline std::optional< std::uint64_t > read_snapshot(
        const snapshot_t& snapshot, const binary::c_address address, const std::uint8_t bytes ) {
        std::uint64_t value{ };

        for ( std::uint8_t i{ }; i < bytes; ++i ) {
            const auto it{ snapshot.find( address + i ) };

            if ( it == snapshot.end( ) )
                return std::nullopt;

            value |= static_cast< std::uint64_t >( it->second ) << ( i * 8 );
        }

        return value;
    }

    /// @brief memory at concrete addresses with symbolic contents. each byte remembers its expression, so a read of
    ///        another width or alignment still gets exactly what was written
    class c_memory {
    public:
        using cells_t = std::map< binary::c_address, byte_cell_t >;

        /// @brief the low @p size bytes of @p value, little-endian
        void store( binary::c_address address, symbolic::id_t value, std::uint8_t size );

        void store_byte( binary::c_address address, byte_cell_t cell ) { m_cells[ address ] = cell; }

        /// @brief drops what was stored in [ begin, end )
        void forget( const binary::c_address begin, const binary::c_address end ) {
            forget( begin, end, []( binary::c_address ) { return false; } );
        }

        /// @brief the same, except for the bytes @p keeps is true for
        template < typename Keeps >
        void forget( const binary::c_address begin, const binary::c_address end, const Keeps& keeps ) {
            for ( auto it{ m_cells.lower_bound( begin ) }; it != m_cells.end( ) && it->first < end; )
                it = keeps( it->first ) ? std::next( it ) : m_cells.erase( it );
        }

        [[nodiscard]] const byte_cell_t* find( binary::c_address address ) const noexcept;

        [[nodiscard]] bool holds( const binary::c_address address ) const noexcept {
            return m_cells.contains( address );
        }

        /// @brief @p size bytes, little-endian. the ones nothing was stored to come from @p fill. what was written in
        ///        one piece is read back as that expression, not put together from bytes
        /// @return k_none if nothing was stored there, or only a part and there is no @p fill
        [[nodiscard]] symbolic::id_t load(
            symbolic::c_arena&             arena,
            binary::c_address              address,
            std::uint8_t                   size,
            std::optional< std::uint64_t > fill = std::nullopt ) const;

        [[nodiscard]] const cells_t& cells( ) const noexcept { return m_cells; }

    private:
        cells_t m_cells{ };
    };

} // namespace devmp::arch::x64
