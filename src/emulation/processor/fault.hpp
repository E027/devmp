#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>

#include "arch/trap.hpp"
#include "binary/address.hpp"

namespace devmp::emulation {

    /// @brief one memory access of a recorded instruction. for a read, the value is what memory held at that moment
    struct access_t {
        std::uint32_t     m_step{ };
        std::uint8_t      m_size{ }; ///< 1, 2, 4 or 8. anything wider is recorded without a value
        bool              m_write{ };
        binary::c_address m_address{ };
        std::uint64_t     m_value{ };

        [[nodiscard]] constexpr bool has_value( ) const noexcept { return m_size != 0 && m_size <= sizeof( m_value ); }

        /// @brief whether all @p size bytes at @p address are among those accessed
        [[nodiscard]] constexpr bool covers(
            const binary::c_address address, const std::size_t size = 1 ) const noexcept {
            return address >= m_address && size <= m_size && address - m_address <= m_size - size;
        }

        /// @brief whether it is the next part of the same access as @p before. Unicorn reports a wide one in parts
        [[nodiscard]] constexpr bool continues( const access_t& before ) const noexcept {
            return m_step == before.m_step
                && m_write == before.m_write
                && m_address == before.m_address + before.m_size;
        }

        /// @brief the value from @p address on. that has to be covered, and the access must have a value
        [[nodiscard]] constexpr std::uint64_t value_from( const binary::c_address address ) const noexcept {
            return m_value >> ( address - m_address ) * 8;
        }

        /// @brief one byte of it, on the same terms
        [[nodiscard]] constexpr std::uint8_t byte_at( const binary::c_address address ) const noexcept {
            return static_cast< std::uint8_t >( value_from( address ) );
        }
    };

    /// @brief why a run stopped before its end
    enum class e_fault : std::uint8_t {
        none,          ///< it got to its end
        unmapped_read, ///< m_address and m_size say which access
        unmapped_write,
        unmapped_fetch,
        step_limit,    ///< out of steps
        cpu_exception, ///< raised by the instruction at m_rip
        not_returned,  ///< it stopped somewhere for no known reason
        called_out,    ///< a function outside the image that nobody answers for
        out_of_memory, ///< while recording
        setup,         ///< the run could not even start
    };

    struct fault_t {
        e_fault           m_kind{ e_fault::none };
        binary::c_address m_address{ }; ///< of the access, for unmapped_*
        std::uint32_t     m_size{ };

        /// where the run stopped, or the start of that block if steps are counted by blocks
        binary::c_address m_rip{ };

        /// for a cpu_exception raised on purpose, and for an access no program can make
        arch::e_trap  m_trap{ arch::e_trap::none };
        std::uint32_t m_code{ }; ///< ecx at the trap, or the low half of the address
    };

    /// @brief whether it was an access to memory that is not mapped, or a jump there
    [[nodiscard]] constexpr bool unmapped( const fault_t& f ) noexcept {
        return f.m_kind == e_fault::unmapped_read
            || f.m_kind == e_fault::unmapped_write
            || f.m_kind == e_fault::unmapped_fetch;
    }

    /// @brief the address an instruction read or wrote where nothing is mapped. none for a jump there: that instruction
    ///        itself has done its work
    [[nodiscard]] constexpr std::optional< binary::c_address > failed_access( const fault_t& f ) noexcept {
        return f.m_kind == e_fault::unmapped_read || f.m_kind == e_fault::unmapped_write ? std::optional{ f.m_address }
                                                                                         : std::nullopt;
    }

    [[nodiscard]] constexpr const char* access_of( const e_fault kind ) noexcept {
        switch ( kind ) {
            case e_fault::unmapped_read:  return "read";
            case e_fault::unmapped_write: return "write";
            default:                      return "fetch";
        }
    }

    /// @brief how far @p f is behind @p address. Unicorn cuts addresses to 52 bits
    [[nodiscard]] constexpr std::uint64_t past( const fault_t& f, const binary::c_address address ) noexcept {
        return ( f.m_address - address ) & ( ( std::uint64_t{ 1 } << 52U ) - 1 );
    }

} // namespace devmp::emulation
