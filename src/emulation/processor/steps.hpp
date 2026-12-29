#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <unordered_map>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"

namespace devmp::emulation {

    /// @brief one executed instruction, with the registers just before it ran
    struct step_t {
        binary::c_address m_address{ };
        std::uint8_t      m_length{ };

        /// as they were at that moment, code may change itself
        std::array< std::uint8_t, arch::x64::k_max_length > m_bytes{ };
        arch::gprs_t                                        m_gpr{ };

        [[nodiscard]] binary::c_address rsp( ) const noexcept { return binary::c_address{ m_gpr[ arch::k_rsp ] }; }

        [[nodiscard]] std::span< const std::uint8_t > code_bytes( ) const noexcept {
            return std::span{ m_bytes }.first( m_length );
        }
    };

    /// @brief the steps of a recorded call, packed: there may be millions. the bytes are kept once per address, since a
    ///        virtual machine runs the same handlers over and over, and of the registers only those that changed, with
    ///        a full set every k_block steps. steps are only ever appended
    class c_steps {
    public:
        void push_back( const step_t& step );

        [[nodiscard]] std::size_t size( ) const noexcept { return m_steps.size( ); }

        [[nodiscard]] bool empty( ) const noexcept { return m_steps.empty( ); }

        [[nodiscard]] step_t operator[]( std::size_t i ) const;

        [[nodiscard]] step_t front( ) const { return ( *this )[ 0 ]; }

        [[nodiscard]] step_t back( ) const { return ( *this )[ size( ) - 1 ]; }

        /// @brief without rebuilding the registers, which operator[] has to do
        [[nodiscard]] binary::c_address address( const std::size_t i ) const { return m_steps[ i ].m_address; }

        [[nodiscard]] std::uint64_t gpr( std::size_t i, std::size_t r ) const;

        /// @brief whether step @p i and step @p j of @p other ran the same bytes at the same address
        [[nodiscard]] bool same_instruction( std::size_t i, const c_steps& other, std::size_t j ) const;

        /// @brief number of the instruction of step @p i among the distinct ones, below codes( ). a caller that decodes
        ///        them needs to do that once for each
        [[nodiscard]] std::uint32_t code( const std::size_t i ) const { return m_steps[ i ].m_code; }

        [[nodiscard]] std::size_t codes( ) const noexcept { return m_codes.size( ); }

        [[nodiscard]] std::span< const std::uint8_t > code_bytes( const std::uint32_t code ) const {
            return { m_codes[ code ].m_bytes.data( ), m_codes[ code ].m_length };
        }

        [[nodiscard]] auto values( ) const {
            return std::views::iota( std::size_t{ }, size( ) )
                 | std::views::transform( [ this ]( const std::size_t i ) { return ( *this )[ i ]; } );
        }

        [[nodiscard]] auto addresses( ) const {
            return std::views::iota( std::size_t{ }, size( ) )
                 | std::views::transform( [ this ]( const std::size_t i ) { return address( i ); } );
        }

        /// @brief writes step @p i to @p step
        /// @return where the changed registers of the step after it start, for next( )
        std::size_t read( std::size_t i, step_t& step ) const;

        /// @brief the same when @p step holds step i - 1: only the changes are applied
        /// @param value what read( ) or next( ) returned for that step
        std::size_t next( std::size_t i, std::size_t value, step_t& step ) const;

        /// @brief memory taken by the steps, by capacity
        [[nodiscard]] std::size_t bytes( ) const noexcept;

        static constexpr std::size_t k_block{ 16 };

    private:
        struct packed_t {
            binary::c_address m_address{ };
            std::uint32_t     m_code{ }; ///< index into m_codes

            /// mask of registers that differ from the step before, 0 for the first of a block
            std::uint16_t m_changed{ };
        };

        struct code_t {
            binary::c_address                                   m_address{ };
            std::uint8_t                                        m_length{ };
            std::array< std::uint8_t, arch::x64::k_max_length > m_bytes{ };

            [[nodiscard]] bool operator==( const code_t& ) const noexcept = default;
        };

        struct block_t {
            arch::gprs_t m_gpr{ };    ///< of its first step
            std::size_t  m_values{ }; ///< where the changed registers of its steps start
        };

        void copy_code( std::size_t i, step_t& step ) const;

        /// @brief writes the registers in the mask @p changed, their values start at @p value
        /// @return where the next ones start
        std::size_t apply( std::uint16_t changed, std::size_t value, arch::gprs_t& gpr ) const;

        std::size_t rebuild( std::size_t i, arch::gprs_t& gpr ) const;

        std::vector< packed_t >                                m_steps{ };
        std::vector< code_t >                                  m_codes{ };
        std::unordered_map< binary::c_address, std::uint32_t > m_code_at{ }; ///< the latest code of an address
        std::vector< block_t >                                 m_blocks{ };
        std::vector< std::uint64_t >                           m_values{ }; ///< changed registers, step after step
        arch::gprs_t                                           m_last{ };   ///< of the step appended last
        std::array< std::uint32_t, 1024 > m_recent{ }; ///< code + 1 by the low bits of the address, 0 for none
    };

    /// @brief some steps of a c_steps in a row. does not own them
    class c_steps_view {
    public:
        c_steps_view( ) = default;

        /// implicit, like a span from its container
        c_steps_view( const c_steps& steps ) noexcept : c_steps_view{ &steps, 0, steps.size( ) } {}

        c_steps_view( const c_steps* steps, const std::size_t first, const std::size_t count ) noexcept
            : m_steps{ steps },
              m_first{ first },
              m_count{ count } {}

        [[nodiscard]] std::size_t size( ) const noexcept { return m_count; }

        [[nodiscard]] bool empty( ) const noexcept { return m_count == 0; }

        [[nodiscard]] step_t operator[]( const std::size_t i ) const { return ( *m_steps )[ m_first + i ]; }

        [[nodiscard]] step_t front( ) const { return ( *this )[ 0 ]; }

        [[nodiscard]] step_t back( ) const { return ( *this )[ m_count - 1 ]; }

        [[nodiscard]] binary::c_address address( const std::size_t i ) const { return m_steps->address( m_first + i ); }

        [[nodiscard]] std::uint64_t gpr( const std::size_t i, const std::size_t r ) const {
            return m_steps->gpr( m_first + i, r );
        }

        /// @brief see c_steps::code, counted over the whole c_steps
        [[nodiscard]] std::uint32_t code( const std::size_t i ) const { return m_steps->code( m_first + i ); }

        [[nodiscard]] const c_steps& whole( ) const noexcept { return *m_steps; }

        /// @brief where step @p i is in whole( )
        [[nodiscard]] std::size_t index( const std::size_t i ) const noexcept { return m_first + i; }

        [[nodiscard]] c_steps_view subspan( const std::size_t offset, const std::size_t count ) const noexcept {
            return { m_steps, m_first + offset, count };
        }

        [[nodiscard]] c_steps_view subspan( const std::size_t offset ) const noexcept {
            return { m_steps, m_first + offset, m_count - offset };
        }

        [[nodiscard]] c_steps_view first( const std::size_t count ) const noexcept {
            return { m_steps, m_first, count };
        }

        [[nodiscard]] auto values( ) const {
            return std::views::iota( m_first, m_first + m_count )
                 | std::views::transform( [ steps = m_steps ]( const std::size_t i ) { return ( *steps )[ i ]; } );
        }

        [[nodiscard]] auto addresses( ) const {
            return std::views::iota( m_first, m_first + m_count )
                 | std::views::transform( [ steps = m_steps ]( const std::size_t i ) { return steps->address( i ); } );
        }

    private:
        const c_steps* m_steps{ };
        std::size_t    m_first{ };
        std::size_t    m_count{ };
    };

    /// @brief walks over a trace: a step read right after the one before it costs only the registers that changed
    class c_steps_cursor {
    public:
        explicit c_steps_cursor( const c_steps_view steps ) noexcept : m_steps{ steps } {}

        /// @brief step @p i of the view, valid until the next call
        const step_t& at( std::size_t i );

    private:
        c_steps_view m_steps;
        step_t       m_step{ };
        std::size_t  m_at{ };    ///< which step m_step is, if m_read
        std::size_t  m_value{ }; ///< see c_steps::next
        bool         m_read{ };
    };

} // namespace devmp::emulation
