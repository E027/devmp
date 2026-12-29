#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    /// @brief one place of the machine state: a register, half an xmm register, or bytes of memory
    struct state_place_t {
        enum class e_kind : std::uint8_t {
            gpr,
            xmm, ///< m_index is 2 * register + half
            memory,
        };

        e_kind            m_kind{ };
        std::uint8_t      m_index{ };
        binary::c_address m_address{ };
        std::uint8_t      m_size{ sizeof( std::uint64_t ) };

        [[nodiscard]] auto operator<=>( const state_place_t& ) const noexcept = default;
    };

    class c_heads {
    public:
        /// @brief two visits are at the same place if the code and the layout of the stack are the same
        struct key_t {
            std::pair< binary::c_address, std::uint64_t > m_position{ };
            binary::c_address                             m_rsp{ };
            binary::c_address                             m_frame{ };
            bool                                          m_given{ };
            bool                                          m_shared{ };

            /// return addresses of the calls around it. a function called from two places has its loops twice
            std::vector< std::pair< binary::c_address, std::uint64_t > > m_returns{ };

            [[nodiscard]] auto operator<=>( const key_t& ) const noexcept = default;
        };

        struct part_t {
            state_place_t  m_place{ };
            symbolic::id_t m_fixed{ symbolic::k_none }; ///< what every visit had there, k_none if that varies
            bool           m_split{ };                  ///< memory only: replaced by smaller parts
            bool           m_touched{ };                ///< xmm only: at some visit the function had written it
            bool           m_real{ };                   ///< at some visit the value was more than a leftover
            bool           m_left_over{ };              ///< some visit was described as if it never was
        };

        struct head_t {
            std::vector< part_t >                  m_parts{ };
            std::map< state_place_t, std::size_t > m_index{ };
            bool                                   m_met{ };
        };

        [[nodiscard]] std::size_t at( const key_t& key ) {
            const auto [ it, added ]{ m_of.emplace( key, m_heads.size( ) ) };

            if ( added )
                m_heads.emplace_back( );

            return it->second;
        }

        [[nodiscard]] head_t& operator[]( const std::size_t head ) { return m_heads[ head ]; }

        [[nodiscard]] const head_t& operator[]( const std::size_t head ) const { return m_heads[ head ]; }

        /// @brief the part of @p head at @p place, added if there is none
        std::size_t part( std::size_t head, const state_place_t& place );

        /// @brief makes parts for the @p size bytes at @p address, of which this visit has the bytes of the mask @p
        ///        held. parts are as wide as possible while every visit has each of them either whole or not at all
        void cover( std::size_t head, binary::c_address address, std::uint8_t size, std::uint8_t held );

        /// @brief whether the function had written xmm part @p part at any visit, this one (@p touched) included
        [[nodiscard]] bool is_touched( std::size_t head, std::size_t part, bool touched );

        /// @brief whether part @p part keeps @p value instead of a symbol: every visit so far had the same there, and
        ///        @p fixed permits it
        [[nodiscard]] bool stays( std::size_t head, std::size_t part, symbolic::id_t value, bool fixed );

        /// @brief notes whether a visit of @p head had a value in @p part that is more than a leftover
        void note_real( std::size_t head, std::size_t part, bool real );

        /// @brief the walks made so far are out of date and have to be repeated
        void change( ) noexcept { m_changed = true; }

        /// @brief whether that happened since the last call
        [[nodiscard]] bool take_changed( ) noexcept { return std::exchange( m_changed, false ); }

        [[nodiscard]] bool changed( ) const noexcept { return m_changed; }

    private:
        std::map< key_t, std::size_t > m_of{ };
        std::vector< head_t >          m_heads{ };
        bool                           m_changed{ };
    };

    /// @brief a step at which a run arrives at one of these places
    struct arrival_t {
        std::size_t                                   m_step{ };
        std::pair< binary::c_address, std::uint64_t > m_position{ };
    };

    /// @brief the symbol of part @p part of head @p head at visit @p visit of a run
    [[nodiscard]] std::string state_name( std::size_t visit, std::size_t head, std::size_t part, std::uint8_t size );

} // namespace devmp::devirt::replay
