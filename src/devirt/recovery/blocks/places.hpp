#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/trap.hpp"
#include "arch/x64/lazy_flags.hpp"
#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/state.hpp"
#include "devirt/vmprotect/stack_pointer.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery::blocks {

    using block_index_t = std::size_t;

    using arch::k_word;

    /// @brief a point in the code. paths join if everything in here is the same
    /// @note the order of the members is the order of comparison. count_alike and compare_shared in lift.cpp look for
    ///       places that begin the same way
    struct place_t {
        binary::c_address         m_rip{ };
        binary::c_address         m_bytecode{ };
        binary::c_address         m_rsp{ };
        shared_t                  m_shared{ };
        binary::c_address         m_taken_from{ }; ///< reserve_t::m_from
        std::vector< handling_t > m_handling{ };

        /// numbers that keep paths apart here, one for each location in separators_t. none: it is no number
        std::vector< std::optional< std::uint64_t > > m_separators{ };

        std::vector< open_call_t > m_calls{ };

        [[nodiscard]] auto operator<=>( const place_t& ) const = default;
    };

    /// the flags that code can test. each of them is a part of the state
    inline constexpr std::array k_flags{ &arch::x64::flags_t::m_cf, &arch::x64::flags_t::m_of,
                                         &arch::x64::flags_t::m_zf, &arch::x64::flags_t::m_sf,
                                         &arch::x64::flags_t::m_pf, &arch::x64::flags_t::m_af };

    /// @brief one piece of the state: a register, half of an xmm register, a flag, or up to 8 bytes of the stack
    struct location_t {
        enum class e_where : std::uint8_t {
            gpr,
            xmm,
            upper, ///< context_t::m_upper
            x87,   ///< context_t::m_x87
            flag,  ///< an index in k_flags
            stack,
        };

        e_where       m_where{ };
        std::uint64_t m_at{ }; ///< an index, or the address in the stack
        std::uint8_t  m_size{ };

        [[nodiscard]] auto operator<=>( const location_t& ) const = default;
    };

    /// @brief the locations whose numbers are a part of a place, by the addresses of its code and of its bytecode
    ///        (null: any). a path through the VM is more than the handlers it goes through, a register may already hold
    ///        what comes next. joined with another path it would lose that
    using separators_t = std::map< std::pair< binary::c_address, binary::c_address >, std::set< location_t > >;

    /// @brief one piece of the state at a join
    struct part_t {
        location_t     m_location{ };
        symbolic::id_t m_value{ symbolic::k_none }; ///< if all paths bring the same. k_none: it is a variable there
        bool           m_dropped{ };                ///< it is read from memory there, or was split into halves

        /// if a path has an address in the stack here: the lowest of all, and how often a path came with a lower one
        std::optional< lowest_place_t > m_points_to{ };
        std::size_t                     m_lowered{ };

        bool m_foreign{ }; ///< a value of the program on all paths, see context_t::m_foreign
        bool m_saved{ };   ///< something kept for later on all paths, see context_t::m_saved
        bool m_taken{ };   ///< reserve_t::m_size on all paths

        /// how many of the low bytes can be other than 0. a jump table needs to know how large its index may be
        std::uint8_t m_bytes{ sizeof( std::uint64_t ) };

        [[nodiscard]] bool is_variable( ) const noexcept { return !m_dropped && m_value == symbolic::k_none; }
    };

    /// @brief why a block has to be run, the least urgent reason first
    enum class e_news : std::uint8_t {
        facts,  ///< less is known about a variable. most of the code behind it stays as it is
        values, ///< something is a variable now that was the same on all paths before, or garbage
        code,   ///< it was not run yet, or it has to end earlier
    };

    /// @brief code from one place on, as a node of a tree. the leaves are places again
    struct node_t {
        enum class e_end : std::uint8_t {
            decision,
            arrival,
            returned,
            ended, ///< the program, by m_trap
            failed,
        };

        std::vector< model::effect_t > m_effects{ };
        e_end                          m_end{ };

        // for a decision: the nodes for both sides of the condition
        symbolic::id_t m_condition{ symbolic::k_none };
        std::size_t    m_yes{ };
        std::size_t    m_no{ };

        place_t m_place{ }; ///< for an arrival
        state_t m_state{ }; ///< for an arrival, or if the function or the program ends

        std::string  m_why{ };
        arch::e_trap m_trap{ };

        /// @brief where the function goes on if an effect throws: a handler, or a cleanup step before it
        struct caught_t {
            std::size_t m_effect{ }; ///< the call, or the end of another cleanup step
            place_t     m_place{ };
            state_t     m_state{ };
        };

        std::vector< caught_t > m_caught{ }; ///< by effect, in the order of c_effect_tree::node_t::m_caught

        std::vector< emulation::taken_frame_t > m_taken_frames{ };
    };

    /// @brief the code from one place up to the next ones
    struct block_t {
        place_t               m_place{ };
        state_t               m_entry{ }; ///< which it is run from
        std::vector< part_t > m_parts{ }; ///< the state, if paths join here

        /// the same for the stack pointer of the function. none until a path has come here
        std::optional< vmprotect::c_stack_pointers > m_stack_pointers{ };

        bool                           m_meeting{ }; ///< paths join here
        std::optional< block_index_t > m_before{ };  ///< the only block that leads here, if none do

        std::vector< node_t >  m_nodes{ };  ///< the first one is the root
        std::vector< place_t > m_passed{ }; ///< places that were passed before the first decision
        bool                   m_dropped{ };
    };

    /// @brief all the code that was found so far
    struct blocks_t {
        std::vector< block_t >             m_all{ }; ///< the first one is the beginning of the function
        std::map< place_t, block_index_t > m_at{ };

        [[nodiscard]] block_t& operator[]( const block_index_t b ) { return m_all[ b ]; }

        [[nodiscard]] const block_t& operator[]( const block_index_t b ) const { return m_all[ b ]; }

        [[nodiscard]] std::size_t size( ) const noexcept { return m_all.size( ); }

        [[nodiscard]] std::optional< block_index_t > at( const place_t& p ) const {
            const auto found{ m_at.find( p ) };

            return found != m_at.end( ) ? std::optional{ found->second } : std::nullopt;
        }

        /// @brief the last join before @p b, or the beginning of the function
        [[nodiscard]] block_index_t met_before( block_index_t b ) const {
            while ( m_all[ b ].m_before )
                b = *m_all[ b ].m_before;

            return b;
        }
    };

} // namespace devmp::devirt::recovery::blocks
