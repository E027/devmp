#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/replay/walk.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    using binary::cell_t;

    /// expressions that stand for memory, by address
    using overlay_t = std::unordered_map< binary::c_address, symbolic::id_t >;

    /// @brief the name of a register in the expressions of a loop, like "rcx" or "xmm0lo". @p reg is
    ///        state_var_t::m_register
    [[nodiscard]] std::string register_label( std::uint8_t reg );

    /// @brief the same for memory: "[rsp+0x10]" if it is near @p rsp, otherwise "[0x7ff00010]". the width in bits
    ///        follows unless it is 64
    [[nodiscard]] std::string cell_label( const cell_t& cell, binary::c_address rsp );

    /// @brief the same for either of them
    [[nodiscard]] std::string component_label( const model::state_var_t& s, binary::c_address rsp );

    /// @brief what memory held in the course of a run, taken from its accesses
    class c_memory_history {
    public:
        /// @param cells nothing else can be asked for
        c_memory_history( std::span< const emulation::access_t > accesses, std::span< const cell_t > cells );

        /// @brief the byte at @p address just before @p step: what was written last, or, if nothing was, what the first
        ///        read found
        [[nodiscard]] std::optional< std::uint8_t > byte_at( binary::c_address address, std::size_t step ) const;

        [[nodiscard]] std::optional< std::uint64_t > value_at( const cell_t& cell, std::size_t step ) const;

    private:
        struct write_t {
            std::size_t  m_step{ };
            std::uint8_t m_value{ };
        };

        struct byte_t {
            std::optional< std::uint8_t > m_first{ };  ///< what a read found there before anything was written
            std::vector< write_t >        m_writes{ }; ///< in the order of the run
        };

        std::unordered_map< binary::c_address, byte_t > m_bytes{ };
    };

    /// @brief adds the memory to @p out that the steps [ @p first, @p last ) read before they write it
    void add_read_first(
        std::span< const emulation::access_t > accesses,
        std::size_t                            first,
        std::size_t                            last,
        std::vector< cell_t >&                 out );

    /// @brief makes one cell of reads that overlap. if that would not be 1, 2, 4 or 8 bytes, it becomes single bytes
    [[nodiscard]] std::vector< cell_t > joined_cells( std::vector< cell_t > reads );

    /// @brief what part @p s of the state is after a replay. k_none if that is not known
    /// @param recorded what the run has there. it fills up bytes that the replay did not write
    [[nodiscard]] symbolic::id_t value_after(
        symbolic::c_arena&             arena,
        const replay::pinned_result_t& result,
        const model::state_var_t&      s,
        std::optional< std::uint64_t > recorded );

    /// @brief what @p cell holds after a replay: the bytes that were stored, and for the others what @p before gives
    ///        for their address
    /// @return k_none if a byte is known from neither of them. a value is never made up
    template < typename Before >
    [[nodiscard]] symbolic::id_t cell_after(
        symbolic::c_arena& arena, const arch::x64::c_memory& stored, const cell_t& cell, const Before& before ) {
        arch::x64::c_memory whole{ };

        for ( const auto at : binary::bytes_of( cell ) ) {
            if ( const auto* const byte{ stored.find( at ) } )
                whole.store_byte( at, *byte );
            else if ( const std::optional< arch::x64::byte_cell_t > known{ before( at ) } )
                whole.store_byte( at, *known );
            else
                return symbolic::k_none;
        }

        return whole.load( arena, cell.m_address, cell.m_size );
    }

    /// @brief the byte at @p address in the state @p vars: a part of a symbol, or of a constant
    [[nodiscard]] std::optional< arch::x64::byte_cell_t > state_byte(
        symbolic::c_arena& arena, std::span< const model::state_var_t > vars, binary::c_address address );

    /// @brief the byte at @p address in the memory that @p overlay stands for
    [[nodiscard]] std::optional< arch::x64::byte_cell_t > overlay_byte(
        const symbolic::c_arena& arena, const overlay_t& overlay, binary::c_address address );

    /// @brief what @p run has left in each of @p outputs
    /// @param overlay null: no memory is an input
    /// @param bind what the symbols of @p overlay stand for in this run
    /// @note a byte that the run neither writes nor reads, and that is no input, counts as 0. the model has no value
    ///       for it either, so the two cannot agree by accident
    [[nodiscard]] std::vector< std::uint64_t > final_values(
        const emulation::call_result_t& run,
        std::span< const cell_t >       outputs,
        const symbolic::bindings_t&     bind,
        const overlay_t*                overlay,
        const symbolic::c_arena&        arena );

} // namespace devmp::devirt::recovery
