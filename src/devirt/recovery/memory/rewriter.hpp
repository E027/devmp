#pragma once

#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/native_function.hpp"
#include "devirt/recovery/memory/cells.hpp"
#include "devirt/recovery/memory/native_memory.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief writes the expressions of a model as expressions over memory. a cell becomes a load at an offset from a
    ///        pointer, and so does a choice between all cells
    class c_rewriter {
    public:
        /// @param cells of the state that the expressions are over
        /// @param pointers what the addresses of the emulator are found through
        c_rewriter(
            const symbolic::c_arena&              from,
            symbolic::c_arena&                    to,
            const cells_t&                        cells,
            std::span< const pointer_argument_t > pointers );

        [[nodiscard]] symbolic::id_t of( symbolic::id_t e );

        [[nodiscard]] std::vector< model::native_store_t > of( const std::vector< store_t >& stores );

        /// @brief why one of the expressions cannot be written that way. empty if all of them could
        [[nodiscard]] const std::string& error( ) const noexcept { return m_error; }

        /// @brief the pointers that the expressions so far read cells through, in the arena of the model
        [[nodiscard]] const std::set< symbolic::id_t >& read_through( ) const noexcept { return m_read_through; }

    private:
        /// @brief a read through a pointer, after some stores
        struct read_t {
            symbolic::id_t         m_pointer{ };
            std::vector< store_t > m_stores{ };
        };

        /// @brief an address of the emulator as an offset from a pointer
        [[nodiscard]] symbolic::id_t address( binary::c_address at );

        /// @brief the pointer to the object that @p at is in, or next to: a loop may begin one element before it
        [[nodiscard]] const pointer_argument_t& nearest( binary::c_address at ) const;

        /// @brief select( p == a0, what a0 holds, select( p == a1, ... ) ) over all cells of a buffer as a read. the
        ///        last cell has no comparison: replay puts a condition before such a read that p is at a cell
        [[nodiscard]] const std::optional< read_t >& read_of( symbolic::id_t e );

        [[nodiscard]] std::optional< read_t > find_read( symbolic::id_t e ) const;

        /// @brief whether @p e stands for what is outside of the cells. code over memory has a value there
        [[nodiscard]] bool is_outside( symbolic::id_t e ) const;

        /// @brief what has to be rewritten before @p e
        [[nodiscard]] std::vector< symbolic::id_t > needed_for( symbolic::id_t e );

        /// @brief @p e from what it needs
        [[nodiscard]] symbolic::id_t rewritten( symbolic::id_t e );

        /// @brief a load through the pointer of @p read, or the value that one of its stores put there
        [[nodiscard]] symbolic::id_t rewritten( const read_t& read, std::uint8_t width );

        /// @brief whether the address @p e is made from one in the constant data of the image
        [[nodiscard]] bool reads_image( symbolic::id_t e );

        const symbolic::c_arena&                                      m_from;
        symbolic::c_arena&                                            m_to;
        const cells_t&                                                m_cells;
        std::span< const pointer_argument_t >                         m_pointers{ };
        std::unordered_map< symbolic::id_t, symbolic::id_t >          m_done{ };
        std::unordered_map< symbolic::id_t, std::optional< read_t > > m_reads{ };
        std::set< symbolic::id_t >                                    m_read_through{ };
        std::string                                                   m_error{ };
    };

} // namespace devmp::devirt::recovery
