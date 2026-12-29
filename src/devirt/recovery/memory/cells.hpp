#pragma once

#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

#include "binary/address.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// an expression for each cell, by address
    using contents_t = std::map< binary::c_address, symbolic::id_t >;

    /// @brief the words of buffers that a model has among its inputs, or in the state of a loop. each has a symbol
    ///        there
    struct cells_t {
        std::unordered_map< std::string, binary::cell_t > m_by_name{ };
        contents_t                                        m_symbols{ };

        void add( symbolic::c_arena& arena, const std::string& name, const binary::cell_t& cell );

        /// @brief the cell that @p n is the symbol of, nullptr if it is none
        [[nodiscard]] const binary::cell_t* cell_of( const symbolic::node_t& n ) const;
    };

    /// @brief a select that asks whether a pointer is a certain address
    struct pointer_choice_t {
        symbolic::id_t    m_pointer{ };
        binary::c_address m_address{ };
        symbolic::id_t    m_yes{ };
        symbolic::id_t    m_no{ };
    };

    [[nodiscard]] std::optional< pointer_choice_t > pointer_choice( const symbolic::c_arena& arena, symbolic::id_t e );

    struct store_t {
        std::optional< symbolic::id_t > m_pointer{ }; ///< none: it goes to m_address
        binary::c_address               m_address{ };
        symbolic::id_t                  m_value{ };
    };

    /// @brief finds the stores after which the cells hold @p contents, if each has held its own symbol before
    /// @param fixed anything that no store through a pointer explains is one to the cell itself. without this there is
    ///        no answer then
    /// @note a store through a pointer shows in every cell: "the value if the pointer is my address, else what i held"
    /// @return in the order they are made. none also if there are far more of them than cells
    [[nodiscard]] std::optional< std::vector< store_t > > stores_to(
        const symbolic::c_arena& arena, const cells_t& cells, contents_t contents, bool fixed );

} // namespace devmp::devirt::recovery
