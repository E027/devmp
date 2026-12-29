#pragma once

#include <memory>
#include <optional>
#include <set>
#include <vector>

#include "devirt/model/function_model.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::devirt::recovery {

    struct covered_t {
        bool m_decided{ }; ///< the conditions have a diagram. if there is no m_outside, every input is covered

        std::optional< symbolic::bindings_t > m_outside{ }; ///< an input no condition holds for
    };

    /// @brief tells which inputs the alternatives of a growing model leave out. its blaster is kept from look to look,
    ///        so that each path condition is blasted once
    class c_coverage {
    public:
        /// @param inputs has to outlive this. it may grow between two looks
        c_coverage( symbolic::c_arena& arena, const symbolic::symbols_t& inputs )
            : m_arena{ arena },
              m_inputs{ inputs } {}

        /// @brief whether an input is outside of all paths of @p alts. if so, one near @p near
        [[nodiscard]] covered_t look( const std::vector< model::path_alt_t >& alts, const symbolic::bindings_t& near );

    private:
        /// @brief a new one if the inputs are others now or the diagram is full
        [[nodiscard]] symbolic::solver::c_bit_blaster& blaster( );

        symbolic::c_arena&                                 m_arena;
        const symbolic::symbols_t&                         m_inputs;
        std::unique_ptr< symbolic::solver::c_bit_blaster > m_blaster{ };
        std::set< symbolic::id_t >                         m_unblastable{ }; ///< paths that have no diagram
    };

} // namespace devmp::devirt::recovery
