#pragma once

#include <cstdint>
#include <span>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief an expression somewhere in the code, and the bits of it that are read there
    struct read_t {
        id_t*         m_e{ };
        std::uint64_t m_bits{ };
    };

    /// @brief puts values back in place of the copies c_demanded made of them, where this saves work: the value is
    ///        computed anyway, or several copies of it are. the bits that are read stay the same
    /// @param all the expressions of one piece of code
    /// @note a rotation asks for its operand twice, for the bits it moves up and for those it moves down. every round
    ///       of a hash is computed from the one before, and with two copies of each the code does the same again and
    ///       again
    /// @note a value that depends on something its copy does not is left out, it may not exist where the copy is. so is
    ///       one with a division or a load in it, which could fail there
    void use_wholes( c_arena& arena, std::span< const read_t > all );

} // namespace devmp::symbolic
