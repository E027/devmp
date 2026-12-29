#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "symbolic/solver/bdd.hpp"

namespace devmp::symbolic::solver {

    // arithmetic on values whose bits are functions of some variables. two operands are always equally wide

    using bits_t = std::vector< c_bdd::ref_t >; ///< the lowest bit first

    [[nodiscard]] bits_t number( std::uint64_t value, std::size_t width );

    [[nodiscard]] bits_t sum( c_bdd& bdd, const bits_t& a, const bits_t& b );
    [[nodiscard]] bits_t difference( c_bdd& bdd, const bits_t& a, const bits_t& b );

    /// @brief none unless one side is a number: the others have no small diagram, whatever the order of the variables
    [[nodiscard]] std::optional< bits_t > product( c_bdd& bdd, const bits_t& a, const bits_t& b );

    enum class e_direction : std::uint8_t {
        left,
        right
    };

    /// @brief @p a moved by @p count with zeroes behind it. of the count only the bits shift_count_mask( ) leaves are
    ///        read
    [[nodiscard]] bits_t shifted( c_bdd& bdd, bits_t a, const bits_t& count, e_direction direction );

    /// @brief @p condition ? @p yes : @p no
    [[nodiscard]] bits_t choice( c_bdd& bdd, c_bdd::ref_t condition, const bits_t& yes, const bits_t& no );

    [[nodiscard]] c_bdd::ref_t is_not_zero( c_bdd& bdd, std::span< const c_bdd::ref_t > a );
    [[nodiscard]] c_bdd::ref_t is_equal( c_bdd& bdd, const bits_t& a, const bits_t& b );
    [[nodiscard]] c_bdd::ref_t is_below( c_bdd& bdd, const bits_t& a, const bits_t& b );
    [[nodiscard]] c_bdd::ref_t is_below_signed( c_bdd& bdd, bits_t a, bits_t b );

} // namespace devmp::symbolic::solver
