#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::arch::x64 {

    /// @brief the general-purpose registers of the symbolic machine, one 64-bit expression each. narrow writes follow
    ///        the hardware: 32-bit ones clear the upper half, 8- and 16-bit ones keep the rest
    class c_registers {
    public:
        static constexpr std::size_t k_count{ k_gpr_count };

        using values_t = std::array< symbolic::id_t, k_count >;

        [[nodiscard]] symbolic::id_t& operator[]( const std::size_t index ) noexcept { return m_values[ index ]; }

        [[nodiscard]] symbolic::id_t operator[]( const std::size_t index ) const noexcept { return m_values[ index ]; }

        [[nodiscard]] const values_t& values( ) const noexcept { return m_values; }

        [[nodiscard]] symbolic::id_t read( symbolic::c_arena& arena, gpr_view_t view ) const;

        void write( symbolic::c_arena& arena, gpr_view_t view, symbolic::id_t value );

    private:
        values_t m_values{ };
    };

} // namespace devmp::arch::x64
