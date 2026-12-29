#pragma once

#include "arch/x64/execute.hpp"
#include "arch/x64/instruction.hpp"

namespace devmp::arch::x64 {

    /// @brief applies the SSE or AVX2 instruction @p dec.m_vector
    /// @note memory is accessed in halves of 8 bytes like by any other instruction, so the machine can resolve the
    ///       addresses
    /// @return false if this form is not modelled, nothing is changed then
    [[nodiscard]] bool execute_vector( c_machine& machine, const instruction_t& dec );

    /// @brief clears bits 128 to 255 of ymm @p reg, for a machine that has them
    void zero_upper( c_machine& machine, std::uint8_t reg );

} // namespace devmp::arch::x64
