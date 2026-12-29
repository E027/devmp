#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <variant>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "emulation/emulator.hpp"

namespace devmp::emulation {

    /// @brief an input passed as argument m_index, counted from 0
    struct argument_slot_t {
        std::size_t m_index{ };
    };

    /// @brief an input stored in m_size bytes (1 to 8) at m_address, in the scratch page or in the image. the image is
    ///        patched for this call only
    struct memory_slot_t {
        binary::c_address m_address{ };
        std::uint8_t      m_size{ };
    };

    using input_slot_t = std::variant< argument_slot_t, memory_slot_t >;

    /// @brief how a vector of input values becomes a call. analysis varies the arguments, globals and buffer words a
    ///        function reads, and a recorded run and a black-box one must place them the same way
    struct call_spec_t {
        binary::c_rva m_rva{ };

        /// of the arguments that are no input, such as a pointer to c_emulator::k_scratch. missing ones are zero
        std::vector< std::uint64_t > m_arguments{ };

        /// the scratch page before the inputs are written there. empty if no pointer is passed
        std::vector< std::uint8_t > m_scratch{ };
        std::vector< input_slot_t > m_inputs{ }; ///< one per input value, in the same order
        std::uint64_t               m_max_steps{ 50'000'000 };
    };

    /// @brief runs the function with @p values, one per input. a value that has no place (a wrong number of them, a
    ///        cell across the end of the scratch page, too many arguments) ends in e_fault::setup before anything runs
    [[nodiscard]] c_emulator::partial_t call(
        c_emulator& emulator, const call_spec_t& spec, std::span< const std::uint64_t > values );

    /// @brief @p memory_after gets what the function left in each memory input, in order. none where it cannot be read
    ///        back
    [[nodiscard]] c_emulator::partial_t call(
        c_emulator&                                    emulator,
        const call_spec_t&                             spec,
        std::span< const std::uint64_t >               values,
        std::vector< std::optional< std::uint64_t > >& memory_after );

} // namespace devmp::emulation
