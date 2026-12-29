#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/function/calls.hpp"
#include "devirt/model/function_model.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief the variables of the program and the fields of the headers that differ from @p image after the last call
    ///        of @p emulator. data of the protector does not count
    [[nodiscard]] function::data_t changed_variables(
        const emulation::c_program& image, const emulation::c_emulator& emulator );

    /// @brief a call in the emulator that the protected function returned from
    struct known_call_t {
        std::vector< std::uint64_t > m_arguments{ };
        std::vector< std::uint8_t >  m_page{ }; ///< the scratch page before the call
        std::uint64_t                m_rax{ };
        std::vector< std::uint8_t >  m_after{ };     ///< the scratch page after it
        function::data_t             m_variables{ }; ///< variables that differed from the image before the call
        function::data_t             m_changed{ };   ///< variables that differed from it afterwards

        std::uint64_t m_junk{ }; ///< the contents of registers without an argument (emulation::c_emulator::set_junk)
        arch::c_register_set m_kept{ }; ///< registers that were not changed

        emulation::disturbed_t m_disturbed{ };
    };

    /// @brief the registers that no call of @p calls changed. callers may rely on them
    [[nodiscard]] arch::c_register_set kept_by( std::span< const known_call_t > calls );

    /// inputs made up by the judge. those of the traces come after them
    inline constexpr std::size_t k_own_inputs{ 240 };

    /// @brief the inputs for judging code of the function at @p rva, whose analysis is @p e
    [[nodiscard]] std::vector< function::input_t > judged_inputs(
        const emulation::c_program&              image,
        binary::c_rva                            rva,
        const function::analysis_t&              e,
        std::span< const model::memory_input_t > globals );

    /// @brief describes the pointers of an unusual call for the log
    [[nodiscard]] std::string describe_pointers(
        std::span< const function::object_t > objects, std::span< const function::e_points > points );

} // namespace devmp::devirt::judge
