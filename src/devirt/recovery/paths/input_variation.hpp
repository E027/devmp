#pragma once

#include <cstddef>
#include <cstdint>
#include <set>
#include <span>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief how large the numbers are that replace the ones a run had
    enum class e_magnitude : std::uint8_t {
        digit,
        bits_32,
        any,
    };

    /// @brief each magnitude in turn
    [[nodiscard]] constexpr e_magnitude magnitude_of( const std::size_t round ) noexcept {
        return static_cast< e_magnitude >( round % 3 );
    }

    /// @brief makes new inputs of a function from those of a run. the same number gives the same input every time
    class c_input_variation {
    public:
        struct options_t {
            bool m_keeps_half{ };  ///< every second value stays: few inputs make this function return at all
            bool m_varies_junk{ }; ///< also what registers hold that carry no argument
        };

        c_input_variation(
            const symbolic::c_arena&    arena,
            const emulation::c_program& image,
            const binary::c_rva         rva,
            const options_t&            options )
            : m_arena{ arena },
              m_image{ image },
              m_rva{ rva },
              m_options{ options } {}

        /// @brief the input of @p run with other values for everything but the pointers. a word that was 0 stays 0 half
        ///        of the time: a list ends there, and any other number would point to nothing
        [[nodiscard]] scenario_t varied( const recorded_run_t& run, std::size_t number, e_magnitude magnitude ) const;

        /// @brief puts other numbers into the memory lent to @p run and into the variables it reads, except where the
        ///        walk saw a read. instructions the walk does not follow read some of these too, and code that ignores
        ///        them must not pass the judge
        void fill_unfollowed(
            const recorded_run_t& run, std::size_t number, e_magnitude magnitude, scenario_t& given ) const;

    private:
        const symbolic::c_arena&    m_arena;
        const emulation::c_program& m_image;
        binary::c_rva               m_rva{ };
        options_t                   m_options{ };
    };

    /// @brief the words of the program's variables that @p accesses read and @p effects do not mention
    [[nodiscard]] std::set< binary::c_address > unfollowed_variables(
        const emulation::c_program&            image,
        std::span< const emulation::access_t > accesses,
        std::span< const model::effect_t >     effects );

    /// @brief @p given with register arguments that arithmetic trips over: 0, the greatest number, and the least one
    ///        next to -1, which a division overflows on
    [[nodiscard]] std::vector< scenario_t > with_extremes( const scenario_t& given );

} // namespace devmp::devirt::recovery
