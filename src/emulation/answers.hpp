#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <vector>

#include "binary/address.hpp"

namespace devmp::emulation {

    /// @brief where a called function writes
    struct place_t {
        /// @brief the pointer that led there: argument m_argument of call m_call, which was m_was in the run the place
        ///        was found in. if another run passes another pointer, the place moves with it
        struct pointer_t {
            std::size_t   m_call{ };
            std::size_t   m_argument{ };
            std::uint64_t m_was{ };
        };

        binary::c_address          m_address{ }; ///< in the run it was found in
        std::optional< pointer_t > m_given{ };   ///< none if the address is the same in every run
    };

    /// @brief what a function outside the program does in one run. such functions are never run and none is known here:
    ///        whoever runs the program says what each call does, as a part of the input
    struct answer_t {
        struct write_t {
            place_t                     m_place{ };
            std::vector< std::uint8_t > m_bytes{ };
        };

        std::uint64_t                  m_rax{ };
        std::uint64_t                  m_second{ }; ///< for a function with a second result
        std::array< std::uint64_t, 2 > m_xmm0{ };
        std::vector< write_t >         m_writes{ };
    };

    /// @brief for call @p index of a run, to function @p name, when nobody has said what it does. made from the two,
    ///        rax could be an address
    [[nodiscard]] answer_t any_answer( std::string_view name, std::size_t index ) noexcept;

} // namespace devmp::emulation
