#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::judge {

    /// @brief finds out by experiment which bytes passed to a function of the program have no effect on it
    /// @note safe to ask from several threads, they take turns on the one emulator
    class c_idle_bytes {
    public:
        /// @param all the known runs, asked for another call of the same function if one run gives no answer
        c_idle_bytes(
            const emulation::c_program&               image,
            emulation::c_emulator&                    explorer,
            const emulation::c_emulator::own_calls_t& own,
            const binary::c_rva                       rva,
            const std::span< const known_run_t >      all )
            : m_image{ image },
              m_explorer{ explorer },
              m_own{ own },
              m_rva{ rva },
              m_all{ all } {}

        /// @brief whether call @p c of @p known does the same whatever is in the bytes @p mask of register argument @p
        ///        argument, or of the word at @p at of the stack if there is no @p argument
        [[nodiscard]] bool contains(
            const known_run_t&           known,
            std::size_t                  c,
            std::optional< std::size_t > argument,
            binary::c_address            at,
            std::uint64_t                mask );

        /// @brief whether the function called by call @p c of @p known reads arguments past the first @p count, so the
        ///        analysis of its code has counted too few
        /// @note not asked once the program has passed an address of its frame to somebody. the function may read
        ///       through that, and the words of the frame are compared anyway
        [[nodiscard]] bool takes_more( const known_run_t& known, std::size_t c, std::size_t count );

    private:
        static constexpr std::size_t   k_looks{ 3 }; ///< with another input the function may take another path
        static constexpr std::uint64_t k_max_steps_of_one{ 5'000'000 };

        struct answer_t {
            std::size_t m_looked{ };
            bool        m_idle{ true };
        };

        /// @brief everything a call does that others can see
        struct done_t {
            std::vector< std::pair< binary::c_address, std::vector< std::uint64_t > > > m_calls{ };
            std::map< binary::c_address, std::uint8_t > m_memory{ }; ///< without the frame of the called function
            std::uint64_t                               m_rax{ };
            std::uint64_t                               m_second{ }; ///< only for a function with a second result
            emulation::xmm_t                            m_xmm0{ };

            [[nodiscard]] bool operator==( const done_t& ) const = default;
        };

        /// @brief runs call @p c of @p known with @p other in place of what was passed, and records it
        [[nodiscard]] emulation::c_emulator::partial_t follow(
            const known_run_t&                                           known,
            std::size_t                                                  c,
            const std::optional< emulation::c_emulator::given_bytes_t >& other );

        // each of these is none if the call does not return

        [[nodiscard]] std::optional< bool > is_idle(
            const known_run_t& known, std::size_t c, const emulation::c_emulator::given_bytes_t& bytes );

        /// @brief asks other runs that call the same function, until one has an answer
        [[nodiscard]] std::optional< bool > is_idle_elsewhere(
            const known_run_t& known, std::size_t c, const emulation::c_emulator::given_bytes_t& bytes );

        [[nodiscard]] std::optional< bool > reads(
            const known_run_t& known, std::size_t c, binary::c_address at, std::uint64_t mask );

        [[nodiscard]] std::optional< done_t > done(
            const known_run_t&                                           known,
            std::size_t                                                  c,
            const std::optional< emulation::c_emulator::given_bytes_t >& other );

        /// @brief whether the call does anything else with other values in @p bytes
        [[nodiscard]] std::optional< bool > matters(
            const known_run_t& known, std::size_t c, emulation::c_emulator::given_bytes_t bytes );

        const emulation::c_program&               m_image;
        emulation::c_emulator&                    m_explorer;
        const emulation::c_emulator::own_calls_t& m_own;
        binary::c_rva                             m_rva{ };
        std::span< const known_run_t >            m_all{ };
        std::mutex                                m_mutex{ };

        /// the key: the called function, the number of the register argument or the distance of the word from the
        /// return address, and the mask
        std::map< std::tuple< binary::c_address, std::uint64_t, std::uint64_t >, answer_t > m_answers{ };
        std::map< binary::c_address, std::size_t >                                          m_counted{ };
    };

} // namespace devmp::devirt::judge
