#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "devirt/judge/seen_run.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::judge {

    /// @brief whether @p value is an address in the frame of the function, or in the arguments past it
    [[nodiscard]] inline bool is_frame_address( const std::uint64_t value ) noexcept {
        return emulation::c_emulator::in_stack( binary::c_address{ value } );
    }

    /// @brief whether @p at, a place on the stack, belongs to the caller of the function: its arguments and their home
    ///        area. these do not move, whatever the code of the function looks like
    [[nodiscard]] inline bool is_of_caller( const binary::c_address at ) noexcept {
        return at >= emulation::c_emulator::k_home;
    }

    /// @brief the distances between the frame of the function in a known run and in another one, learned from the
    ///        addresses that both show
    /// @note a frame moves as a whole, with a few exceptions. stack memory of a variable size
    ///       (calling_input_t::m_taken) has its own distance, together with the arguments passed below it. the rest of
    ///       the frame begins at its end, so an address there may have either distance. every recursive call has a
    ///       frame with its own distance, and so does the home area of its arguments. such a memory may be in the frame
    ///       of any of them. what belongs to the caller of the function moves with the stack
    class c_moved_frame {
    public:
        c_moved_frame( ) = default;

        /// @param possible the distances a part of the frame can have moved by. empty if it can be any
        c_moved_frame(
            const std::optional< calling_input_t::taken_t >& memory,
            const std::uint64_t                              stack_moved,
            std::vector< std::uint64_t >                     possible )
            : m_memory{ memory },
              m_stack_moved{ stack_moved },
              m_possible{ std::move( possible ) } {}

        /// @brief the addresses that follow are from @p call of the known run, null for its end
        void look_at( const seen_run_t::call_t* const call ) noexcept { m_call = call; }

        /// @brief whether @p from in the known run can be @p to in the other one. the first address in a part of the
        ///        frame decides how far that part has moved
        [[nodiscard]] bool fits( std::uint64_t from, std::uint64_t to );

        /// @brief the distances that @p at may have moved by, empty if no address has shown one yet
        [[nodiscard]] std::vector< std::uint64_t > distances_of( binary::c_address at ) const;

        /// @brief whether @p address is in the frame of the function that runs. the part of its caller does not count:
        ///        its address does not lead a called function to the frame
        [[nodiscard]] bool is_its_own( std::uint64_t address ) const;

        /// @brief whether no called function can rely on word @p w, because none was given an address in that part of
        ///        the stack. next to memory of a variable size this includes the words around its end
        [[nodiscard]] bool is_unowned( const frame_word_t& w ) const;

        [[nodiscard]] const std::vector< std::uint64_t >& distances( ) const noexcept { return m_all; }

    private:
        /// @brief how far one frame has moved
        struct distances_t {
            std::vector< std::uint64_t >   m_seen{ }; ///< two at most, and only with memory of a variable size
            std::optional< std::uint64_t > m_taken{ };
            std::optional< std::uint64_t > m_rest{ };
        };

        /// @brief the distance of one part of a frame with memory of a variable size
        using part_t = std::optional< std::uint64_t > distances_t::*;

        /// @brief the part @p at belongs to. null if that is not clear, or if its frame has no such memory
        [[nodiscard]] part_t part_of( binary::c_address at ) const;

        /// @brief the frame of another function during the call, or the home area of its arguments
        struct inner_t {
            seen_run_t::call_t::frame_t m_of{ };
            bool                        m_is_home{ };

            [[nodiscard]] auto operator<=>( const inner_t& ) const = default;
        };

        [[nodiscard]] std::optional< inner_t > inner_with( binary::c_address at ) const;

        /// @brief the memory of a variable size, null if it is not in the same frame as @p at
        [[nodiscard]] const calling_input_t::taken_t* memory_with( const binary::c_address at ) const {
            return m_memory && inner_with( m_memory->m_below ) == inner_with( at ) ? &*m_memory : nullptr;
        }

        std::optional< calling_input_t::taken_t > m_memory{ };
        std::uint64_t                             m_stack_moved{ };
        std::vector< std::uint64_t >              m_possible{ };
        bool                                      m_gives_arguments{ }; ///< an address in the caller's part was seen

        /// by frame, null for the one of the function that runs
        std::map< std::optional< inner_t >, distances_t > m_frames{ };
        std::vector< std::uint64_t >                      m_all{ };
        const seen_run_t::call_t*                         m_call{ };
    };

} // namespace devmp::devirt::judge
