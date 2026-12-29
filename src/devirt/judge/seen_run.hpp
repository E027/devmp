#pragma once

#include <algorithm>
#include <array>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <string>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/trap.hpp"
#include "binary/address.hpp"
#include "devirt/recovery/paths/explore_calls.hpp"
#include "emulation/answers.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::judge {

    /// @brief a word of the frame that a called function may read
    struct frame_word_t {
        binary::c_address m_at{ };
        std::uint8_t      m_size{ };
        std::uint64_t     m_left_over{ }; ///< a mask of the bytes that are leftovers according to the analysis
        bool              m_fixed{ };     ///< the word is the same for every input

        /// the number of calls made before this memory was released or taken anew. none if it lasts as long as the
        /// function
        std::optional< std::size_t > m_lasts_until{ };

        /// @brief whether the word still exists at call number @p c
        [[nodiscard]] bool is_there_at( const std::size_t c ) const noexcept {
            return !m_lasts_until || c < *m_lasts_until;
        }
    };

    /// @brief an input together with the parts of the stack to compare on it
    struct calling_input_t {
        recovery::scenario_t m_given{ };

        /// @brief for one call the size of each argument in bytes, and the words of the frame written since the call
        ///        before
        struct call_t {
            std::vector< std::uint8_t > m_arguments{ };
            std::vector< frame_word_t > m_written{ };
        };

        /// the last entry may stand for the failing access (scenario_t::m_fails), with what was written before it
        std::vector< call_t > m_calls{ };

        /// the number of the run it was made from, none if it was made up
        std::optional< std::size_t > m_of{ };

        /// @brief the words of the frame written before call @p c, as far as m_calls reaches.
        ///        seen_run_t::call_t::m_frame has the values in the same order
        [[nodiscard]] auto written_before( const std::size_t c ) const {
            return m_calls | std::views::take( c + 1 ) | std::views::transform( &call_t::m_written ) | std::views::join;
        }

        /// @brief stack memory of a size that depends on a value (effect_t::e_kind::reserve). in the new code it does
        ///        not lie next to the rest of the frame
        struct taken_t {
            binary::c_address m_below{ };

            /// bytes for the arguments of later calls, the largest number, home area included
            std::uint64_t m_passed{ };
        };

        std::optional< taken_t > m_taken{ };

        std::uint64_t m_max_steps{ 50'000'000 }; ///< for the protected function. the new code needs fewer
    };

    /// @brief a value and a mask of the bits that do not depend on leftovers
    struct seen_value_t {
        std::uint64_t m_value{ };
        std::uint64_t m_known{ ~std::uint64_t{ } };

        [[nodiscard]] bool operator==( const seen_value_t& ) const = default;
    };

    /// @brief a mask of the whole bytes in which @p a and @p b differ
    [[nodiscard]] constexpr std::uint64_t differing_bytes( const std::uint64_t a, const std::uint64_t b ) noexcept {
        std::uint64_t out{ };

        for ( unsigned i{ }; i < arch::k_word; ++i )
            if ( const auto byte{ std::uint64_t{ 0xFF } << ( 8U * i ) }; ( ( a ^ b ) & byte ) != 0 )
                out |= byte;

        return out;
    }

    using seen_memory_t = std::vector< std::pair< binary::c_address, seen_value_t > >; ///< aligned words by address

    /// @brief everything a run showed that is worth comparing
    struct seen_run_t {
        struct call_t {
            binary::c_address           m_at{ }; ///< address of the called function
            binary::c_address           m_returns_to{ };
            std::string                 m_import{ };
            binary::c_address           m_rsp{ };
            std::vector< seen_value_t > m_arguments{ };
            std::vector< seen_value_t > m_xmms{ }; ///< the lower halves, then the upper ones: known where they are used
            bool                        m_gives_second{ }; ///< emulation::outside_call_t::m_second is there
            seen_memory_t               m_memory{ };       ///< the words of memory changed so far

            /// the stack from the return address of the call up to the arguments of the function itself
            std::vector< std::uint8_t > m_stack{ };
            std::vector< seen_value_t > m_frame{ }; ///< the values for calling_input_t::written_before

            /// the return addresses of the recursive calls around it, innermost first
            std::vector< binary::c_address > m_open{ };

            /// where the functions around it go on, innermost first. the last one is the function that runs. empty if
            /// unknown
            std::vector< binary::c_address > m_callers{ };

            /// @brief the frame of another function that is on the stack during the call
            struct frame_t {
                binary::c_address m_end{ };        ///< where the return address of its function is
                binary::c_address m_returns_to{ }; ///< the return address, null if unknown

                [[nodiscard]] auto operator<=>( const frame_t& ) const = default;
            };

            std::vector< frame_t > m_frames{ }; ///< innermost first

            /// words in which these functions saved a register of their caller
            std::vector< binary::c_address > m_saved{ };

            /// set if a cleanup step of an exception made the call: emulation::outside_call_t::m_thrown_at
            std::optional< binary::c_address > m_thrown_at{ };

            /// @brief where the part of the frame begins that a call leaves alone: at the stack arguments of this call,
            ///        or of the one that threw. the home area below belongs to the called function, and its contents
            ///        mean nothing
            [[nodiscard]] binary::c_address frame_begin( ) const {
                return m_thrown_at.value_or( m_rsp ) + arch::k_win64.stack_begin( );
            }

            /// @brief the frame that contains @p at, home area included. none if it belongs to the function that runs
            [[nodiscard]] std::optional< frame_t > frame_with( const binary::c_address at ) const {
                const auto above{ std::ranges::find_if( m_frames, [ at ]( const frame_t& f ) {
                    return at < f.m_end + arch::k_win64.stack_begin( );
                } ) };

                return above != m_frames.end( ) ? std::optional{ *above } : std::nullopt;
            }

            [[nodiscard]] bool operator==( const call_t& ) const = default;
        };

        std::string  m_error{ };                   ///< empty if the function returned or ended the program
        arch::e_trap m_trap{ arch::e_trap::none }; ///< how it ended the program. m_rax is the reason it gave
        bool         m_handled{ };                 ///< emulation::call_result_t::m_handled
        std::vector< binary::c_rva >  m_asked{ };  ///< the same, m_asked
        std::vector< call_t >         m_calls{ };
        seen_memory_t                 m_memory{ };
        seen_value_t                  m_rax{ };
        seen_value_t                  m_second{ .m_known = 0 }; ///< the second result, if the function has one
        std::array< seen_value_t, 2 > m_xmm0{ };                ///< low half first
        arch::c_register_set          m_kept{ };
        arch::c_register_set          m_left{ }; ///< of xmm1 to xmm3, those that the function has filled itself
        emulation::disturbed_t        m_disturbed{ };
        std::uint64_t                 m_stack_moved{ }; ///< emulation::c_emulator::stack_moved

        /// @brief the pointer that led a called function to @p place. null if there was none, or if this run has no
        ///        such argument
        [[nodiscard]] const seen_value_t* pointer_to( const emulation::place_t& place ) const {
            const auto& given{ place.m_given };

            return given
                        && given->m_call < m_calls.size( )
                        && given->m_argument < m_calls[ given->m_call ].m_arguments.size( )
                     ? &m_calls[ given->m_call ].m_arguments[ given->m_argument ]
                     : nullptr;
        }

        /// the path seems to depend on a number that the VM left on its stack. if the new code depends on such a number
        /// as well, the two cannot be compared
        bool m_by_left_over{ };

        /// what it does depends on something in an xmm register that the convention passes nothing in, like the upper
        /// half of an argument, or xmm1 behind a call. so it has another convention, or a function it calls has
        bool m_by_vector{ };
    };

    /// @brief calls @p visit with every value of @p run that a comparison looks at
    void for_each_value( seen_run_t& run, const std::invocable< seen_value_t& > auto& visit ) {
        for ( auto& call : run.m_calls ) {
            std::ranges::for_each( call.m_arguments, visit );
            std::ranges::for_each( call.m_xmms, visit );
            std::ranges::for_each( call.m_memory | std::views::values, visit );
            std::ranges::for_each( call.m_frame, visit );
        }

        std::ranges::for_each( run.m_memory | std::views::values, visit );
        std::ranges::for_each( run.m_xmm0, visit );
        visit( run.m_rax );
        visit( run.m_second );
    }

    /// @brief whether both runs call the same functions and end in the same way
    [[nodiscard]] bool goes_alike( const seen_run_t& one, const seen_run_t& other );

    /// @brief an input that the protected function returned on, and what it did there
    struct known_run_t {
        calling_input_t m_input{ };
        seen_run_t      m_seen{ };
    };

} // namespace devmp::devirt::judge
