#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "emulation/answers.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief everything a run of a function gets from outside: arguments, memory, and the answers of what it calls
    struct scenario_t {
        std::vector< std::uint64_t >                m_arguments{ };
        emulation::c_emulator::low_xmms_t           m_xmms{ }; ///< the arguments in xmm registers
        std::vector< std::uint8_t >                 m_scratch{ };
        emulation::c_emulator::joined_pages_t       m_joined{ };    ///< of it: where an object is larger than a page
        std::map< binary::c_address, std::uint8_t > m_variables{ }; ///< bytes of the image that are others in this run
        std::vector< emulation::answer_t >          m_answers{ };   ///< of the functions it calls, in order
        std::optional< std::uint64_t >              m_rest{ };      ///< what those past them return; none: any number
        std::vector< std::size_t >                  m_seconds{ };   ///< emulation::c_emulator::set_seconds

        emulation::no_return_t m_no_return{ };
        std::size_t            m_last_call{ }; ///< counted from 1, does not come back this time; 0: none

        std::optional< emulation::throw_t > m_throws{ }; ///< an exception comes out of one of them

        /// what an instruction raises goes by the tables of the program too; else the run ends there
        bool m_follows_faults{ };

        /// fails though its memory is there: on an emulator that records
        std::optional< emulation::outside_access_t > m_fails{ };

        /// the inputs that point to memory, by their symbols, and where
        std::map< std::string, std::uint64_t > m_pointers{ };
        emulation::junk_t                      m_junk{ .m_seed = 1 }; ///< what registers hold that carry nothing

        /// where functions are called inside the VM, this one or others: such junk is there each time
        std::vector< emulation::inner_entry_t > m_inner_entries{ };
        std::vector< emulation::taken_frame_t > m_taken_frames{ }; ///< and there

        /// @brief forgets what is known of calls by their number. it is only right as long as the function takes the
        ///        same path
        void forget_numbered_calls( ) noexcept {
            m_seconds.clear( );
            m_no_return.m_call = 0;
        }
    };

    /// @brief a run that came to its end
    struct recorded_run_t {
        scenario_t                                       m_given{ };
        std::vector< model::effect_t >                   m_effects{ };
        std::vector< emulation::outside_call_t >         m_calls{ };
        std::unordered_map< std::string, std::uint64_t > m_values{ }; ///< of each symbol in this run
        std::vector< model::c_effect_tree::index_t >     m_nodes{ };

        /// @brief the run from one arrival at a place it comes back to, or its beginning, to the next
        struct piece_t {
            std::size_t                m_calls{ }; ///< made before it
            std::size_t                m_loads{ };
            std::vector< std::string > m_state{ }; ///< the symbols of the state it begins with, by part
        };

        std::vector< piece_t > m_pieces{ };

        /// words of the program's variables that are read by instructions the walk does not follow, so m_effects lacks
        /// them. filled only when sampling
        std::set< binary::c_address > m_unfollowed_reads{ };
    };

    /// @brief the number after @p prefix in @p name, which begins with it
    [[nodiscard]] std::optional< std::size_t > number_after( std::string_view name, std::string_view prefix );

    /// @brief which argument symbol @p name is
    [[nodiscard]] std::optional< std::size_t > argument_of( std::string_view name );

    /// @brief which xmm argument symbol @p name is
    [[nodiscard]] std::optional< std::size_t > xmm_argument_of( std::string_view name );

    /// @brief half @p m_half of what call @p m_call left in xmm0
    struct answer_half_t {
        std::size_t m_call{ };
        std::size_t m_half{ };
    };

    /// @brief which of them symbol @p name is
    [[nodiscard]] std::optional< answer_half_t > answer_of_xmm0( std::string_view name );

    /// @brief whether symbol @p name is one a run may be given another value for, and its width in bytes
    [[nodiscard]] std::optional< std::uint8_t > width_of_input( std::string_view name );

    /// @brief whether the @p size bytes at @p at are the image's and no run writes them
    [[nodiscard]] bool is_constant(
        const emulation::c_program& image, binary::c_address at, std::uint8_t size ) noexcept;

    /// @brief whether @p pointer is of a function lent to a run, rather than of memory
    [[nodiscard]] bool is_lent_code( std::uint64_t pointer );

    /// @brief @p given with @p value for input @p name of @p run, which had another one
    void place(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const std::string&          name,
        std::uint64_t               value,
        scenario_t&                 given );

    /// @brief @p run's input with other @p values. those the run had already are left alone
    [[nodiscard]] scenario_t with_values(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const symbolic::bindings_t& values );

    /// @brief which words of its own frame a function can rely on when it reads them back
    enum class e_kept_words : std::uint8_t {
        not_left_over, ///< all but those that came from a register nobody set: the next run has other ones
        all,
    };

    /// @brief makes @p run repeatable: whatever it read from its frame without having written it is from now on
    ///        written by the function called before that read. left alone, such a word depends on where the frame lies
    void fix_frame_reads(
        const symbolic::c_arena& arena, const emulation::c_program& image, recorded_run_t& run, e_kept_words kept );

    /// @brief @p given for @p image loaded @p distance further on: addresses in the image move with it
    /// @note m_inner_entries stay as they are: only the code shows what they become
    [[nodiscard]] scenario_t moved( scenario_t given, const emulation::c_program& image, std::uint64_t distance );

    /// @brief how the emulator recognises calls of the program's own functions. @p callees must outlive the result
    [[nodiscard]] emulation::c_emulator::own_calls_t own_calls_of( vmprotect::c_callees& callees );

    /// @brief runs the function at @p rva on @p given
    /// @param own the program's own functions, which are answered from @p given like imported ones
    /// @param scratch the memory lent to the run, as the run left it
    [[nodiscard]] emulation::c_emulator::partial_t run_with(
        emulation::c_emulator&                    emulator,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        const scenario_t&                         given,
        std::uint64_t                             max_steps,
        std::vector< std::uint8_t >&              scratch );

    [[nodiscard]] emulation::c_emulator::partial_t run_with(
        emulation::c_emulator&                    emulator,
        const emulation::c_emulator::own_calls_t& own,
        binary::c_rva                             rva,
        const scenario_t&                         given,
        std::uint64_t                             max_steps );

} // namespace devmp::devirt::recovery
