#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/file.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/rebuild.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/recovery/paths/reach_code.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::judge {

    /// @brief how many instructions of the new code were reached by the runs it was compared on, and how many there
    ///        are. the others were never tested
    struct reach_t {
        std::size_t m_reached{ };
        std::size_t m_instructions{ };

        /// @brief rounded down
        [[nodiscard]] constexpr std::size_t percent( ) const noexcept {
            return m_instructions != 0 ? 100 * m_reached / m_instructions : 0;
        }
    };

    /// @brief the same with the numbers of those runs that reached something new
    struct reached_by_t {
        reach_t                    m_reach{ };
        std::vector< std::size_t > m_runs{ };
    };

    /// @brief the program with new code for the function at @ref m_rva
    struct placed_code_t {
        const emulation::c_program& m_program;
        binary::c_rva               m_rva{ };
        recovery::code_range_t      m_range{ };
    };

    /// @brief the program with the code of @p replacement put in, and nothing else changed
    [[nodiscard]] std::expected< emulation::c_program, std::string > program_with(
        const binary::pe::c_file& file, const emulation::c_program& image, const replacement_t& replacement );

    /// @brief describes @p program after rebuild put @p code_size bytes of code for the function at @p rva into it
    [[nodiscard]] placed_code_t placed( const emulation::c_program& program, binary::c_rva rva, std::size_t code_size );

    /// @brief the words of its frame that a function reads. a write of a called function to any other place has no
    ///        effect, except that it may destroy something the new code keeps there
    class c_frame_reads {
    public:
        c_frame_reads( ) = default;

        /// @param tree the function with the addresses of the protected one
        c_frame_reads( const symbolic::c_arena& arena, const model::c_effect_tree& tree );

        /// @brief learns where the frame of @p code is by comparing the pointers it passes with those in @p known, runs
        ///        of the protected function. false if that gave nothing new
        bool find_in( const placed_code_t& code, std::span< const known_run_t > known );

        /// @brief whether some of the @p size bytes at @p at in the frame of the protected function are read
        [[nodiscard]] bool contains( binary::c_address at, std::size_t size ) const noexcept;

        /// @brief how many of the @p size bytes at @p at, in the frame of the protected function, come before a stack
        ///        cookie: a word that is computed from the address of the frame, is no address itself, and is read
        ///        again. called functions never write there
        [[nodiscard]] std::size_t before_guard( binary::c_address at, std::size_t size ) const noexcept;

        /// @brief the same as contains for a place in the frame of the new code
        [[nodiscard]] bool contains_new( binary::c_address at, std::size_t size ) const noexcept;

    private:
        std::vector< std::pair< binary::c_address, binary::c_address > > m_ranges{ };
        std::vector< binary::c_address >                                 m_guards{ };

        /// distances from the frame of the new code to that of the protected function. several if there is stack memory
        /// of variable size
        std::set< std::uint64_t > m_moved{ };
    };

    /// @brief removes from @p input writes to the frame that no passed pointer leads to or that nothing reads. for
    ///        watch_without
    [[nodiscard]] bool drop_unread_writes( calling_input_t& input, const seen_run_t& seen, const c_frame_reads& reads );

    /// @brief shortens the writes of @p input that would reach a stack cookie (c_frame_reads::before_guard). for
    ///        watch_without
    [[nodiscard]] bool keep_guards( calling_input_t& input, const seen_run_t& seen, const c_frame_reads& reads );

    /// @brief looks for inputs that reach instructions of @p code that @p known does not reach, and runs the protected
    ///        function on them. runs that do not return, or that depend on anything besides the input, are left out
    /// @param like gives what is the same for all inputs: calls that do not come back, entries inside the VM, reserved
    ///        stack memory
    /// @param reads may learn more about the frame of the new code here, if no run of @p known passed a pointer into it
    [[nodiscard]] std::vector< known_run_t > runs_of_uncovered_code(
        const emulation::c_program&             image,
        emulation::c_emulator&                  explorer,
        emulation::c_emulator_pool&             oracles,
        const placed_code_t&                    code,
        std::span< const recovery::scenario_t > known,
        const calling_input_t&                  like,
        c_frame_reads                           reads,
        const left_over_shown_t&                shown,
        diagnostics::c_journal&                 log );

    /// @brief how much of @p code is reached on @p inputs. the first missing places go to @p log
    [[nodiscard]] reached_by_t reach_of(
        const placed_code_t& code, std::span< const recovery::scenario_t > inputs, diagnostics::c_journal& log );

} // namespace devmp::devirt::judge
