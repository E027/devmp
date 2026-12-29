#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "devirt/replay/walk.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    struct options_t {
        /// registers that begin as symbols, by name. any other one begins with its value in the call
        std::vector< std::string > m_symbolic_registers{ };

        /// expressions in memory at the beginning
        const std::unordered_map< binary::c_address, symbolic::id_t >* m_symbolic_memory{ };

        /// compare every step with the call. m_memory_bind needs the symbols of m_symbolic_memory then
        bool                                             m_verify{ };
        std::unordered_map< std::string, std::uint64_t > m_memory_bind{ };

        std::optional< std::size_t > m_count{ }; ///< number of steps to replay, all of them without it

        /// the step to begin with, and with its registers
        std::size_t m_first{ };

        /// registers that begin with an expression instead, like the state of a loop
        std::array< symbolic::id_t, 16 > m_initial_gpr{ };

        /// the same for the halves of xmm registers (2 * register + half), unknown without one
        std::array< symbolic::id_t, 32 > m_initial_xmm{ };

        std::vector< region_t > m_regions{ };

        /// first_reads( call ), for a caller that replays the same call many times
        const arch::x64::snapshot_t* m_first_reads{ };

        c_effects* m_effects{ }; ///< see pinned_seed_t::m_effects

        /// see pinned_seed_t::m_consumption
        consumption_t* m_consumption{ };
    };

    struct result_t {
        pinned_result_t               m_result{ };
        std::vector< symbolic::id_t > m_path{ };        ///< conditions for which the call went this way
        std::vector< std::size_t >    m_path_steps{ };  ///< the step of each
        std::size_t                   m_steps_total{ }; ///< steps that should have been replayed

        /// @brief all zero without options_t::m_verify
        [[nodiscard]] const verification_t& verification( ) const noexcept { return m_result.m_verification; }

        /// @brief whether all steps were replayed, and no difference to the call was found
        [[nodiscard]] bool faithful( ) const noexcept { return is_whole( ) && verification( ).clean( ); }

        /// @brief the same, but atomics and x87 instructions are allowed
        [[nodiscard]] bool faithful_as_sample( ) const noexcept {
            return is_whole( ) && verification( ).clean_as_sample( );
        }

        /// @brief says why the replay is not faithful
        [[nodiscard]] std::string mismatch( ) const;

    private:
        [[nodiscard]] bool is_whole( ) const noexcept {
            return m_result.m_complete && m_result.m_steps == m_steps_total;
        }
    };

    /// @brief executes the steps of @p call again with symbols for some of its inputs
    [[nodiscard]] result_t run(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& call,
        const options_t&                options );

    /// @brief a global variable a call read before writing it: an input of the function, like an argument
    struct data_input_t {
        binary::c_address m_address{ };
        std::uint8_t      m_size{ };
        std::uint64_t     m_value{ }; ///< what the call read
        std::string       m_name{ };  ///< "g_<rva>"
    };

    /// @brief the reads of @p call that @p belongs accepts, of bytes the call had not written before. where a read
    ///        overlaps an earlier read or a write only in part, each remaining byte becomes an input of its own
    [[nodiscard]] std::vector< data_input_t > inputs_read(
        const emulation::call_result_t&                            call,
        const std::function< bool( const emulation::access_t& ) >& belongs,
        const std::function< std::string( binary::c_address ) >&   name_of );

    /// @brief the reads of writable globals in @p call, made before the call itself wrote there, and of those header
    ///        fields that the rebuilt file changes
    /// @note a global may have another value at the next call, so its recorded value is no constant. put in as symbols
    ///       these make the globals inputs of the function
    [[nodiscard]] std::vector< data_input_t > data_inputs(
        const emulation::c_program& image, const emulation::call_result_t& call );

} // namespace devmp::devirt::replay
