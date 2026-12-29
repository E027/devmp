#pragma once

#include <cstddef>
#include <functional>
#include <set>
#include <span>
#include <unordered_set>
#include <vector>

#include "binary/address.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::recovery {

    /// @brief a piece of code, from its first byte to past its last
    struct code_range_t {
        binary::c_address m_begin{ };
        binary::c_address m_end{ };

        [[nodiscard]] constexpr bool contains( const binary::c_address at ) const noexcept {
            return at >= m_begin && at < m_end;
        }
    };

    /// @brief which instructions of a piece of code were executed by any run
    class c_reached_code {
    public:
        /// @brief nothing of @p range is reached yet. filler (nop, int3, ud2) does not count
        c_reached_code( const emulation::c_program& image, const code_range_t& range );

        /// @brief adds the instructions of @p run and returns how many of them are new
        std::size_t add( const emulation::call_result_t& run );

        [[nodiscard]] bool contains( const binary::c_address at ) const { return m_reached.contains( at ); }

        [[nodiscard]] std::size_t reached( ) const noexcept { return m_reached.size( ); }

        [[nodiscard]] std::size_t count( ) const noexcept { return m_all.size( ); }

        [[nodiscard]] bool is_whole( ) const noexcept { return reached( ) == count( ); }

        /// @brief where the parts begin that no run reached, in order
        [[nodiscard]] std::vector< binary::c_address > missing( ) const;

    private:
        std::set< binary::c_address >           m_all{ };
        std::unordered_set< binary::c_address > m_reached{ };
    };

    /// @brief whether a called function may write to these bytes of the caller's frame. the rest of the frame is
    ///        changed by the code itself only
    using may_write_t = std::function< bool( binary::c_address at, std::size_t size ) >;

    /// @brief inputs that together reach as much as possible of the native function at @p rva, whose code is @p range.
    ///        each reaches something that neither @p known nor the results before it do
    /// @param emulator has to be able to record
    [[nodiscard]] std::vector< scenario_t > inputs_reaching(
        const emulation::c_program&   image,
        emulation::c_emulator&        emulator,
        binary::c_rva                 rva,
        const code_range_t&           range,
        std::span< const scenario_t > known,
        const may_write_t&            may_write,
        diagnostics::c_journal&       log );

} // namespace devmp::devirt::recovery
