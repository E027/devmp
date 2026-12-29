#pragma once

#include <cstdint>
#include <vector>

#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    /// @brief a range of memory [m_begin, m_end) with one buffer of inputs. a pointer into it that depends on the
    ///        inputs is not fixed to the address of the run: the access reads or writes every cell it may reach
    struct region_t {
        binary::c_address m_begin{ };
        binary::c_address m_end{ };

        /// the buffer ends at m_end. what is read behind it has no value, and no path goes there
        bool m_whole{ };
    };

    /// @brief the regions that @p cells make up. cells that touch or overlap are in the same one
    [[nodiscard]] std::vector< region_t > regions_of( std::vector< binary::cell_t > cells );

    /// @brief sets the memory that a load node is evaluated through: the read-only data of the image, and @p page at @p
    ///        page_at if given. that is memory the call sets up and the function only reads, like the page a pointer
    ///        argument points to
    /// @note a read through a symbolic pointer into this memory becomes a load, so the pointer does not have to be
    ///       fixed to one address
    void set_constant_memory(
        symbolic::c_arena&          arena,
        const emulation::c_program& image,
        binary::c_address           page_at = { },
        std::vector< std::uint8_t > page    = { } );

    /// @brief every byte that @p call has read, as it was at the first read
    [[nodiscard]] arch::x64::snapshot_t first_reads( const emulation::call_result_t& call );

} // namespace devmp::devirt::replay
