#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::recovery {

    /// @brief memory that the traces have used although it is no input of the model. the model only holds for the
    ///        values they found there. to get one for all values, explore again with these as inputs
    struct missing_inputs_t {
        /// @brief memory that was read before it was written, like bytes behind a pointer argument or a global
        ///        variable, sorted by address
        std::vector< model::memory_input_t > m_reads{ };

        /// function_model_t::m_unmodelled_writes as cells that do not overlap
        std::vector< model::memory_input_t > m_writes{ };
    };

    /// @brief adds to @p out.m_reads what @p run has read before writing it: behind a pointer argument, in the
    ///        arguments on the stack, and in writable data of the image
    /// @param named the inputs so far. if they cover a read only in part, the other bytes are added one by one
    /// @param page how many bytes there are behind a pointer argument
    void note_reads(
        missing_inputs_t&                 out,
        const emulation::c_program&       image,
        const emulation::call_result_t&   run,
        std::span< const binary::cell_t > named,
        std::size_t                       page );

    /// @brief notes in @p fm which cells of @p named @p run has written. writes to other memory are side effects that
    ///        the model does not have, they go to @p fm and to @p out.m_writes
    /// @return the new bytes among these, as they are in @p fm
    std::span< const binary::c_address > note_writes(
        missing_inputs_t&                 out,
        model::function_model_t&          fm,
        const emulation::c_program&       image,
        const emulation::call_result_t&   run,
        std::span< const binary::cell_t > named );

    /// @brief whether @p run writes to the first @p page bytes of the scratch, outside of @p named
    [[nodiscard]] bool writes_page(
        const emulation::call_result_t& run, std::span< const binary::cell_t > named, std::size_t page );

} // namespace devmp::devirt::recovery
