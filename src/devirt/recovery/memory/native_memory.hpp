#pragma once

#include <expected>
#include <optional>
#include <span>
#include <string>

#include "binary/address.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/native_function.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    /// @brief a pointer, and the address of the emulator that it had when the function was explored
    struct pointer_argument_t {
        std::string                        m_register{ };
        binary::c_address                  m_address{ };
        std::optional< binary::c_address > m_cell{ }; ///< where the pointer lies, if it is no argument itself
    };

    /// @brief writes a model over the cells of a buffer as code that reads and writes memory
    /// @note a model knows no more of a buffer than the few hundred words that were its inputs. a read through a
    ///       pointer is a choice between them, and a store shows in every one. here both are one access at the pointer
    ///       again, so the code works on a buffer of any length and at any address
    /// @param from of @p fm, which has to be as it was built. simplified, the choices are not recognized any more
    /// @param pointers if one of them lies in memory, the function must not write any memory: the pointer is read again
    ///        wherever it is followed
    /// @param to gets the expressions of the code
    /// @return an error if the model has no such form
    [[nodiscard]] std::expected< model::native_function_t, std::string > to_native(
        const symbolic::c_arena&              from,
        const model::function_model_t&        fm,
        std::span< const pointer_argument_t > pointers,
        symbolic::c_arena&                    to );

} // namespace devmp::devirt::recovery
