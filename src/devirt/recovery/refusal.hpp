#pragma once

#include <cstdint>
#include <expected>
#include <format>
#include <string>
#include <string_view>
#include <utility>

namespace devmp::devirt::recovery {

    /// @brief why there is no code for a function
    struct refusal_t {
        enum class e_kind : std::uint8_t {
            usual,

            /// it is no function to replace: a piece of the entry of the VM, or something that needs the program around
            /// it, like main
            not_callable,

            too_many_paths, ///< only for these inputs, others may lead through it sooner
        };

        std::string m_why{ };
        e_kind      m_kind{ };

        [[nodiscard]] bool is_callable( ) const noexcept { return m_kind != e_kind::not_callable; }
    };

    [[nodiscard]] inline std::unexpected< refusal_t > refused(
        std::string why, const refusal_t::e_kind kind = refusal_t::e_kind::usual ) {
        return std::unexpected( refusal_t{ std::move( why ), kind } );
    }

    [[nodiscard]] inline std::unexpected< refusal_t > not_callable( const std::string_view why ) {
        return refused( std::format( "not callable on its own: {}", why ), refusal_t::e_kind::not_callable );
    }

} // namespace devmp::devirt::recovery
