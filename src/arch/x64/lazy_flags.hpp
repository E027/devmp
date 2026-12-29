#pragma once

#include <cstdint>

#include "symbolic/expr/expr.hpp"

namespace devmp::arch::x64 {

    /// @brief arithmetic flags, computed only when somebody reads them. an instruction leaves its result (enough for
    ///        ZF, SF and PF) and its own CF and OF, which cannot be derived later. after popfq there is no result, so
    ///        all bits are explicit
    /// @note when m_known is set, m_cf and m_of are too, and so is either m_res or all of m_zf, m_sf and m_pf. flag
    ///       expressions are 0 or 1, AF may be missing
    struct flags_t {
        bool           m_known{ };
        symbolic::id_t m_res{ }; ///< the result the flags describe, k_none after popfq
        symbolic::id_t m_cf{ };
        symbolic::id_t m_of{ };
        symbolic::id_t m_zf{ };    ///< k_none: derive it from m_res
        symbolic::id_t m_sf{ };    ///< k_none: derive it from m_res
        symbolic::id_t m_pf{ };    ///< k_none: derive it from m_res
        std::uint8_t   m_width{ }; ///< of the operation, in bytes
        symbolic::id_t m_af{ };    ///< k_none: derive it from m_res and the operands
        symbolic::id_t m_left{ };  ///< operands of an add or sub, needed for AF only
        symbolic::id_t m_right{ };

        [[nodiscard]] bool operator==( const flags_t& ) const noexcept = default;
    };

} // namespace devmp::arch::x64
