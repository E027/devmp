#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

namespace devmp::binary::windows {

    /// @brief EXCEPTION_NONCONTINUABLE
    inline constexpr std::uint32_t k_noncontinuable{ 1 };

    /// @brief CONTEXT
    struct context_t {
        std::array< std::uint64_t, 6 >                   m_homes{ };         ///< 0x00, of the parameters
        std::uint32_t                                    m_flags{ };         ///< 0x30, which parts are there
        std::uint32_t                                    m_mxcsr{ };         ///< 0x34
        std::uint16_t                                    m_cs{ };            ///< 0x38
        std::uint16_t                                    m_ds{ };            ///< 0x3A
        std::uint16_t                                    m_es{ };            ///< 0x3C
        std::uint16_t                                    m_fs{ };            ///< 0x3E
        std::uint16_t                                    m_gs{ };            ///< 0x40
        std::uint16_t                                    m_ss{ };            ///< 0x42
        std::uint32_t                                    m_eflags{ };        ///< 0x44
        std::array< std::uint64_t, 6 >                   m_debug{ };         ///< 0x48, dr0..3, dr6, dr7
        std::array< std::uint64_t, 16 >                  m_gpr{ };           ///< 0x78, in encoding order
        std::uint64_t                                    m_rip{ };           ///< 0xF8
        std::uint16_t                                    m_float_control{ }; ///< 0x100, here the FXSAVE area starts
        std::array< std::uint16_t, 11 >                  m_float_state{ };   ///< 0x102
        std::uint32_t                                    m_float_mxcsr{ };   ///< 0x118
        std::uint32_t                                    m_mxcsr_mask{ };    ///< 0x11C
        std::array< std::uint64_t, 16 >                  m_x87{ };           ///< 0x120
        std::array< std::array< std::uint64_t, 2 >, 16 > m_xmm{ };           ///< 0x1A0
        std::array< std::uint64_t, 12 >                  m_float_rest{ };    ///< 0x2A0
        std::array< std::uint64_t, 58 >                  m_vector{ };        ///< 0x300, then the last branch
    };

    static_assert( sizeof( context_t ) == 0x4D0 );
    static_assert( offsetof( context_t, m_eflags ) == 0x44 );
    static_assert( offsetof( context_t, m_gpr ) == 0x78 );
    static_assert( offsetof( context_t, m_rip ) == 0xF8 );
    static_assert( offsetof( context_t, m_float_mxcsr ) == 0x118 );
    static_assert( offsetof( context_t, m_xmm ) == 0x1A0 );
    static_assert( offsetof( context_t, m_vector ) == 0x300 );

    /// @brief EXCEPTION_RECORD
    struct exception_record_t {
        std::uint32_t                   m_code{ };      ///< 0x00
        std::uint32_t                   m_flags{ };     ///< 0x04
        std::uint64_t                   m_next{ };      ///< 0x08
        std::uint64_t                   m_address{ };   ///< 0x10
        std::uint64_t                   m_count{ };     ///< 0x18, of the parameters
        std::array< std::uint64_t, 15 > m_parameter{ }; ///< 0x20
    };

    static_assert( sizeof( exception_record_t ) == 0x98 );

    /// @brief DISPATCHER_CONTEXT
    struct dispatcher_context_t {
        std::uint64_t m_control_pc{ };   ///< 0x00
        std::uint64_t m_image_base{ };   ///< 0x08
        std::uint64_t m_function{ };     ///< 0x10, its RUNTIME_FUNCTION
        std::uint64_t m_frame{ };        ///< 0x18
        std::uint64_t m_target{ };       ///< 0x20, where an unwind ends
        std::uint64_t m_context{ };      ///< 0x28
        std::uint64_t m_handler{ };      ///< 0x30
        std::uint64_t m_handler_data{ }; ///< 0x38
        std::uint64_t m_history{ };      ///< 0x40
        std::uint64_t m_scope{ };        ///< 0x48
    };

    static_assert( sizeof( dispatcher_context_t ) == 0x50 );

} // namespace devmp::binary::windows
