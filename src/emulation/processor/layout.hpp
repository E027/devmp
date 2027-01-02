#pragma once

#include <cstddef>
#include <cstdint>

#include "binary/address.hpp"

/// @brief fixed addresses of what an image does not bring with it, high in user space where no x64 image is based. the
///        run of a program's own loader and the calls made after it share them, because the second look for things
///        where the first left them
namespace devmp::emulation::layout {

    /// @note the low half is a number no program is likely to compute with, so an address cut to 32 bits can be
    ///       recognized
    inline constexpr binary::c_address k_stack_base{ 0x0000'7FF0'5AC9'0000 };
    inline constexpr std::uint64_t     k_stack_size{ 0x100000 };
    inline constexpr binary::c_address k_other_stack_base{ 0x0000'5A31'2800'0000 }; ///< with e_call_mode::elsewhere

    /// system DLLs. below the stubs, and so near that the rva of every export is positive and fits into 32 bits
    inline constexpr binary::c_address k_modules{ 0x0000'7FEF'C000'0000 };
    inline constexpr std::uint64_t     k_modules_size{ 0x4000'0000 };

    inline constexpr binary::c_address k_teb{ 0x0000'7FF0'1000'0000 };

    /// pointers to the thread variables of each image, then the variables
    inline constexpr binary::c_address k_thread_table{ 0x0000'7FF0'1800'0000 };
    inline constexpr std::uint32_t     k_max_thread_modules{ 0x200 };

    inline constexpr binary::c_address k_return{ 0x0000'7FF0'2000'0000 }; ///< a page of hlt, every call returns there
    inline constexpr binary::c_address k_handler_return{ k_return + 0x800 }; ///< where an exception handler returns to
    inline constexpr binary::c_address k_scratch{ 0x0000'7FF0'3000'0000 };   ///< buffers given to a call
    inline constexpr binary::c_address k_stubs{ 0x0000'7FF0'4000'0000 };     ///< imported functions are bound here
    inline constexpr std::uint64_t     k_stub_stride{ 0x10 };
    inline constexpr std::size_t       k_max_stubs{ 0x40000 };
    inline constexpr binary::c_address k_lent_functions{ 0x0000'7FF0'4100'0000 }; ///< those a run gets pointers to

    /// destructors, filters and handlers run for an exception return here
    inline constexpr binary::c_address k_step_done{ k_lent_functions + 0x800 };

    /// EXCEPTION_POINTERS for a filter, then the record of the exception
    inline constexpr binary::c_address k_exception{ k_lent_functions + 0x900 };

    /// calls of the image's own functions end here if these are not run
    inline constexpr binary::c_address k_own_function{ 0x0000'7FF0'4200'0000 };

    inline constexpr std::uint64_t     k_heap_handle{ 0x0000'7FF0'4F00'0000 };
    inline constexpr binary::c_address k_heap{ 0x0000'7FF0'5000'0000 };
    inline constexpr std::uint64_t     k_heap_size{ 0x4000000 };         ///< a loader allocates only a few buffers
    inline constexpr binary::c_address k_views{ 0x0000'7FF0'7000'0000 }; ///< files the program maps

} // namespace devmp::emulation::layout
