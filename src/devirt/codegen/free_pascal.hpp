#pragma once

namespace devmp::devirt::codegen {

    /// @brief the attribute of functions whose exceptions are handled by Free Pascal's handler
    inline constexpr const char* k_of_free_pascal{ "devmp-free-pascal" };

    /// @brief makes LLVM lay out such functions the way that handler needs. valid for everything compiled afterwards
    /// @note Free Pascal goes on right behind the block that catches, but LLVM may put that code anywhere. so each
    ///       piece is followed by jumps to all places it may go on at, in the order of the blocks
    void suit_free_pascal( );

} // namespace devmp::devirt::codegen
