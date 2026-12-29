#pragma once

#include <expected>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Target/TargetMachine.h>
#include <memory>
#include <string>
#include <string_view>

namespace devmp::symbolic::llvm {

    /// @brief x64 windows, the target of all code here. a new one for each module, since it keeps state of the one it
    ///        works on
    [[nodiscard]] std::expected< std::unique_ptr< ::llvm::TargetMachine >, std::string > make_machine( );

    /// @brief runs llvm's usual passes of @p level, "O0" or "O2", over @p module, but does not vectorize or unroll
    ///        loops. the module gets the triple and the data layout of @p machine
    /// @return an error if the module is broken
    [[nodiscard]] std::expected< void, std::string > run_passes(
        ::llvm::Module& module, std::string_view level, ::llvm::TargetMachine& machine );

    /// @brief the module written as text in @p ir. @p context has to outlive it
    [[nodiscard]] std::expected< std::unique_ptr< ::llvm::Module >, std::string > parse(
        std::string_view ir, ::llvm::LLVMContext& context );

} // namespace devmp::symbolic::llvm
