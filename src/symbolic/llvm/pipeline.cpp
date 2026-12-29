#include "pipeline.hpp"

#include <array>
#include <format>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Verifier.h>
#include <llvm/IRReader/IRReader.h>
#include <llvm/MC/TargetRegistry.h>
#include <llvm/Passes/PassBuilder.h>
#include <llvm/Support/CodeGen.h>
#include <llvm/Support/CommandLine.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/TargetSelect.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Target/TargetMachine.h>
#include <llvm/Target/TargetOptions.h>
#include <llvm/TargetParser/Triple.h>
#include <memory>
#include <utility>

namespace devmp::symbolic::llvm {

    namespace lib = ::llvm;

    namespace {

        /// @brief switches off the pass that turns `mov r8b, [r8 + n]` into `movzx r8d, byte ptr [r8 + n]`
        /// @note with the address in the same register it does not notice that the rest of that register is still
        ///       needed
        [[nodiscard]] bool keep_byte_loads( ) {
            static constexpr std::array k_arguments{ "devmp", "-fixup-byte-word-insts=0" };

            return lib::cl::ParseCommandLineOptions(
                static_cast< int >( k_arguments.size( ) ), k_arguments.data( ), "", &lib::nulls( ) );
        }

    } // namespace

    std::expected< std::unique_ptr< lib::TargetMachine >, std::string > make_machine( ) {
        static const auto ready{ [] {
            LLVMInitializeX86TargetInfo( );
            LLVMInitializeX86Target( );
            LLVMInitializeX86TargetMC( );
            LLVMInitializeX86AsmPrinter( );
            LLVMInitializeX86AsmParser( );

            return keep_byte_loads( );
        }( ) };

        if ( !ready )
            return std::unexpected( "LLVM does not know the option for byte loads" );

        const lib::Triple triple{ "x86_64-pc-windows-msvc" };
        std::string       error{ };

        const auto* const x64{ lib::TargetRegistry::lookupTarget( triple, error ) };

        if ( x64 == nullptr )
            return std::unexpected( std::format( "LLVM has no x64 target: {}", error ) );

        std::unique_ptr< lib::TargetMachine > machine{
            x64->createTargetMachine( triple, "x86-64", "", { }, lib::Reloc::PIC_ ) };

        if ( machine == nullptr )
            return std::unexpected( "LLVM makes no x64 machine" );

        return machine;
    }

    std::expected< void, std::string > run_passes(
        lib::Module& module, const std::string_view level, lib::TargetMachine& machine ) {
        std::string             why{ };
        lib::raw_string_ostream say{ why };

        if ( lib::verifyModule( module, &say ) )
            return std::unexpected( std::format( "LLVM refuses the module: {}", why ) );

        module.setTargetTriple( machine.getTargetTriple( ) );
        module.setDataLayout( machine.createDataLayout( ) );

        lib::PipelineTuningOptions tuning{ };

        tuning.LoopVectorization = false;
        tuning.SLPVectorization  = false;
        tuning.LoopUnrolling     = false;

        lib::PassBuilder             passes{ &machine, tuning };
        lib::LoopAnalysisManager     loops{ };
        lib::FunctionAnalysisManager functions{ };
        lib::CGSCCAnalysisManager    calls{ };
        lib::ModuleAnalysisManager   modules{ };

        passes.registerModuleAnalyses( modules );
        passes.registerCGSCCAnalyses( calls );
        passes.registerFunctionAnalyses( functions );
        passes.registerLoopAnalyses( loops );
        passes.crossRegisterProxies( loops, functions, calls, modules );

        lib::ModulePassManager pipeline{ };

        if ( auto failed{ passes.parsePassPipeline( pipeline, std::format( "default<{}>", level ) ) } )
            return std::unexpected(
                std::format( "LLVM has no such passes: {}", lib::toString( std::move( failed ) ) ) );

        pipeline.run( module, modules );

        return { };
    }

    std::expected< std::unique_ptr< lib::Module >, std::string > parse(
        const std::string_view ir, lib::LLVMContext& context ) {
        lib::SMDiagnostic where{ };
        auto              unit{ lib::parseIR( lib::MemoryBufferRef{ lib::StringRef{ ir }, "devmp" }, where, context ) };

        if ( unit == nullptr ) {
            std::string             why{ };
            lib::raw_string_ostream say{ why };

            where.print( "devmp", say, false );

            return std::unexpected( std::format( "LLVM does not read the module: {}", why ) );
        }

        return unit;
    }

} // namespace devmp::symbolic::llvm
