#include "compile.hpp"

#include <format>
#include <llvm/ADT/SmallVector.h>
#include <llvm/IR/DiagnosticInfo.h>
#include <llvm/IR/DiagnosticPrinter.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/IR/Module.h>
#include <llvm/Linker/Linker.h>
#include <llvm/Support/CodeGen.h>
#include <llvm/Support/raw_ostream.h>
#include <llvm/Target/TargetMachine.h>
#include <string>
#include <utility>
#include <vector>

#include "devirt/codegen/code.hpp"
#include "devirt/codegen/free_pascal.hpp"
#include "devirt/codegen/handler_entries.hpp"
#include "symbolic/llvm/pipeline.hpp"

namespace devmp::devirt::codegen {

    std::expected< symbolic::llvm::c_module, std::string > link(
        symbolic::llvm::c_module into, const symbolic::llvm::c_module& other ) {
        // a module moves between contexts as text
        auto moved{ symbolic::llvm::parse( other.text( ), into.context( ) ) };

        if ( !moved )
            return std::unexpected( moved.error( ) );

        std::vector< std::string > defined{ };
        std::vector< std::string > changing{ };

        for ( const auto& f : **moved )
            if ( !f.isDeclaration( ) && f.hasExternalLinkage( ) )
                defined.push_back( f.getName( ).str( ) );

        for ( const auto* const m : { &std::as_const( into ).get( ), &std::as_const( **moved ) } )
            for ( const auto& g : m->globals( ) )
                if ( g.isDeclaration( ) && !g.isConstant( ) )
                    changing.push_back( g.getName( ).str( ) );

        if ( llvm::Linker::linkModules( into.get( ), std::move( *moved ) ) )
            return std::unexpected( "the modules do not link" );

        for ( const auto& name : defined )
            into.get( ).getFunction( name )->setLinkage( llvm::GlobalValue::InternalLinkage );

        // memory that one module writes is constant for neither of them
        for ( const auto& name : changing )
            into.get( ).getNamedGlobal( name )->setConstant( false );

        return into;
    }

    namespace {

        /// @brief stores the first error of LLVM in @p error, a std::string
        /// @note without a handler LLVM ends the process on an error
        void keep_error( const llvm::DiagnosticInfo* const diagnostic, void* const error ) {
            auto& kept{ *static_cast< std::string* >( error ) };

            if ( diagnostic->getSeverity( ) != llvm::DS_Error || !kept.empty( ) )
                return;

            llvm::raw_string_ostream          text{ kept };
            llvm::DiagnosticPrinterRawOStream printer{ text };

            diagnostic->print( printer );
        }

    } // namespace

    std::expected< std::vector< std::uint8_t >, std::string > compile( symbolic::llvm::c_module module ) {
        std::string error{ };

        module.context( ).setDiagnosticHandlerCallBack( keep_error, &error );

        const auto machine{ symbolic::llvm::make_machine( ) };

        if ( !machine )
            return std::unexpected( machine.error( ) );

        if ( const auto done{ symbolic::llvm::run_passes( module.get( ), "O2", **machine ) }; !done )
            return std::unexpected( done.error( ) );

        if ( const auto name{ unset_in( module.get( ) ) } )
            return std::unexpected( std::format( "it reads {}, which has no value", *name ) );

        settle_passed( module.get( ) );

        trash_registers_at_handlers( );
        suit_free_pascal( );

        llvm::SmallVector< char, 0 > object{ };
        llvm::raw_svector_ostream    out{ object };
        llvm::legacy::PassManager    emit{ };

        if ( ( *machine )->addPassesToEmitFile( emit, out, nullptr, llvm::CodeGenFileType::ObjectFile ) )
            return std::unexpected( "LLVM writes no x64 object files" );

        emit.run( module.get( ) );

        if ( !error.empty( ) )
            return std::unexpected( "LLVM does not compile it: " + error );

        return std::vector< std::uint8_t >( object.begin( ), object.end( ) );
    }

    std::expected< std::vector< std::uint8_t >, std::string > compile( const std::string_view ir ) {
        auto unit{ symbolic::llvm::c_module::parse( ir ) };

        if ( !unit )
            return std::unexpected( unit.error( ) );

        return compile( std::move( *unit ) );
    }

} // namespace devmp::devirt::codegen
