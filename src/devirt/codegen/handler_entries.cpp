#include "handler_entries.hpp"

#include <llvm/CodeGen/MachineBasicBlock.h>
#include <llvm/CodeGen/MachineFunction.h>
#include <llvm/CodeGen/MachineFunctionPass.h>
#include <llvm/CodeGen/Passes.h>
#include <llvm/CodeGen/TargetPassConfig.h>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/EHPersonalities.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/Pass.h>
#include <llvm/Support/Casting.h>
#include <llvm/Target/RegisterTargetPassConfigCallback.h>
#include <llvm/Target/TargetMachine.h>

namespace devmp::devirt::codegen {

    namespace {

        [[nodiscard]] bool goes_on_in_function( const llvm::MachineBasicBlock& block ) {
            const auto* const from{ block.getBasicBlock( ) };

            return block.isEHPad( ) && from != nullptr && llvm::isa< llvm::CatchPadInst >( *from->getFirstNonPHIIt( ) );
        }

        char g_handler_entries{ }; ///< its address is what LLVM knows the pass by

        /// @brief marks what is come to by a `__except` as the entry of a function of its own, or takes the mark away
        /// @note the allocator takes no register to live into such a block. what writes the frame would give the block
        ///       one of its own, so the mark is there for the allocator only
        class c_handler_entries final : public llvm::MachineFunctionPass {
        public:
            explicit c_handler_entries( const bool marked )
                : MachineFunctionPass{ g_handler_entries },
                  m_marked{ marked } {}

            [[nodiscard]] llvm::StringRef getPassName( ) const override { return "registers at a __except"; }

        protected:
            void getAnalysisUsage( llvm::AnalysisUsage& usage ) const override {
                usage.setPreservesAll( );

                MachineFunctionPass::getAnalysisUsage( usage );
            }

            bool runOnMachineFunction( llvm::MachineFunction& f ) override {
                const auto& from{ f.getFunction( ) };

                if ( !from.hasPersonalityFn( )
                     || !llvm::isAsynchronousEHPersonality( llvm::classifyEHPersonality( from.getPersonalityFn( ) ) ) )
                    return false;

                for ( auto& block : f )
                    if ( goes_on_in_function( block ) )
                        block.setIsEHFuncletEntry( m_marked );

                return true;
            }

        private:
            bool m_marked{ };
        };

    } // namespace

    void trash_registers_at_handlers( ) {
        static const llvm::RegisterTargetPassConfigCallback registered{
            []( llvm::TargetMachine&, llvm::PassManagerBase&, llvm::TargetPassConfig* const passes ) {
                passes->insertPass( &llvm::FinalizeISelID, new c_handler_entries{ true } );
                passes->insertPass( &llvm::VirtRegRewriterID, new c_handler_entries{ false } );
            } };
    }

} // namespace devmp::devirt::codegen
