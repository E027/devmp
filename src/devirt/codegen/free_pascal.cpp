#include "free_pascal.hpp"

#include <iterator>
#include <llvm/ADT/StringRef.h>
#include <llvm/CodeGen/MachineBasicBlock.h>
#include <llvm/CodeGen/MachineFunction.h>
#include <llvm/CodeGen/MachineFunctionPass.h>
#include <llvm/CodeGen/MachineInstr.h>
#include <llvm/CodeGen/Passes.h>
#include <llvm/CodeGen/TargetInstrInfo.h>
#include <llvm/CodeGen/TargetPassConfig.h>
#include <llvm/CodeGen/TargetRegisterInfo.h>
#include <llvm/CodeGen/TargetSubtargetInfo.h>
#include <llvm/CodeGen/WinEHFuncInfo.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/LegacyPassManager.h>
#include <llvm/MC/MCSymbol.h>
#include <llvm/Pass.h>
#include <llvm/Support/Casting.h>
#include <llvm/Target/RegisterTargetPassConfigCallback.h>
#include <llvm/Target/TargetMachine.h>
#include <ranges>
#include <vector>

#include "devirt/codegen/ir_writer.hpp"

namespace devmp::devirt::codegen {

    namespace {

        /// @brief a range of code whose exceptions go to the same blocks. LLVM divides a function the same way for its
        ///        own table
        struct piece_t {
            const llvm::MCSymbol* m_end{ };
            int                   m_state{ }; ///< number of the try block around it, -1 for none
        };

        /// @note if LLVM splits a range that is one piece here, the only effect is an unreachable jump in between
        [[nodiscard]] std::vector< piece_t > pieces_of( const llvm::MachineFunction& f ) {
            const auto& begins{ f.getWinEHFuncInfo( )->LabelToStateMap };

            std::vector< piece_t > out{ };
            auto                   between{ false }; ///< inside of the labels around a call or a block
            auto                   goes_on{ false }; ///< the last range may continue

            for ( const auto& block : f ) {
                // the table only covers the function itself, not its funclets
                if ( block.isEHFuncletEntry( ) )
                    break;

                for ( const auto& i : block ) {
                    goes_on = goes_on && ( between || !i.isCall( ) );

                    if ( !i.isEHLabel( ) )
                        continue;

                    const auto* const label{ i.getOperand( 0 ).getMCSymbol( ) };

                    if ( !out.empty( ) && label == out.back( ).m_end ) {
                        between = false;
                        continue;
                    }

                    const auto begun{ begins.find( label ) };

                    if ( begun == begins.end( ) )
                        continue;

                    if ( const auto state{ begun->second.first }; !goes_on || out.back( ).m_state != state )
                        out.push_back( { .m_state = state } );

                    out.back( ).m_end = begun->second.second;

                    between = true;
                    goes_on = true;
                }
            }

            return out;
        }

        [[nodiscard]] llvm::MachineInstr* find_label( llvm::MachineFunction& f, const llvm::MCSymbol* const label ) {
            for ( auto& block : f )
                for ( auto& i : block )
                    if ( i.isEHLabel( ) && i.getOperand( 0 ).getMCSymbol( ) == label )
                        return &i;

            return nullptr;
        }

        /// @brief the places where the function may continue after an exception in @p state, innermost block first
        [[nodiscard]] std::vector< llvm::MachineBasicBlock* > places_after(
            const llvm::WinEHFuncInfo& blocks, const int state ) {
            std::vector< llvm::MachineBasicBlock* > out{ };

            for ( auto k{ state }; k != -1; ) {
                const auto& block{ blocks.SEHUnwindMap[ static_cast< unsigned >( k ) ] };

                if ( !block.IsFinally && ( block.Filter == nullptr || block.Filter->getName( ) != k_done_with ) )
                    out.push_back( llvm::cast< llvm::MachineBasicBlock* >( block.Handler ) );

                k = block.ToState;
            }

            return out;
        }

        /// @brief adds jumps to each of @p places behind @p end, and one over them
        void lead_to(
            llvm::MachineFunction& f, llvm::MachineInstr& end, const std::vector< llvm::MachineBasicBlock* >& places ) {
            const auto& code{ *f.getSubtarget( ).getInstrInfo( ) };
            auto&       block{ *end.getParent( ) };

            auto* past{ block.splitAt( end ) };

            if ( past == &block )
                past = block.getFallThrough( );

            for ( auto* const to : places | std::views::reverse ) {
                auto* const jump{ f.CreateMachineBasicBlock( block.getBasicBlock( ) ) };

                f.insert( std::next( block.getIterator( ) ), jump );

                jump->addSuccessor( to );

                code.insertUnconditionalBranch( *jump, to, { } );
            }

            // the call before does not return, so the jump over them may go anywhere
            code.insertUnconditionalBranch( block, past != nullptr ? past : places.front( ), { } );
        }

        [[nodiscard]] llvm::MCRegister register_named(
            const llvm::TargetRegisterInfo& registers, const llvm::StringRef name ) {
            for ( unsigned r{ 1 }; r < registers.getNumRegs( ); ++r )
                if ( name == registers.getName( r ) )
                    return r;

            return { };
        }

        /// @brief changes the funclet that begins with @p entry to take the frame pointer from its first argument. LLVM
        ///        computes it from the second one
        void take_frame_register( llvm::MachineFunction& f, llvm::MachineBasicBlock& entry ) {
            const auto& registers{ *f.getSubtarget( ).getRegisterInfo( ) };
            const auto  pointer{ register_named( registers, "RBP" ) };
            const auto  given{ register_named( registers, "RCX" ) };

            for ( auto& i : entry )
                if ( i.definesRegister( pointer, &registers ) ) {
                    f.getSubtarget( ).getInstrInfo( )->copyPhysReg( entry, i, i.getDebugLoc( ), pointer, given, false );

                    entry.addLiveIn( given );
                    i.eraseFromParent( );

                    return;
                }
        }

        char g_free_pascal{ }; ///< LLVM identifies the pass by this address

        class c_free_pascal final : public llvm::MachineFunctionPass {
        public:
            c_free_pascal( ) : MachineFunctionPass{ g_free_pascal } {}

            [[nodiscard]] llvm::StringRef getPassName( ) const override { return "blocks for Free Pascal"; }

        protected:
            bool runOnMachineFunction( llvm::MachineFunction& f ) override {
                if ( !f.getFunction( ).hasFnAttribute( k_of_free_pascal ) || f.getWinEHFuncInfo( ) == nullptr )
                    return false;

                for ( auto& block : f )
                    if ( block.isCleanupFuncletEntry( ) )
                        take_frame_register( f, block );

                for ( const auto& [ label, state ] : pieces_of( f ) ) {
                    const auto places{ places_after( *f.getWinEHFuncInfo( ), state ) };

                    auto* const end{ find_label( f, label ) };

                    if ( !places.empty( ) && end != nullptr )
                        lead_to( f, *end, places );
                }

                return true;
            }
        };

    } // namespace

    void suit_free_pascal( ) {
        static const llvm::RegisterTargetPassConfigCallback registered{
            []( llvm::TargetMachine&, llvm::PassManagerBase&, llvm::TargetPassConfig* const passes ) {
                // the last pass that moves blocks
                passes->insertPass( &llvm::FuncletLayoutID, new c_free_pascal );
            } };
    }

} // namespace devmp::devirt::codegen
