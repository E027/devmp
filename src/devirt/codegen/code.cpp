#include "code.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <llvm/ADT/ArrayRef.h>
#include <llvm/CodeGen/WinEHPrepare.h>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/CallingConv.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/DerivedTypes.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/GlobalVariable.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/InstIterator.h>
#include <llvm/IR/InstrTypes.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/PassManager.h>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "arch/calling_convention.hpp"
#include "devirt/codegen/free_pascal.hpp"

namespace devmp::devirt::codegen {

    namespace {

        /// the lock prefix gives this order
        constexpr auto k_ordered{ llvm::AtomicOrdering::SequentiallyConsistent };

        /// @brief the natural alignment of @p value. LLVM would turn an atomic change with less into a library call,
        ///        although the lock prefix needs no alignment
        [[nodiscard]] llvm::Align aligned_as( const llvm::Value* const value ) {
            switch ( value->getType( )->getIntegerBitWidth( ) ) {
                case 8:  return llvm::Align::Constant< 1 >( );
                case 16: return llvm::Align::Constant< 2 >( );
                case 32: return llvm::Align::Constant< 4 >( );
                default: return llvm::Align::Constant< 8 >( );
            }
        }

        [[nodiscard]] bool is_false( const llvm::Value* const v ) {
            const auto* const c{ llvm::dyn_cast< llvm::ConstantInt >( v ) };
            return c != nullptr && c->isZero( );
        }

        constexpr auto        k_registers{ arch::c_calling_convention::k_registers };
        constexpr const auto& k_register_names{ arch::k_win64.register_names( ) };

        /// @brief the operand bundle for calls inside @p handler
        [[nodiscard]] llvm::OperandBundleDef of_handler( llvm::Value* const handler ) {
            return llvm::OperandBundleDef{ "funclet", handler };
        }

        /// @brief empty assembly that LLVM believes to have side effects
        [[nodiscard]] llvm::InlineAsm* nothing( llvm::LLVMContext& context ) {
            return llvm::InlineAsm::get(
                llvm::FunctionType::get( llvm::Type::getVoidTy( context ), false ), "", "", true );
        }

        /// @brief the handler that @p landing is inside of, see c_code::parent
        [[nodiscard]] llvm::Value* parent_of( const llvm::BasicBlock& landing ) {
            const auto& first{ *landing.getFirstNonPHIIt( ) };

            if ( const auto* const by{ llvm::dyn_cast< llvm::CatchSwitchInst >( &first ) } )
                return by->getParentPad( );

            return llvm::cast< llvm::CleanupPadInst >( first ).getParentPad( );
        }

        /// @brief where an exception goes after @p landing, null if it leaves the function or ends there
        [[nodiscard]] llvm::BasicBlock* goes_on_to( const llvm::BasicBlock& landing ) {
            const auto& first{ *landing.getFirstNonPHIIt( ) };

            if ( const auto* const by{ llvm::dyn_cast< llvm::CatchSwitchInst >( &first ) } )
                return by->getUnwindDest( );

            for ( const auto* const user : first.users( ) )
                if ( const auto* const end{ llvm::dyn_cast< llvm::CleanupReturnInst >( user ) } )
                    return end->getUnwindDest( );

            return nullptr;
        }

        /// starts the names of the variables that c_code::unset reads
        constexpr std::string_view k_unset{ "devmp_unset_" };

        /// marks the calls that c_code::pass makes
        constexpr llvm::StringLiteral k_passes{ "devmp-passes" };

        /// @brief the call that @p passes, made by c_code::pass, sets registers for. null if it is in another block
        [[nodiscard]] llvm::CallBase* call_after( llvm::CallBase& passes ) {
            for ( auto* i{ passes.getNextNode( ) }; i != nullptr; i = i->getNextNode( ) )
                if ( auto* const call{ llvm::dyn_cast< llvm::CallBase >( i ) };
                     call != nullptr && !call->isInlineAsm( ) && !llvm::isa< llvm::IntrinsicInst >( call ) )
                    return call;

            return nullptr;
        }

    } // namespace

    namespace {

        // and where it is, in hexadecimal
        constexpr std::string_view k_filter{ "devmp_filter_" };
        constexpr std::string_view k_frame_filter{ "devmp_frame_filter_" };

    } // namespace

    std::string filter_name( const binary::c_rva rva ) {
        return std::format( "{}{:x}", k_filter, rva.value( ) );
    }

    std::string frame_filter_name( const binary::c_rva rva ) {
        return std::format( "{}{:x}", k_frame_filter, rva.value( ) );
    }

    std::optional< binary::c_rva > filter_of( const std::string_view symbol ) {
        if ( !symbol.starts_with( k_filter ) )
            return std::nullopt;

        const auto    digits{ symbol.substr( k_filter.size( ) ) };
        std::uint32_t rva{ };

        const auto [ end, error ]{ std::from_chars( digits.data( ), digits.data( ) + digits.size( ), rva, 16 ) };

        return error == std::errc{ } && end == digits.data( ) + digits.size( ) ? std::optional{ binary::c_rva{ rva } }
                                                                               : std::nullopt;
    }

    void settle_passed( llvm::Module& module ) {
        llvm::FunctionAnalysisManager nothing_known{ };

        for ( auto& f : module ) {
            if ( f.hasPersonalityFn( ) )
                llvm::WinEHPreparePass{ }.run( f, nothing_known );

            std::vector< llvm::CallBase* > all{ };

            for ( auto& i : llvm::instructions( f ) )
                if ( auto* const call{ llvm::dyn_cast< llvm::CallBase >( &i ) };
                     call != nullptr && call->hasFnAttr( k_passes ) )
                    all.push_back( call );

            for ( auto* const passes : all )
                if ( auto* const call{ call_after( *passes ) }; call != nullptr )
                    passes->moveBefore( call->getIterator( ) );
        }
    }

    std::optional< std::string > unset_in( const llvm::Module& module ) {
        for ( const auto& g : module.globals( ) )
            if ( const std::string_view name{ g.getName( ) }; name.starts_with( k_unset ) && !g.use_empty( ) )
                return std::string{ name.substr( k_unset.size( ) ) };

        return std::nullopt;
    }

    bool is_true( const llvm::Value* const v ) {
        const auto* const c{ llvm::dyn_cast< llvm::ConstantInt >( v ) };
        return c != nullptr && c->isOne( );
    }

    c_code::c_code( llvm::Module& module, const std::string& name, const calling_t& calling )
        : m_module{ module },
          m_context{ module.getContext( ) },
          m_returns{ calling.m_returns },
          m_returns_floating{ calling.m_returns_floating },
          m_returns_second{ calling.m_returns && calling.m_returns_second },
          m_keeps_xmms{ calling.m_preserved.m_xmms },
          m_handler{ calling.m_handler },
          m_b{ m_context, llvm::ConstantFolder{ },
               llvm::IRBuilderCallbackInserter{ [ this ]( llvm::Instruction* ) { ++m_count; } } } {
        const auto preserves{ calling.m_preserved.m_gprs || calling.m_preserved.m_xmms };

        // calling conventions that preserve registers have no home area. LLVM expects the first stack argument there,
        // so the area is declared as unused arguments
        if ( preserves && calling.m_arguments.size( ) > k_registers && !calling.m_arguments_in_place )
            m_home = arch::k_win64.home_slots( );

        // arguments left in place are not declared to LLVM
        const auto declared{ calling.m_arguments_in_place ? k_registers : calling.m_arguments.size( ) + m_home };

        const std::vector< llvm::Type* > given( declared, m_b.getInt64Ty( ) );

        const auto returned{ [ this ]( ) -> llvm::Type* {
            if ( m_returns )
                return results_type( m_returns_second, m_returns_floating );

            return m_returns_floating ? static_cast< llvm::Type* >( xmm_type( ) ) : m_b.getVoidTy( );
        } };

        m_type = llvm::FunctionType::get( returned( ), given, false );

        m_f = llvm::Function::Create( m_type, llvm::Function::ExternalLinkage, name, module );

        m_f->addFnAttr( llvm::Attribute::NoUnwind );

        // needed for faults too: the system unwinds through this frame
        m_f->setUWTableKind( llvm::UWTableKind::Default );

        m_f->addFnAttr( "no-builtins" );

        if ( calling.m_of_free_pascal )
            m_f->addFnAttr( k_of_free_pascal );

        m_f->addFnAttr( "no-stack-arg-probe" );

        // other conventions let LLVM keep values below rsp, but Windows overwrites that area when it calls a handler
        m_f->addFnAttr( llvm::Attribute::NoRedZone );

        // the target of a jump may overwrite the place of the arguments
        if ( calling.m_stays || calling.m_arguments_in_place )
            m_f->addFnAttr( "disable-tail-calls", "true" );

        // LLVM saves all of these registers except r11
        // @note PreserveAll saves xmm registers in a way that Windows' unwind codes cannot describe, and no exception
        //       would get through. so the code simply does not use them
        if ( preserves )
            m_f->setCallingConv( llvm::CallingConv::PreserveMost );

        if ( calling.m_preserved.m_xmms )
            m_f->addFnAttr( llvm::Attribute::NoImplicitFloat );

        for ( std::size_t k{ }; k < k_registers; ++k )
            m_f->getArg( static_cast< unsigned >( k ) )->setName( k_register_names[ k ] );

        m_entry  = llvm::BasicBlock::Create( m_context, "entry", m_f );
        m_refuse = label( "refuse" );

        for ( auto& a : m_f->args( ) )
            m_given.push_back( &a );

        if ( calling.m_preserved.m_r11 )
            take_r11( );
        if ( calling.m_arguments_in_place )
            take_in_place( calling.m_arguments );
    }

    llvm::Constant* c_code::konst( const std::uint64_t v, const unsigned bits ) const {
        return llvm::ConstantInt::get( type( bits ), v & symbolic::low_bits( bits ) );
    }

    llvm::BasicBlock* c_code::label( const std::string_view what ) {
        auto* const block{ llvm::BasicBlock::Create( m_context, llvm::StringRef{ what } ) };

        m_labels.push_back( block );

        return block;
    }

    void c_code::start( llvm::BasicBlock* const block ) {
        block->insertInto( m_f );
        m_b.SetInsertPoint( block );
    }

    void c_code::require( llvm::Value* const condition ) {
        if ( is_true( condition ) )
            return;

        auto* const next{ label( "known" ) };

        fork( condition, next, m_refuse );
        start( next );
    }

    llvm::Value* c_code::slot( const unsigned bits ) {
        llvm::IRBuilder<> entry{ m_entry };

        auto* const out{ entry.CreateAlloca( type( bits ) ) };

        entry.CreateStore( konst( 0, bits ), out );

        return out;
    }

    value_t c_code::unset( const std::string_view name, const unsigned bits ) {
        auto* const word{ m_b.getInt64Ty( ) };
        auto* const from{ llvm::cast< llvm::GlobalVariable >(
            m_module.getOrInsertGlobal( std::format( "{}{}", k_unset, name ), word ) ) };

        // the same value wherever it is read, and a read that is not needed can go
        from->setConstant( true );

        return always( m_b.CreateZExtOrTrunc( m_b.CreateLoad( word, from ), type( bits ) ), bits );
    }

    llvm::Value* c_code::memory(
        const std::uint64_t size, const std::optional< std::uint8_t > holds, const llvm::Align alignment ) {
        constexpr std::uint64_t k_page{ 0x1000 };

        llvm::IRBuilder<> entry{ m_entry };

        auto* const out{ entry.CreateAlloca( llvm::ArrayType::get( entry.getInt8Ty( ), size ) ) };

        out->setAlignment( alignment );

        m_memory = out;

        for ( auto at{ size }; at > k_page; ) {
            at -= k_page;
            entry.CreateStore( entry.getInt8( 0 ), entry.CreateConstGEP1_64( entry.getInt8Ty( ), out, at ), true );
        }

        // what comes below, a return address first, may already be on the next page
        if ( size > k_page / 2 )
            entry.CreateStore( entry.getInt8( 0 ), out, true );

        if ( holds )
            entry.CreateMemSetInline( out, alignment, entry.getInt8( *holds ), entry.getInt64( size ) );

        return m_b.CreatePtrToInt( out, m_b.getInt64Ty( ) );
    }

    void c_code::reserve( llvm::Value* const size, llvm::Value* const at, const std::optional< std::uint8_t > holds ) {
        constexpr std::uint64_t k_page{ 0x1000 };
        constexpr std::uint64_t k_alignment{ 16 };

        auto* const step{ konst( holds ? 1 : k_page, 64 ) };
        auto* const byte{ m_b.getInt8( holds.value_or( 0 ) ) };

        if ( m_whole_stack == nullptr )
            m_whole_stack = llvm::IRBuilder<>{ m_entry }.CreateStackSave( );

        m_b.CreateStackRestore( m_whole_stack );

        auto* const out{ m_b.CreateAlloca( m_b.getInt8Ty( ), size ) };

        out->setAlignment( llvm::Align::Constant< k_alignment >( ) );

        auto* const left{ slot( 64 ) };
        auto* const more{ label( "more" ) };
        auto* const touch{ label( "touch" ) };
        auto* const whole{ label( "whole" ) };

        m_b.CreateStore( size, left );

        jump( more );

        start( more );

        auto* const now{ load( left, 64 ) };

        fork( m_b.CreateICmpUGT( now, step ), touch, whole );

        start( touch );

        auto* const next{ m_b.CreateSub( now, step ) };

        m_b.CreateStore( byte, m_b.CreateGEP( m_b.getInt8Ty( ), out, next ), true );
        m_b.CreateStore( next, left );

        jump( more );

        start( whole );

        m_b.CreateStore( byte, out, true );
        m_b.CreateStore( m_b.CreatePtrToInt( out, m_b.getInt64Ty( ) ), at );
    }

    llvm::Value* c_code::both( llvm::Value* const a, llvm::Value* const b ) {
        if ( is_true( a ) || is_false( b ) || a == b )
            return b;
        if ( is_true( b ) || is_false( a ) )
            return a;

        return m_b.CreateAnd( a, b );
    }

    llvm::Value* c_code::change(
        const llvm::AtomicRMWInst::BinOp how, llvm::Value* const value, llvm::Value* const pointer ) {
        return m_b.Insert(
            new llvm::AtomicRMWInst( how, pointer, value, aligned_as( value ), k_ordered, llvm::SyncScope::System ) );
    }

    std::pair< llvm::Value*, llvm::Value* > c_code::change_if(
        llvm::Value* const was, llvm::Value* const value, llvm::Value* const pointer ) {
        auto* const both{ m_b.Insert( new llvm::AtomicCmpXchgInst(
            pointer, was, value, aligned_as( value ), k_ordered, k_ordered, llvm::SyncScope::System ) ) };

        return { m_b.CreateExtractValue( both, 0 ), m_b.CreateExtractValue( both, 1 ) };
    }

    llvm::Type* c_code::results_type( const bool second, const bool floating ) {
        std::vector< llvm::Type* > out( second ? 2 : 1, m_b.getInt64Ty( ) );

        if ( floating )
            out.push_back( xmm_type( ) );

        return out.size( ) == 1 ? out.front( ) : llvm::StructType::get( m_context, out );
    }

    void c_code::give( const results_t& results ) {
        // has to come before r11 is restored, because the code may use r11 until then
        auto* const floating{ m_returns_floating ? whole( results.m_xmm0 ) : nullptr };

        if ( !m_returns ) {
            with_r11( { }, { } );

            m_b.Insert( llvm::ReturnInst::Create( m_context, floating ) );

            return;
        }

        std::vector                     values{ as( results.m_rax, 64 ) };
        std::vector< std::string_view > names{ arch::k_gpr_names[ arch::k_win64.result( ) ] };

        if ( m_returns_second ) {
            values.push_back( as( results.m_second.value_or( anything( 64 ) ), 64 ) );
            names.emplace_back( arch::k_gpr_names[ arch::k_win64.second_result( ) ] );
        }

        auto given{ with_r11( values, names ) };

        if ( floating != nullptr )
            given.push_back( floating );

        if ( given.size( ) == 1 ) {
            m_b.CreateRet( given.front( ) );
            return;
        }

        llvm::Value* all{ llvm::PoisonValue::get( m_type->getReturnType( ) ) };

        for ( unsigned k{ }; k < given.size( ); ++k )
            all = m_b.CreateInsertValue( all, given[ k ], k );

        m_b.CreateRet( all );
    }

    llvm::Value* c_code::whole( const vector_t& halves ) {
        if ( m_keeps_xmms ) {
            auto* const at{ llvm::IRBuilder<>{ m_entry }.CreateAlloca( xmm_type( ) ) };

            for ( std::size_t half{ }; half < halves.size( ); ++half )
                if ( halves[ half ] != nullptr )
                    m_b.CreateStore( halves[ half ], m_b.CreateConstInBoundsGEP2_64( xmm_type( ), at, 0, half ), true );

            return m_b.CreateLoad( xmm_type( ), at, true );
        }

        llvm::Value* out{ llvm::PoisonValue::get( xmm_type( ) ) };

        for ( std::size_t half{ }; half < halves.size( ); ++half )
            if ( halves[ half ] != nullptr )
                out = m_b.CreateInsertElement( out, halves[ half ], half );

        return out;
    }

    c_code::vector_t c_code::halves_of( llvm::Value* const whole ) {
        vector_t out{ };

        llvm::Value* at{ };

        if ( m_keeps_xmms ) {
            at = llvm::IRBuilder<>{ m_entry }.CreateAlloca( xmm_type( ) );

            m_b.CreateStore( whole, at, true );
        }

        for ( std::size_t half{ }; half < out.size( ); ++half )
            out[ half ] = m_keeps_xmms
                            ? m_b.CreateLoad(
                                  m_b.getInt64Ty( ), m_b.CreateConstInBoundsGEP2_64( xmm_type( ), at, 0, half ), true )
                            : m_b.CreateExtractElement( whole, half );

        return out;
    }

    void c_code::end_by( const arch::e_trap trap, const value_t& code ) {
        const auto raise{
            [ & ]( const char* const what, const char* const with, const std::vector< llvm::Value* >& in ) {
                const auto types{
                    in | std::views::transform( &llvm::Value::getType ) | std::ranges::to< std::vector >( ) };

                m_b.CreateCall(
                    llvm::InlineAsm::get( llvm::FunctionType::get( m_b.getVoidTy( ), types, false ), what, with, true ),
                    in );
            } };

        switch ( trap ) {
            case arch::e_trap::fail_fast:  raise( "int $$0x29", "{cx}", { as( code, 32 ) } ); break;
            case arch::e_trap::breakpoint: raise( "int3", "", { } ); break;
            case arch::e_trap::read:       raise( "movb ($0), %al", "r,~{rax}", { as( code, 64 ) } ); break;
            case arch::e_trap::write:      raise( "movb $$0, ($0)", "r", { as( code, 64 ) } ); break;
            case arch::e_trap::no_return:  raise( "int3", "", { } ); break; // as compilers do, for a debugger
            case arch::e_trap::divide:
                raise( "xorl %ecx, %ecx\n\tdivl %ecx", "~{rcx},~{rax},~{rdx},~{flags}", { } );
                break;
            case arch::e_trap::divide_overflow:
                raise(
                    "movl $$0x80000000, %eax\n\tcltd\n\tmovl $$-1, %ecx\n\tidivl %ecx", "~{rcx},~{rax},~{rdx},~{flags}",
                    { } );
                break;
            default: raise( "ud2", "", { } ); break;
        }

        m_b.CreateUnreachable( );

        m_may_fail = false;
    }

    std::vector< llvm::Value* > c_code::pinned(
        llvm::IRBuilderBase&                      b,
        std::vector< llvm::Value* >               in,
        const std::span< const std::string_view > names,
        llvm::Value* const                        r11 ) {
        std::string constraints{ };

        for ( const auto name : names )
            constraints += std::format( "={{{}}},", name );

        if ( r11 == nullptr )
            constraints += "={r11},";

        for ( std::size_t k{ }; k < names.size( ); ++k )
            constraints += std::format( "{},", k );

        if ( r11 != nullptr ) {
            constraints += "{r11},";
            in.push_back( r11 );
        }

        constraints += "~{memory}";

        const auto                       count{ names.size( ) + ( r11 == nullptr ? 1U : 0U ) };
        const std::vector< llvm::Type* > taken( in.size( ), b.getInt64Ty( ) );
        const std::vector< llvm::Type* > made( count, b.getInt64Ty( ) );

        llvm::Type* result{ b.getVoidTy( ) };

        if ( count == 1 )
            result = made.front( );
        else if ( count > 1 )
            result = llvm::StructType::get( m_context, made );

        auto* const call{ b.CreateCall(
            llvm::InlineAsm::get( llvm::FunctionType::get( result, taken, false ), "", constraints, true ), in ) };

        if ( count == 1 )
            return { call };

        std::vector< llvm::Value* > out{ };

        for ( std::size_t k{ }; k < count; ++k )
            out.push_back( b.CreateExtractValue( call, static_cast< unsigned >( k ) ) );

        return out;
    }

    void c_code::take_r11( ) {
        llvm::IRBuilder<>                     b{ m_entry };
        const std::vector< std::string_view > names{ std::from_range, k_register_names };

        const auto registers{ std::span{ m_given }.first( k_registers ) };
        auto       out{ pinned( b, { registers.begin( ), registers.end( ) }, names, nullptr ) };

        m_r11 = out.back( );
        std::ranges::copy( std::span{ out }.first( k_registers ), m_given.begin( ) );

        auto* const type{ llvm::FunctionType::get( b.getInt64Ty( ), { b.getInt64Ty( ) }, false ) };

        for ( auto& a : std::span{ m_given }.subspan( k_registers + m_home ) )
            a = b.CreateCall( llvm::InlineAsm::get( type, "", "=r,0,~{memory}", true ), { a } );
    }

    void c_code::take_in_place( const std::span< const std::string > arguments ) {
        llvm::IRBuilder<> b{ m_entry };

        m_return_place = b.CreatePtrToInt(
            b.CreateIntrinsic( llvm::Intrinsic::addressofreturnaddress, { b.getPtrTy( ) }, { } ), b.getInt64Ty( ) );

        for ( auto k{ k_registers }; k < arguments.size( ); ++k ) {
            auto* const at{ b.CreateAdd( m_return_place, konst( arch::k_win64.stack_place( k ), 64 ) ) };

            m_given.push_back(
                !arguments[ k ].empty( ) ? static_cast< llvm::Value* >(
                                               b.CreateLoad( b.getInt64Ty( ), b.CreateIntToPtr( at, b.getPtrTy( ) ) ) )
                                         : llvm::PoisonValue::get( b.getInt64Ty( ) ) );
        }
    }

    std::vector< llvm::Value* > c_code::with_r11(
        const std::vector< llvm::Value* >& values, const std::vector< std::string_view >& names ) {
        return m_r11 == nullptr ? values : pinned( m_b, values, names, m_r11 );
    }

    llvm::Constant* c_code::image( ) {
        if ( m_image == nullptr ) {
            auto* const g{ m_module.getOrInsertGlobal( k_image, m_b.getInt8Ty( ) ) };

            g->setConstant( true );
            g->setDSOLocal( true );

            m_image = g;
        }

        return m_image;
    }

    c_code::left_t c_code::call( const callee_t& callee, const std::vector< llvm::Value* >& arguments ) {
        auto* const made{ make_call( results_type( callee.m_gives_second, false ), callee, arguments ) };

        if ( !callee.m_gives_second )
            return { .m_rax = made };

        auto* const rax{ m_b.CreateExtractValue( made, 0 ) };

        return { .m_rax = rax, .m_second = m_b.CreateExtractValue( made, 1 ) };
    }

    llvm::CallBase* c_code::make_call(
        llvm::Type* const result, const callee_t& callee, const std::vector< llvm::Value* >& arguments ) {
        auto* const type{ llvm::FunctionType::get(
            result, std::vector< llvm::Type* >( arguments.size( ), m_b.getInt64Ty( ) ), false ) };

        if ( m_landing != nullptr ) {
            auto* const next{ label( "returned" ) };
            auto* const made{ m_b.CreateInvoke( type, callee.m_at, next, m_landing, arguments, m_bundles ) };

            start( next );

            return made;
        }

        auto* const made{ m_b.CreateCall( type, callee.m_at, arguments ) };

        if ( callee.m_returns )
            made->setTailCallKind( llvm::CallInst::TCK_NoTail );

        return made;
    }

    void c_code::be_inside( inside_t handlers ) {
        m_inside = std::move( handlers );

        // every call inside a handler has to name it
        m_bundles.clear( );

        if ( !m_inside.empty( ) )
            m_bundles.push_back( of_handler( m_inside.back( ) ) );

        m_b.setDefaultOperandBundles( m_bundles );
    }

    bool c_code::goes_by_scopes( ) const noexcept {
        return std::string_view{ m_handler } == k_handler_of_c;
    }

    llvm::CatchPadInst* c_code::leave_handler( ) {
        auto* const by{ llvm::cast< llvm::CatchPadInst >( m_inside.back( ) ) };

        auto around{ m_inside };

        around.pop_back( );

        if ( !goes_by_scopes( ) ) {
            auto* const after{ label( "after" ) };

            m_b.CreateCatchRet( by, after );

            be_inside( std::move( around ) );
            start( after );

            return by;
        }

        // its landing has left it
        be_inside( std::move( around ) );

        // LLVM believes that the code after an __except is still inside the blocks around it, even inside its other
        // filters. the generated code has to state where it is
        if ( auto* const next{ goes_on_to( *by->getCatchSwitch( )->getParent( ) ) };
             next != nullptr && parent_of( *next ) == parent( m_inside.size( ) ) )
            leave_blocks( next );

        return by;
    }

    llvm::Value* c_code::given_by( llvm::CatchPadInst* const handler ) {
        auto* const given{ llvm::Intrinsic::getOrInsertDeclaration(
            &m_module, llvm::Intrinsic::eh_exceptionpointer, { m_b.getPtrTy( ) } ) };

        return m_b.CreatePtrToInt( m_b.CreateCall( given, { handler } ), m_b.getInt64Ty( ) );
    }

    void c_code::leave_step( ) {
        m_b.CreateCleanupRet( llvm::cast< llvm::CleanupPadInst >( m_inside.back( ) ), m_landing );
    }

    std::vector< c_code::handler_code_t > c_code::unwind_with(
        const std::span< const binary::unwinding_t > steps,
        const std::span< const handler_t >           handlers,
        const given_frame_t&                         frame ) {
        std::vector< handler_code_t > out( handlers.size( ) );
        auto                          of_those{ handlers.size( ) };

        m_landing = nullptr;

        const auto is_part{ []( const binary::unwinding_t& step ) { return step.m_destructor.is_part( ); } };
        const auto part{ static_cast< std::size_t >( std::ranges::find_if( steps, is_part ) - steps.begin( ) ) };

        for ( auto left{ std::min( part + 1, steps.size( ) ) }; left-- != 0; ) {
            const auto& step{ steps[ left ] };

            auto* const around{ parent( step.m_depth ) };

            of_those -= is_part( step ) ? 1 : step.m_catches.size( );

            const auto code{ handlers.subspan( of_those ) };

            auto& known{
                m_landings[ { .m_around = around,
                              .m_steps  = { std::from_range, steps.subspan( left ) },
                              .m_code   = { std::from_range, code | std::views::transform( &handler_t::m_code ) } } ] };

            if ( known.m_block == nullptr ) {
                if ( is_part( step ) )
                    known = landing( around );
                else if ( step.m_destructor.m_code != binary::c_rva{ } )
                    known.m_block = landing( step.m_destructor, around, frame, m_landing );
                else if ( step.m_destructor.is_there( ) )
                    known.m_block = landing_done_with( around, m_landing );
                else
                    known = landing( code.first( step.m_catches.size( ) ), around, m_landing );
            }

            m_landing = known.m_block;

            for ( std::size_t k{ }; k < known.m_pads.size( ); ++k ) {
                auto& [ in, block ]{ out[ of_those + k ] };

                in.assign_range( std::span{ m_inside }.first( step.m_depth ) );
                in.push_back( known.m_pads[ k ] );

                block = known.m_begins[ k ];
            }
        }

        return out;
    }

    void c_code::destroy_nothing( ) {
        auto& known{ m_landings[ { .m_around = parent( m_inside.size( ) ) } ].m_block };

        if ( known == nullptr ) {
            auto* const pad{ landing_pad( parent( m_inside.size( ) ), nullptr ) };

            // the compiler would drop an empty one
            llvm::IRBuilder<>{ pad->getParent( )->getTerminator( ) }.CreateCall(
                nothing( m_context ), { }, { of_handler( pad ) } );

            known = pad->getParent( );
        }

        m_landing = known;
    }

    llvm::Value* c_code::parent( const std::size_t depth ) {
        return depth != 0 ? static_cast< llvm::Value* >( m_inside[ depth - 1 ] )
                          : llvm::ConstantTokenNone::get( m_context );
    }

    llvm::BasicBlock* c_code::landing_block( ) {
        auto* const block{ label( "destroys" ) };

        block->insertInto( m_f );

        m_f->setPersonalityFn(
            llvm::cast< llvm::Constant >(
                m_module.getOrInsertFunction( m_handler, llvm::FunctionType::get( m_b.getInt32Ty( ), true ) )
                    .getCallee( ) ) );

        return block;
    }

    llvm::CleanupPadInst* c_code::landing_pad( llvm::Value* const parent, llvm::BasicBlock* const next ) {
        llvm::IRBuilder<> b{ landing_block( ) };

        auto* const pad{ b.CreateCleanupPad( parent ) };

        b.CreateCleanupRet( pad, next );

        return pad;
    }

    llvm::BasicBlock* c_code::landing(
        const binary::destructor_t& destructor,
        llvm::Value* const          parent,
        const given_frame_t&        frame,
        llvm::BasicBlock* const     next ) {
        auto* const pad{ landing_pad( parent, next ) };

        llvm::IRBuilder<> b{ pad->getParent( )->getTerminator( ) };

        auto* const i64{ b.getInt64Ty( ) };
        auto* const unknown{ llvm::PoisonValue::get( i64 ) };

        const auto& [ code, given, offset ]{ destructor };
        const auto place{ [ & ] {
            return offset < frame.m_callers
                     ? b.CreateAdd( frame.m_at, konst( offset, 64 ) )
                     : b.CreateAdd(
                           m_return_place,
                           konst( arch::c_calling_convention::k_home_begin + offset - frame.m_callers, 64 ) );
        } };

        const auto is_object{ given == binary::destructor_t::e_given::object };

        auto* const passed{ is_object ? place( ) : b.CreateLoad( i64, b.CreateIntToPtr( place( ), b.getPtrTy( ) ) ) };

        b.CreateCall(
            llvm::FunctionType::get( b.getVoidTy( ), { i64, i64 }, false ), image_at( code.value( ) ),
            { passed, unknown }, { of_handler( pad ) } );

        return pad->getParent( );
    }

    llvm::BasicBlock* c_code::landing_done_with( llvm::Value* const parent, llvm::BasicBlock* const next ) {
        auto* const out{ landing_block( ) };
        auto* const never{ landing_block( ) };

        llvm::IRBuilder<> b{ out };

        auto* const by{ b.CreateCatchSwitch( parent, next, 1 ) };

        by->addHandler( never );
        b.SetInsertPoint( never );

        auto* const pad{ b.CreateCatchPad( by, { filter_named( k_done_with ) } ) };

        b.CreateCall(
            llvm::Intrinsic::getOrInsertDeclaration( &m_module, llvm::Intrinsic::trap ), { }, { of_handler( pad ) } );
        b.CreateUnreachable( );

        return out;
    }

    llvm::Constant* c_code::filter_named( const std::string& name ) {
        auto* const pointer{ m_b.getPtrTy( ) };

        return llvm::cast< llvm::Constant >(
            m_module
                .getOrInsertFunction( name, llvm::FunctionType::get( m_b.getInt32Ty( ), { pointer, pointer }, false ) )
                .getCallee( ) );
    }

    std::vector< llvm::Value* > c_code::catch_arguments( const handler_t& handler ) {
        auto* const nothing{ llvm::ConstantPointerNull::get( m_b.getPtrTy( ) ) };

        if ( !goes_by_scopes( ) )
            return { nothing, m_b.getInt32( handler.m_number ),
                     handler.m_has_object ? static_cast< llvm::Value* >( m_memory ) : nothing };

        if ( handler.m_condition == binary::c_rva{ } )
            return { nothing };

        auto* const filter{ filter_named( filter_name( handler.m_condition ) ) };

        return { handler.m_frame ? with_frame( handler.m_condition, filter, *handler.m_frame ) : filter };
    }

    llvm::Value* c_code::with_frame( const binary::c_rva rva, llvm::Value* const filter, const std::uint64_t frame ) {
        const auto name{ frame_filter_name( rva ) };

        if ( auto* const known{ m_module.getFunction( name ) }; known != nullptr )
            return known;

        const auto of_module{ [ this ]( const llvm::Intrinsic::ID which ) {
            return llvm::Intrinsic::getOrInsertDeclaration( &m_module, which );
        } };

        if ( !std::exchange( m_memory_is_shared, true ) )
            llvm::IRBuilder<>{ m_entry }.CreateCall( of_module( llvm::Intrinsic::localescape ), { m_memory } );

        auto* const type{ llvm::FunctionType::get( m_b.getInt32Ty( ), { m_b.getPtrTy( ), m_b.getPtrTy( ) }, false ) };
        auto* const out{ llvm::Function::Create( type, llvm::Function::InternalLinkage, name, m_module ) };

        llvm::IRBuilder<> b{ llvm::BasicBlock::Create( m_context, "entry", out ) };

        auto* const own{ b.CreateCall( of_module( llvm::Intrinsic::eh_recoverfp ), { m_f, out->getArg( 1 ) } ) };
        auto* const memory{ b.CreateCall( of_module( llvm::Intrinsic::localrecover ), { m_f, own, b.getInt32( 0 ) } ) };
        auto* const answer{
            b.CreateCall( type, filter, { out->getArg( 0 ), b.CreateConstGEP1_64( b.getInt8Ty( ), memory, frame ) } ) };

        answer->setTailCallKind( llvm::CallInst::TCK_MustTail );

        b.CreateRet( answer );

        return out;
    }

    c_code::landing_t c_code::landing( llvm::Value* const parent ) {
        landing_t out{ .m_block = landing_block( ) };

        llvm::IRBuilder<> b{ out.m_block };

        out.m_pads.push_back( b.CreateCleanupPad( parent ) );

        b.CreateBr( out.m_begins.emplace_back( label( "again" ) ) );

        return out;
    }

    c_code::landing_t c_code::landing(
        const std::span< const handler_t > handlers, llvm::Value* const parent, llvm::BasicBlock* const next ) {
        landing_t out{ .m_block = landing_block( ) };

        llvm::IRBuilder<> b{ out.m_block };

        auto* const by{ b.CreateCatchSwitch( parent, next, static_cast< unsigned >( handlers.size( ) ) ) };

        for ( const auto& h : handlers ) {
            auto* const block{ label( "catches" ) };

            block->insertInto( m_f );
            by->addHandler( block );
            b.SetInsertPoint( block );

            auto* const pad{ out.m_pads.emplace_back( b.CreateCatchPad( by, catch_arguments( h ) ) ) };
            auto* const code{ out.m_begins.emplace_back( label( "again" ) ) };

            // the code of an __except is no longer inside its block. LLVM only sees that if the catchret is right here.
            // if it comes later, LLVM continues in the first block of the function
            if ( goes_by_scopes( ) )
                b.CreateCatchRet( llvm::cast< llvm::CatchPadInst >( pad ), code );
            else
                b.CreateBr( code );
        }

        return out;
    }

    void c_code::destroy_on_any( ) {
        m_module.addModuleFlag( llvm::Module::Warning, "eh-asynch", 1 );
    }

    void c_code::may_fail( ) {
        // if exceptions leave the current handler anyway, naming the handler is enough
        m_may_fail = m_landing != nullptr && parent_of( *m_landing ) == parent( m_inside.size( ) );

        if ( !m_may_fail )
            return;

        auto* const next{ label( "fails" ) };

        m_b.CreateInvoke(
            llvm::Intrinsic::getOrInsertDeclaration( &m_module, llvm::Intrinsic::seh_try_begin ), next, m_landing, { },
            m_bundles );

        start( next );
    }

    void c_code::have_not_failed( ) {
        if ( std::exchange( m_may_fail, false ) )
            leave_blocks( m_landing );
    }

    void c_code::leave_blocks( llvm::BasicBlock* const landing ) {
        auto* const next{ label( "done" ) };

        m_left_blocks.push_back( { m_b.CreateBr( next ), landing, parent( m_inside.size( ) ) } );

        start( next );
    }

    void c_code::mark_failing( ) {
        if ( m_may_fail )
            m_b.CreateCall( nothing( m_context ) );
    }

    void c_code::mark_left_blocks( ) {
        auto* const end{ llvm::Intrinsic::getOrInsertDeclaration( &m_module, llvm::Intrinsic::seh_try_end ) };

        for ( const auto& [ jump, landing, around ] : m_left_blocks ) {
            auto* const after{ jump->getSuccessor( 0 ) };

            std::vector< llvm::OperandBundleDef > in{ };

            if ( auto* const pad{ llvm::dyn_cast< llvm::FuncletPadInst >( around ) } )
                in.push_back( of_handler( pad ) );

            llvm::IRBuilder<> b{ jump };

            for ( auto* left{ landing }; left != nullptr; ) {
                auto* further{ goes_on_to( *left ) };

                if ( further != nullptr && parent_of( *further ) != around )
                    further = nullptr;

                auto* const next{ further != nullptr ? llvm::BasicBlock::Create( m_context, "left", m_f, after )
                                                     : after };

                b.CreateInvoke( end, next, left, { }, in );
                b.SetInsertPoint( next );

                left = further;
            }

            jump->eraseFromParent( );
        }

        m_left_blocks.clear( );
    }

    c_code::left_t c_code::call(
        const callee_t& callee, const std::vector< llvm::Value* >& arguments, const low_xmms_t& xmms ) {
        pass( xmms );

        auto* const made{ make_call( results_type( callee.m_gives_second, true ), callee, arguments ) };

        left_t out{ .m_rax = m_b.CreateExtractValue( made, 0 ) };

        if ( callee.m_gives_second )
            out.m_second = m_b.CreateExtractValue( made, 1 );

        out.m_xmm0 = halves_of( m_b.CreateExtractValue( made, callee.m_gives_second ? 2 : 1 ) );

        return out;
    }

    bool c_code::end_with( llvm::Value* const callee, std::vector< llvm::Value* > arguments ) {
        // more arguments than the caller passed do not fit in its area, and registers that are preserved have to be
        // restored after the call
        if ( arguments.size( ) > m_given.size( ) || m_f->getCallingConv( ) != llvm::CallingConv::C || m_r11 )
            return false;

        // the callee finds them in the place of this function's arguments
        if ( m_return_place != nullptr && arguments.size( ) > k_registers ) {
            for ( auto k{ k_registers }; k < arguments.size( ); ++k )
                store( arguments[ k ], pointer( of_caller( arch::k_win64.stack_place( k ) ) ) );

            arguments.resize( k_registers );
        }

        while ( arguments.size( ) < m_type->getNumParams( ) )
            arguments.push_back( llvm::PoisonValue::get( m_b.getInt64Ty( ) ) );

        auto* const made{ m_b.CreateCall( m_type, callee, arguments ) };

        made->setTailCallKind( llvm::CallInst::TCK_MustTail );

        give_back( made );

        return true;
    }

    void c_code::pass( const low_xmms_t& xmms ) {
        auto* const real{ m_b.getDoubleTy( ) };

        std::vector< llvm::Value* > in{ };
        std::string                 constraints{ };

        for ( std::size_t k{ }; k < xmms.size( ); ++k ) {
            in.push_back( m_b.CreateBitCast( xmms[ k ], real ) );
            constraints += std::format( "{}{{xmm{}}}", k == 0 ? "" : ",", k );
        }

        // empty assembly, placed right before the call by settle_passed. only other arguments are set up in between,
        // and those use no xmm registers (calls_out)
        m_b.CreateCall(
               llvm::InlineAsm::get(
                   llvm::FunctionType::get( m_b.getVoidTy( ), std::vector< llvm::Type* >( in.size( ), real ), false ),
                   "", constraints, true ),
               in )
            ->addFnAttr( llvm::Attribute::get( m_context, k_passes ) );
    }

    c_code::low_xmms_t c_code::entry_xmms( ) {
        llvm::IRBuilder<> b{ m_entry };
        std::string       constraints{ };
        low_xmms_t        out{ };

        for ( std::size_t k{ }; k < out.size( ); ++k )
            constraints += std::format( "{}={{xmm{}}}", k == 0 ? "" : ",", k );

        auto* const made{
            llvm::StructType::get( m_context, std::vector< llvm::Type* >( out.size( ), b.getDoubleTy( ) ) ) };
        auto* const read{
            b.CreateCall( llvm::InlineAsm::get( llvm::FunctionType::get( made, false ), "", constraints, true ) ) };

        for ( std::size_t k{ }; k < out.size( ); ++k )
            out[ k ] = b.CreateBitCast( b.CreateExtractValue( read, static_cast< unsigned >( k ) ), b.getInt64Ty( ) );

        return out;
    }

    std::vector< llvm::Value* > c_code::compute(
        const std::span< const std::uint8_t >                        code,
        const std::vector< std::pair< std::string, llvm::Value* > >& in,
        const std::vector< std::pair< std::string, llvm::Type* > >&  out ) {
        std::string text{ };

        for ( const auto byte : code )
            text += std::format( "{}{:#x}", text.empty( ) ? ".byte " : ",", byte );

        std::string                 constraints{ };
        std::vector< llvm::Type* >  made{ };
        std::vector< llvm::Type* >  types{ };
        std::vector< llvm::Value* > values{ };

        for ( const auto& [ name, type ] : out ) {
            constraints += std::format( "={{{}}},", name );
            made.push_back( type );
        }

        for ( const auto& [ name, value ] : in ) {
            constraints += std::format( "{{{}}},", name );
            types.push_back( value->getType( ) );
            values.push_back( value );
        }

        constraints += "~{flags}";

        // marked as having side effects, so it keeps its place among the calls. xmm arguments of a call are set after
        // it
        auto* const result{ made.size( ) == 1 ? made.front( ) : llvm::StructType::get( m_context, made ) };
        auto* const done{ m_b.CreateCall(
            llvm::InlineAsm::get( llvm::FunctionType::get( result, types, false ), text, constraints, true ),
            values ) };

        if ( made.size( ) == 1 )
            return { done };

        std::vector< llvm::Value* > parts{ };

        for ( unsigned k{ }; k < made.size( ); ++k )
            parts.push_back( m_b.CreateExtractValue( done, k ) );

        return parts;
    }

    llvm::Constant* c_code::data( const std::size_t k, const std::vector< std::uint8_t >& bytes ) {
        auto& g{ m_data[ k ] };

        if ( g == nullptr ) {
            auto* const held{ llvm::ConstantDataArray::get( m_context, llvm::ArrayRef< std::uint8_t >{ bytes } ) };
            auto* const v{ m_module.getOrInsertGlobal( std::format( "data{}", k ), held->getType( ) ) };

            v->setConstant( true );
            v->setInitializer( held );
            v->setLinkage( llvm::GlobalValue::PrivateLinkage );
            v->setUnnamedAddr( llvm::GlobalValue::UnnamedAddr::Global );

            g = v;
        }

        return g;
    }

    void c_code::hand_over( const std::string& name ) {
        auto       callee{ m_module.getOrInsertFunction( name, m_type ) };
        const auto registers{ std::span{ m_given }.first( k_registers ) };
        auto       given{ with_r11( { registers.begin( ), registers.end( ) }, { std::from_range, k_register_names } ) };

        // the ones on the stack stay where they are
        for ( auto k{ k_registers }; k < m_f->arg_size( ); ++k )
            given.push_back( m_f->getArg( static_cast< unsigned >( k ) ) );

        // the caller expects these registers to be changed, so nothing is saved around the call
        auto* const call{ m_b.CreateCall( callee, given ) };

        llvm::cast< llvm::Function >( callee.getCallee( ) )->setCallingConv( m_f->getCallingConv( ) );

        call->setCallingConv( m_f->getCallingConv( ) );

        call->setTailCallKind( llvm::CallInst::TCK_MustTail );

        give_back( call );
    }

    void c_code::give_back( llvm::CallInst* const call ) {
        if ( m_type->getReturnType( )->isVoidTy( ) )
            m_b.CreateRetVoid( );
        else
            m_b.CreateRet( call );
    }

    std::expected< void, std::string > c_code::finish(
        llvm::BasicBlock* const first, const refusal_t refusal, const calling_t& calling ) {
        auto* const checks{ label( "checks" ) };

        llvm::IRBuilder<>{ m_entry }.CreateBr( checks );

        start( checks );

        for ( const auto& n : calling.m_on_null ) {
            auto* const null{ label( "null" ) };
            auto* const other{ label( "other" ) };

            fork( m_b.CreateICmpEQ( argument( n.m_argument ), konst( 0, 64 ) ), null, other );
            start( null );

            if ( n.m_function.empty( ) )
                refuse( );
            else
                hand_over( n.m_function );

            start( other );
        }

        jump( first );
        start( m_refuse );

        if ( refusal ) {
            give( { .m_rax = always( konst( *refusal, 64 ), 64 ) } );
        }
        else {
            // the original body (k_fallback) gets the call with unchanged arguments and answers by running the VM
            hand_over( k_fallback );
        }

        mark_left_blocks( );

        for ( auto* const block : m_labels )
            if ( block->getParent( ) == nullptr && !block->use_empty( ) )
                return std::unexpected( "a branch goes to a block that has no code" );

        drop_unstarted( );
        return { };
    }

    void c_code::drop_unstarted( ) {
        for ( auto* const block : m_labels )
            if ( block->getParent( ) == nullptr ) {
                block->insertInto( m_f );

                if ( block->use_empty( ) )
                    block->eraseFromParent( );
            }

        m_labels.clear( );
    }

} // namespace devmp::devirt::codegen
