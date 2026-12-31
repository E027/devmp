#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/DerivedTypes.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <map>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/trap.hpp"
#include "binary/unwinding.hpp"
#include "devirt/codegen/ir_writer.hpp"

namespace devmp::devirt::codegen {

    /// @brief an integer in the generated code together with an i1 that says whether it is known. that is the constant
    ///        true if it always is
    struct value_t {
        llvm::Value* m_value{ };
        unsigned     m_bits{ };
        llvm::Value* m_valid{ };
    };

    /// @brief whether @p v is the constant true
    [[nodiscard]] bool is_true( const llvm::Value* v );

    /// @brief moves the xmm arguments of calls (c_code::pass) right in front of the calls, once @p module is finished
    /// @note variables that exception handlers read are stored before a call as well, through the same registers. so
    ///       the order cannot be left to the code generator of LLVM
    void settle_passed( llvm::Module& module );

    /// @brief the name of a value from c_code::unset that @p module still uses, none if its answers hang on none
    [[nodiscard]] std::optional< std::string > unset_in( const llvm::Module& module );

    /// @brief one function of a module, block by block, built with IRBuilder: `i64 @name( i64 rcx, i64 rdx, i64 r8, i64
    ///        r9 )`, with more arguments or no result as @ref calling_t says, its variables in the entry block, and the
    ///        block every refusal goes to
    class c_code {
    public:
        c_code( llvm::Module& module, const std::string& name, const calling_t& calling );

        c_code( const c_code& ) = delete;

        c_code& operator=( const c_code& ) = delete;

        c_code( c_code&& ) = delete;

        c_code& operator=( c_code&& ) = delete;

        /// see label: a block that was never started belongs to no function yet
        ~c_code( ) { drop_unstarted( ); }

        [[nodiscard]] llvm::IRBuilderBase& b( ) { return m_b; }

        [[nodiscard]] std::size_t count( ) const { return m_count; }

        [[nodiscard]] llvm::Value* argument( const std::size_t k ) const {
            return m_given[ k < arch::c_calling_convention::k_registers ? k : k + m_home ];
        }

        [[nodiscard]] llvm::IntegerType* type( const unsigned bits ) const {
            return llvm::IntegerType::get( m_context, bits );
        }

        [[nodiscard]] llvm::Constant* konst( std::uint64_t v, unsigned bits ) const;

        [[nodiscard]] llvm::Value* yes( ) { return m_b.getTrue( ); }

        [[nodiscard]] llvm::Value* no( ) { return m_b.getFalse( ); }

        /// @brief a value that is always known
        [[nodiscard]] value_t always( llvm::Value* const v, const unsigned bits ) { return { v, bits, yes( ) }; }

        /// @brief a new block, which joins the function when it is started. so blocks appear in the order they are
        ///        written
        llvm::BasicBlock* label( std::string_view what );

        void start( llvm::BasicBlock* block );

        [[nodiscard]] llvm::BasicBlock* at( ) const { return m_b.GetInsertBlock( ); }

        void jump( llvm::BasicBlock* const to ) { m_b.CreateBr( to ); }

        void fork( llvm::Value* const condition, llvm::BasicBlock* const yes, llvm::BasicBlock* const no ) {
            m_b.CreateCondBr( condition, yes, no );
        }

        void refuse( ) { jump( m_refuse ); }

        /// @brief refuses unless @p condition holds
        void require( llvm::Value* condition );

        /// @brief a variable of @p bits, initially 0. without that LLVM may assume any value, and drop a division by it
        llvm::Value* slot( unsigned bits );

        llvm::Value* both( llvm::Value* a, llvm::Value* b );

        /// @brief @p v zero-extended or cut to @p bits
        llvm::Value* as( const value_t& v, const unsigned bits ) {
            return m_b.CreateZExtOrTrunc( v.m_value, type( bits ) );
        }

        /// @brief the lowest bit of @p v: how the model reads a condition
        llvm::Value* bit( const value_t& v ) { return as( v, 1 ); }

        /// @brief whether @p v is not zero
        llvm::Value* nonzero( const value_t& v ) {
            return m_b.CreateICmpNE( v.m_value, llvm::ConstantInt::get( v.m_value->getType( ), 0 ) );
        }

        llvm::Value* pointer( llvm::Value* const address ) { return m_b.CreateIntToPtr( address, m_b.getPtrTy( ) ); }

        /// @brief the address of what its caller has @p offset past the return address
        ///        (calling_t::m_arguments_in_place)
        [[nodiscard]] llvm::Value* of_caller( const std::uint64_t offset ) {
            return m_b.CreateAdd( m_return_place, konst( offset, 64 ) );
        }

        /// @brief the address this function returns to
        llvm::Value* returns_to( ) {
            return m_b.CreatePtrToInt(
                m_b.CreateIntrinsic( llvm::Intrinsic::returnaddress, { }, { m_b.getInt32( 0 ) } ), m_b.getInt64Ty( ) );
        }

        /// @brief where @p offset of what gs points at is
        llvm::Value* of_thread( llvm::Value* const offset ) {
            constexpr unsigned k_gs{ 256 }; ///< the address space LLVM reaches through it

            return m_b.CreateIntToPtr( offset, m_b.getPtrTy( k_gs ) );
        }

        /// @brief stands for the value called @p name, which nothing gives. the code may be written with it, but is
        ///        only good if LLVM finds that no answer hangs on it, see unset_in
        /// @note that is so where the protector decides by a register it knows nothing about, and goes on the same way
        ///       on both sides
        [[nodiscard]] value_t unset( std::string_view name, unsigned bits );

        /// @param fails the read may end the program on some input, so it must not be moved or removed
        llvm::Value* load( llvm::Value* const pointer, const unsigned bits, const bool fails = false ) {
            return m_b.CreateAlignedLoad( type( bits ), pointer, llvm::Align{ }, fails );
        }

        void store( llvm::Value* const value, llvm::Value* const pointer, const bool fails = false ) {
            m_b.CreateAlignedStore( value, pointer, llvm::Align{ }, fails );
        }

        /// @brief an atomic change of memory at @p pointer. returns the old value
        llvm::Value* change( llvm::AtomicRMWInst::BinOp how, llvm::Value* value, llvm::Value* pointer );

        /// @brief an atomic change that only happens if the old value is @p was. returns the old value and whether it
        ///        was
        [[nodiscard]] std::pair< llvm::Value*, llvm::Value* > change_if(
            llvm::Value* was, llvm::Value* value, llvm::Value* pointer );

        /// @brief the halves of an xmm register, low one first. null if any value will do
        using vector_t = std::array< llvm::Value*, 2 >;

        /// @brief joins and splits the halves of a register
        /// @note LLVM would like a second xmm register for this. if the function has to keep all of them, it is done
        ///       through memory
        [[nodiscard]] llvm::Value* whole( const vector_t& halves );
        [[nodiscard]] vector_t     halves_of( llvm::Value* whole );

        /// @brief the results of a function, as far as calling_t says that it returns them
        struct results_t {
            value_t                  m_rax{ };
            std::optional< value_t > m_second{ }; ///< calling_t::m_returns_second, none if this path has no such result
            vector_t                 m_xmm0{ };   ///< calling_t::m_returns_floating
        };

        void give( const results_t& results );

        /// @brief the program ends here, by @p trap with @p code
        void end_by( arch::e_trap trap, const value_t& code );

        /// @brief the image's first byte (k_image), declared on first use
        llvm::Constant* image( );

        /// @brief the image's byte at @p offset
        llvm::Constant* image_at( const std::uint64_t offset ) {
            return llvm::ConstantExpr::getInBoundsGetElementPtr( m_b.getInt8Ty( ), image( ), konst( offset, 64 ) );
        }

        /// @brief any value: what is there does not matter
        [[nodiscard]] value_t anything( const unsigned bits ) {
            return always( llvm::UndefValue::get( type( bits ) ), bits );
        }

        /// of memory( ). enough for the widest vectors, because the original may have aligned its frame for them
        static constexpr std::uint64_t k_memory_alignment{ 64 };

        /// @brief @p size bytes of aligned stack memory for the whole function. its pages are touched from the top
        ///        down, because the system grows a stack page by page
        /// @param holds the initial value of every byte, none for anything
        /// @param alignment of the first byte
        llvm::Value* memory(
            std::uint64_t                 size,
            std::optional< std::uint8_t > holds     = { },
            llvm::Align                   alignment = llvm::Align::Constant< k_memory_alignment >( ) );

        /// @brief takes @p size more bytes of the stack, like alloca, and stores their address in the slot @p at. they
        ///        last until the function returns or reserves again. pages and @p holds as for memory( )
        void reserve( llvm::Value* size, llvm::Value* at, std::optional< std::uint8_t > holds );

        [[nodiscard]] llvm::Value* address_of( llvm::Constant* const pointer ) {
            return m_b.CreatePtrToInt( pointer, m_b.getInt64Ty( ) );
        }

        /// @brief the function writes to variables of the image, so LLVM must not take their contents for constant
        void image_changes( ) { llvm::cast< llvm::GlobalVariable >( image( ) )->setConstant( false ); }

        /// @brief the function calls others, so an exception may pass through it
        /// @note it uses no xmm registers of its own. a floating-point value may pass through it unnoticed, to the
        ///       first function it calls or from the last one back to the caller, and has to survive
        void calls_out( ) {
            m_f->removeFnAttr( llvm::Attribute::NoUnwind );
            m_f->addFnAttr( llvm::Attribute::NoImplicitFloat );
        }

        /// @brief the address the image has in @p slot
        [[nodiscard]] llvm::Value* function_at( llvm::Constant* const slot ) {
            return m_b.CreateLoad( m_b.getPtrTy( ), slot );
        }

        /// @brief the handlers around the current code, outermost first. the last entry may be a cleanup step that is
        ///        part of the function instead (binary::destructor_t::is_part)
        using inside_t = std::vector< llvm::FuncletPadInst* >;

        /// @brief the following code is inside @p handlers
        void be_inside( inside_t handlers );

        [[nodiscard]] const inside_t& inside( ) const noexcept { return m_inside; }

        /// @brief whether the current code is in a cleanup step
        [[nodiscard]] bool is_in_step( ) const noexcept {
            return !m_inside.empty( ) && llvm::isa< llvm::CleanupPadInst >( m_inside.back( ) );
        }

        /// @brief leaves the innermost handler and goes on after it
        /// @return the handler, for @ref given_by
        llvm::CatchPadInst* leave_handler( );

        /// @brief the exception code, which is in rax where the function goes on after @p handler, an __except
        [[nodiscard]] llvm::Value* given_by( llvm::CatchPadInst* handler );

        /// @brief ends the current cleanup step. the exception goes on as the last call of @ref unwind_with said
        void leave_step( );

        /// @brief code that an exception leads to, a handler or a cleanup step
        struct handler_t {
            std::size_t   m_code{ };       ///< identifies the code. any number will do
            std::uint32_t m_number{ };     ///< the number that the exception handler of the program knows it by
            bool          m_has_object{ }; ///< the caught object is copied to the beginning of memory( )
            binary::c_rva m_condition{ };  ///< binary::catch_t::condition

            /// offset in memory( ) of the frame that it gets, none if it does not use it
            std::optional< std::uint64_t > m_frame{ };
        };

        /// @brief where the code of a handler begins
        /// @note code that is reached through several handlers is written once for each of them, because in LLVM a
        ///       block belongs to one handler
        struct handler_code_t {
            inside_t          m_inside{ }; ///< what it is in
            llvm::BasicBlock* m_block{ };  ///< to be started by the caller. it stays the same from call to call
        };

        /// @brief the frame of the function, in which cleanup steps find the objects to destroy
        struct given_frame_t {
            llvm::Value* m_at{ };

            /// from this offset on it is the memory of the caller, if arguments stay in place
            /// (calling_t::m_arguments_in_place)
            std::uint64_t m_callers{ ~std::uint64_t{ } };
        };

        /// @brief exceptions out of the following calls go through @p steps, which destroy objects in @p frame. without
        ///        steps they go on to the caller
        /// @param handlers those of the try blocks in order, up to and including the first step that is part of the
        ///        function. what follows after that step is given at its end
        /// @return the beginning of each of them, in the same order
        std::vector< handler_code_t > unwind_with(
            std::span< const binary::unwinding_t > steps,
            std::span< const handler_t >           handlers,
            const given_frame_t&                   frame );

        /// @brief lists the following calls in the tables of the exception handler, with nothing to destroy
        void destroy_nothing( );

        /// @brief the steps given to @ref unwind_with run for every exception, not only for thrown ones
        void destroy_on_any( );

        /// @brief the following instructions may raise an exception themselves, up to @ref have_not_failed or the end
        ///        of the function. it goes the way that @ref unwind_with set last. not meant for calls
        void may_fail( );

        /// @brief ends what @ref may_fail began
        void have_not_failed( );

        /// @brief marks the block just started as one that may fail. LLVM itself only looks for reads, writes and calls
        ///        when it makes the tables
        void mark_failing( );

        /// @brief a function called
        struct callee_t {
            llvm::Value* m_at{ };

            /// it has to return here. it is called and not jumped to, even as the last thing
            bool m_returns{ };

            bool m_gives_second{ }; ///< it has a second result, and that is used
        };

        /// @brief the results of a call, null for those it does not have
        struct left_t {
            llvm::Value* m_rax{ };
            llvm::Value* m_second{ };
            vector_t     m_xmm0{ };
        };

        /// @brief a call of @p callee with @p arguments
        left_t call( const callee_t& callee, const std::vector< llvm::Value* >& arguments );

        /// @brief the low halves of the xmm registers an argument may be in
        using low_xmms_t = arch::register_arguments_t< llvm::Value* >;

        /// @brief ends the function with a jump to @p callee, after its own frame is gone
        /// @return false if that is not possible: @p callee takes more arguments than this function got, or this one
        ///        has registers to restore
        [[nodiscard]] bool end_with( llvm::Value* callee, std::vector< llvm::Value* > arguments );

        /// @brief passes @p xmms to the next call
        void pass( const low_xmms_t& xmms );

        /// @brief the same with @p xmms as arguments, and with xmm0 as a result
        left_t call( const callee_t& callee, const std::vector< llvm::Value* >& arguments, const low_xmms_t& xmms );

        /// @brief these registers on entry to the function. has to be called before anything else is put into the entry
        ///        block
        [[nodiscard]] low_xmms_t entry_xmms( );

        /// @brief inserts one computing instruction as machine code
        /// @param in the registers it reads with their values, 64 bits or a vector of two
        /// @param out the registers it writes with the types of the results. flags have the names LLVM gives them
        ///        ("@ccz")
        [[nodiscard]] std::vector< llvm::Value* > compute(
            std::span< const std::uint8_t >                              code,
            const std::vector< std::pair< std::string, llvm::Value* > >& in,
            const std::vector< std::pair< std::string, llvm::Type* > >&  out );

        /// @brief constant data number @p k, which the module carries. made on first use
        llvm::Constant* data( std::size_t k, const std::vector< std::uint8_t >& bytes );

        /// @brief passes the call on to function @p name with the same arguments
        void hand_over( const std::string& name );

        /// @brief completes the function: the entry block does the checks of @p calling and goes to @p first, and the
        ///        refusal block ends as @p refusal says
        /// @return an error if a branch goes to a block that was never started
        std::expected< void, std::string > finish(
            llvm::BasicBlock* first, refusal_t refusal, const calling_t& calling );

    private:
        using builder_t = llvm::IRBuilder< llvm::ConstantFolder, llvm::IRBuilderCallbackInserter >;

        /// @brief an empty block for exceptions to go to
        [[nodiscard]] llvm::BasicBlock* landing_block( );

        /// @brief the parent of code that is inside the first @p depth handlers of m_inside
        [[nodiscard]] llvm::Value* parent( std::size_t depth );

        /// @brief a landing block that passes the exception on to @p next, or to the caller if that is null. its work
        ///        goes in front of its terminator
        [[nodiscard]] llvm::CleanupPadInst* landing_pad( llvm::Value* parent, llvm::BasicBlock* next );

        /// @brief a block that calls @p destructor, a separate function, for an object in @p frame and passes the
        ///        exception on to @p next, or to the caller if that is null
        [[nodiscard]] llvm::BasicBlock* landing(
            const binary::destructor_t& destructor,
            llvm::Value*                parent,
            const given_frame_t&        frame,
            llvm::BasicBlock*           next );

        /// @brief a block that has the program's exception handler destroy the object caught before and passes the
        ///        exception on to @p next, or to the caller if that is null
        [[nodiscard]] llvm::BasicBlock* landing_done_with( llvm::Value* parent, llvm::BasicBlock* next );

        /// @brief the filter of the program with the symbol @p name
        [[nodiscard]] llvm::Constant* filter_named( const std::string& name );

        /// @brief whether the program's handler chooses by scopes, like the one for C, and not by types, like the one
        ///        for C++
        [[nodiscard]] bool goes_by_scopes( ) const noexcept;

        struct landing_t {
            llvm::BasicBlock*                m_block{ };
            inside_t                         m_pads{ };
            std::vector< llvm::BasicBlock* > m_begins{ }; ///< the code behind each pad, still to be started
        };

        /// @brief the landing of a try block with @p handlers. exceptions that none of them catches go to @p next
        [[nodiscard]] landing_t landing(
            std::span< const handler_t > handlers, llvm::Value* parent, llvm::BasicBlock* next );

        /// @brief the description of @p handler for the program's exception handler, in the form LLVM expects
        [[nodiscard]] std::vector< llvm::Value* > catch_arguments( const handler_t& handler );

        /// @brief a filter that calls @p filter with the frame at offset @p frame in memory( )
        [[nodiscard]] llvm::Value* with_frame( binary::c_rva rva, llvm::Value* filter, std::uint64_t frame );

        /// @brief the landing of a cleanup step that is part of the function
        [[nodiscard]] landing_t landing( llvm::Value* parent );

        /// @brief makes the call, as an invoke where @ref unwind_with asks for one. the code goes on after it
        llvm::CallBase* make_call(
            llvm::Type* result, const callee_t& callee, const std::vector< llvm::Value* >& arguments );

        /// @brief an empty piece of assembly that LLVM believes to read @p in from the registers @p names and to return
        ///        new values there. it fixes values in registers and keeps the order of what comes before and after
        /// @param r11 its value if the assembly reads r11. with null it writes r11, which is then the last value
        ///        returned
        std::vector< llvm::Value* > pinned(
            llvm::IRBuilderBase&                b,
            std::vector< llvm::Value* >         in,
            std::span< const std::string_view > names,
            llvm::Value*                        r11 );

        /// @brief reads r11 on entry, before anything is computed and before any argument is used
        void take_r11( );

        /// @brief reads the arguments on the stack in place
        void take_in_place( std::span< const std::string > arguments );

        [[nodiscard]] llvm::FixedVectorType* xmm_type( ) { return llvm::FixedVectorType::get( m_b.getInt64Ty( ), 2 ); }

        /// @brief the return type for a result in rax, with a @p second one and one in xmm0 (@p floating) if asked for
        [[nodiscard]] llvm::Type* results_type( bool second, bool floating );

        /// @brief returns the result of @p call, the last one of the function
        void give_back( llvm::CallInst* call );

        /// @brief puts @p values into the registers @p names and restores r11 if the function keeps it. the last thing
        ///        before the end of the function
        std::vector< llvm::Value* > with_r11(
            const std::vector< llvm::Value* >& values, const std::vector< std::string_view >& names );

        /// @brief the following code has left the blocks that exceptions reached through @p landing
        void leave_blocks( llvm::BasicBlock* landing );

        /// @brief makes every @ref leave_blocks known to LLVM. done at the end, because LLVM leaves one block at a time
        ///        and all of them have to exist
        void mark_left_blocks( );

        /// @brief gives every block an owner. blocks that were never started are erased if nothing leads to them, and
        ///        otherwise put into the function, which is refused and thrown away then
        void drop_unstarted( );

        llvm::Module&                    m_module;
        llvm::LLVMContext&               m_context;
        bool                             m_returns{ };
        bool                             m_returns_floating{ };
        bool                             m_returns_second{ };
        bool                             m_keeps_xmms{ };
        const char*                      m_handler{ }; ///< calling_t::m_handler
        std::size_t                      m_count{ };   ///< instructions built (before m_b, which counts them)
        builder_t                        m_b;
        llvm::FunctionType*              m_type{ };
        llvm::Function*                  m_f{ };
        llvm::Value*                     m_r11{ };   ///< its value on entry, if the function keeps it
        std::size_t                      m_home{ };  ///< how many arguments only stand for the home area
        std::vector< llvm::Value* >      m_given{ }; ///< the arguments as the code reads them
        llvm::BasicBlock*                m_entry{ };
        llvm::Value*                     m_return_place{ }; ///< the address of the return address, null until needed
        llvm::Value*                     m_whole_stack{ };  ///< rsp before any reserve( )
        llvm::BasicBlock*                m_refuse{ };
        std::vector< llvm::BasicBlock* > m_labels{ };
        llvm::BasicBlock*                m_landing{ }; ///< where exceptions of the next calls go, null for none

        inside_t m_inside{ };

        /// the bundles for calls inside a handler. m_b only refers to them
        std::vector< llvm::OperandBundleDef > m_bundles{ };

        llvm::AllocaInst* m_memory{ };           ///< see memory
        bool              m_memory_is_shared{ }; ///< other functions of the module know its address

        /// @brief how exceptions go on from the current handler. calls with the same route share one
        struct ending_t {
            llvm::Value*                       m_around{ };
            std::vector< binary::unwinding_t > m_steps{ };
            std::vector< std::size_t >         m_code{ }; ///< handler_t::m_code of each handler on the way

            [[nodiscard]] auto operator<=>( const ending_t& ) const = default;
        };

        std::map< ending_t, landing_t > m_landings{ };

        /// @brief a place where the code leaves blocks
        struct left_blocks_t {
            llvm::BranchInst* m_end{ };     ///< leads to what comes after them
            llvm::BasicBlock* m_landing{ }; ///< where exceptions went before
            llvm::Value*      m_around{ };  ///< the handler they are in, see parent
        };

        std::vector< left_blocks_t > m_left_blocks{ };
        bool                         m_may_fail{ }; ///< between may_fail and have_not_failed

        llvm::Constant*                                    m_image{ };
        std::unordered_map< std::size_t, llvm::Constant* > m_data{ };
    };

} // namespace devmp::devirt::codegen
