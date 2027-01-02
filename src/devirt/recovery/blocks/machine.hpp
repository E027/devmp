#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/x64/instruction.hpp"
#include "arch/x64/machine.hpp"
#include "arch/x64/registers.hpp"
#include "binary/address.hpp"
#include "binary/unwinding.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/state.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/fault_frame.hpp"
#include "devirt/vmprotect/stack_pointer.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/demanded.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/value.hpp"
#include "symbolic/solver/values.hpp"

namespace devmp::devirt::recovery::blocks {

    using emulation::call_site_t;
    using emulation::no_return_t;

    /// @brief whether the word at @p at is a register kept for one of the handlers in @p inside, see
    ///        c_static_machine::enter_handler. the function itself has no memory there
    [[nodiscard]] bool is_kept_for( std::span< const handling_t > inside, binary::c_address at ) noexcept;

    /// @brief a function the path is in, as it looks from a call it has made or an instruction of it that fails
    struct caller_t {
        binary::c_address      m_place{ };
        binary::c_address      m_frame{ }; ///< the address that a handler of the function is given
        binary::c_address      m_end{ };   ///< where its own return address is
        arch::x64::c_registers m_gpr{ };   ///< k_none: unknown

        decltype( state_t::m_xmm ) m_xmm{ };
    };

    /// @brief runs the code of a function symbolically, straight from the image and without a recorded run
    /// @note its stack is at a fixed address. so whatever the VM keeps there is a number, its bytecode pointer and key
    ///       too, and the VM folds away on its own. accesses to any other memory become effects, and reading there
    ///       gives a new symbol. what was never written, in the stack or in a register, reads as garbage: a value that
    ///       nothing may depend on
    class c_static_machine final : public arch::x64::c_machine_base {
    public:
        /// @param callees knows which functions of the program are called like any other. null: every call is followed,
        ///        and one that leaves the program is an error
        /// @param no_return what is already known to never return
        c_static_machine(
            symbolic::c_arena&          arena,
            const emulation::c_program& image,
            vmprotect::c_callees*       callees,
            no_return_t                 no_return );

        /// @brief others can access @p what as soon as the function has it, not only when it gives an address away.
        ///        needed if one path gives the address away and joins another one that does it later
        void share_early( const shared_t& what ) noexcept { m_shares_early = what; }

        /// @brief see manner_t::m_keeps_addresses
        void keep_addresses( const bool keeps ) noexcept { m_keeps_addresses = keeps; }

        /// @brief the function has a second result, so whatever it ends in a jump to has one too
        void give_second( const bool gives ) noexcept { m_gives_second = gives; }

        /// @brief whether an address that the VM had left in the frame was dropped
        [[nodiscard]] bool forgets_addresses( ) const noexcept { return m_forgets_addresses; }

        /// @brief whether some path makes a call that no new code can make, see vmprotect::why_not_called
        [[nodiscard]] bool refuses_call( ) const noexcept { return m_refuses_call; }

        /// @brief the state at the entry of the function at @p at: arguments, preserved registers and garbage
        [[nodiscard]] state_t entered( binary::c_address at );

        /// @brief goes on from @p state and appends everything done from here on to @p effects
        void resume( state_t state, std::vector< model::effect_t >& effects );

        [[nodiscard]] state_t state( ) const;

        /// @brief the instruction at rip. null if there is no code
        [[nodiscard]] const arch::x64::instruction_t* fetch( );

        /// @brief what has to be decided before @p dec can run
        [[nodiscard]] std::optional< choice_t > undecided( const arch::x64::instruction_t& dec );

        /// @brief @p state for the case that @p c has its value number @p k
        [[nodiscard]] state_t decide( state_t state, const choice_t& c, std::size_t k );

        /// @brief runs @p dec, the instruction at rip, and moves on. a conditional branch has to be decided before
        void step( const arch::x64::instruction_t& dec );

        /// @brief does a call of the function at @p function, with @p gpr in the registers and the return address on
        ///        top of the stack. goes on behind the call
        void call_inside( binary::c_address function, const arch::x64::c_registers& gpr );

        /// @brief why the path cannot be followed any further. empty if it can
        [[nodiscard]] const std::string& error( ) const noexcept { return m_error; }

        /// @brief the expression that would have to be a number for the path to go on. k_none if that is not the reason
        [[nodiscard]] symbolic::id_t blamed( ) const noexcept { return m_blamed; }

        /// @brief the address that the symbol @p name was read from. k_none if it is a number, or was not read at all
        [[nodiscard]] symbolic::id_t address_of( const std::string& name ) const;

        /// @brief the condition @p e == @p value. constants in @p e go to the other side, so that addresses in the
        ///        stack are compared by their distance and the result does not say where the stack is
        [[nodiscard]] symbolic::id_t equals( symbolic::id_t e, std::uint64_t value );

        /// @brief whether the function has returned
        [[nodiscard]] bool returned( ) const noexcept { return m_returned; }

        /// @brief how the program ended here, for example in a call that does not return. none if it goes on
        /// @note thrown means that only a cleanup step has ended. the exception goes on
        [[nodiscard]] arch::e_trap ended_by( ) const noexcept { return m_ended_by; }

        /// @brief whether @p value is kept for later: a register of the caller, or a return address
        /// @param saved symbols that stand for such values, see context_t::m_saved
        [[nodiscard]] bool is_saved( symbolic::id_t value, const std::set< std::string >& saved ) const;

        /// @brief a call that turned out never to return, although that was not known. the path has ended with it
        [[nodiscard]] const std::optional< call_site_t >& learned( ) const noexcept { return m_learned; }

        /// @brief whether the last step went somewhere: a jump, call or return, or a branch, taken or not
        [[nodiscard]] bool jumped( ) const noexcept { return m_jumped; }

        /// @brief the memory for the frame of the function, if the last step was the first one to use it. none if
        ///        addresses of the VM are kept in there
        [[nodiscard]] const std::optional< emulation::taken_frame_t >& taken_frame( ) const noexcept {
            return m_taken_frame;
        }

        [[nodiscard]] const std::vector< choice_t >& open( ) const noexcept { return m_now.m_open; }

        [[nodiscard]] binary::c_address rip( ) const noexcept { return m_now.m_rip; }

        [[nodiscard]] binary::c_address bytecode( ) const noexcept { return m_now.m_bytecode; }

        [[nodiscard]] const shared_t& shared( ) const noexcept { return m_now.m_shared; }

        [[nodiscard]] const reserve_t& reserved( ) const noexcept { return m_now.m_reserve; }

        [[nodiscard]] const std::vector< handling_t >& handling( ) const noexcept { return m_now.m_handling; }

        /// @brief where the calls made so far return to, without tail calls
        [[nodiscard]] const std::set< binary::c_address >& returns( ) const noexcept { return m_returns; }

        /// @brief where the function may go on if an effect throws
        struct caught_t {
            std::size_t m_effect{ }; ///< its index in the effects given to resume
            state_t     m_state{ };
        };

        /// @brief these places for all effects since the last call of this, in the order of
        ///        c_effect_tree::node_t::m_caught
        [[nodiscard]] std::vector< caught_t > take_caught( ) noexcept { return std::exchange( m_caught, { } ); }

        /// @brief ends the handling of an exception if the path has just reached an __except block. from there on it is
        ///        plain code of the function, with the exception code in rax
        void go_on_in_function( );

        /// @brief the calls that have not returned yet
        [[nodiscard]] const std::vector< open_call_t >& open_calls( );

        /// @brief the next places in the bytecode, by the symbols that stood for them before they were decided on
        [[nodiscard]] const std::unordered_map< std::string, symbolic::id_t >& chosen_places( ) const noexcept {
            return m_chosen;
        }

        /// @brief whether @p e can only be a value of the program: a number that is no address in the image, something
        ///        given or read, or computed from that. pointers to functions look like this even when they are encoded
        ///        (EncodePointer), while the VM always goes by addresses in the image
        /// @param foreign symbols that stand for such values. any other variable of a join may be an address of the VM
        [[nodiscard]] bool is_foreign( symbolic::id_t e, const std::set< std::string >& foreign ) const;

        /// @brief the lowest address in the stack that @p e can be in the state @p s. none if it is no such address
        [[nodiscard]] std::optional< lowest_place_t > lowest_place( symbolic::id_t e, const state_t& s );

        /// @brief where the frame of the function begins in @p s. null if that is not known
        [[nodiscard]] binary::c_address frame_in( const state_t& s ) const;

        /// @brief whether a call made by the VM may return to @p address. the protector also leaves addresses of its
        ///        own pieces on the stack, nothing returns there
        [[nodiscard]] bool may_come_back( binary::c_address address ) const;

        [[nodiscard]] bool is_code( binary::c_address address ) const;

        [[nodiscard]] const emulation::c_program& image( ) const noexcept { return m_image; }

        /// @brief the stack pointer. the path cannot go on if that is no number
        [[nodiscard]] binary::c_address rsp( );

        [[nodiscard]] symbolic::id_t garbage( std::uint8_t size );

        /// @brief flags that nothing is known about
        [[nodiscard]] arch::x64::flags_t any_flags( );

        /// @brief every flag of @p s as an expression of its own, k_none if the flags are unknown
        [[nodiscard]] arch::x64::flags_t flags_in( const state_t& s );

        // arch::x64::c_machine
        [[nodiscard]] symbolic::c_value read( const arch::x64::operand_t& op, std::uint16_t bits ) override;
        void                            write( const arch::x64::operand_t& op, symbolic::c_value value ) override;

        void write_register( arch::x64::gpr_view_t view, symbolic::c_value value ) override;

        [[nodiscard]] bool has_upper( ) const noexcept override { return true; }

        [[nodiscard]] symbolic::c_value read_xmm( std::uint8_t reg, std::uint8_t half ) override;
        void write_xmm( std::uint8_t reg, std::uint8_t half, symbolic::c_value value ) override;

        [[nodiscard]] symbolic::c_value condition( arch::x64::e_condition cond ) override;
        [[nodiscard]] bool              assume( symbolic::c_value condition ) override;

        void move_rsp( std::int64_t delta ) override;
        void lea( const arch::x64::operand_t& dst, const arch::x64::operand_t& mem ) override;
        void push( symbolic::c_value value ) override;
        [[nodiscard]] symbolic::c_value pop( ) override;
        void                            push_flags( ) override;
        void                            pop_flags( ) override;

        void jump( const arch::x64::instruction_t& dec ) override;
        void call( const arch::x64::instruction_t& dec ) override;
        void ret( std::int64_t extra ) override;
        void unmodelled( const arch::x64::instruction_t& dec ) override;

        /// @brief @p cell as one of the value it is a piece of: a saved register may be read and written again
        ///        together with bytes beside it
        [[nodiscard]] arch::x64::byte_cell_t in_whole( const arch::x64::byte_cell_t& cell );

    private:
        /// @brief what matters about a section of the image
        struct section_t {
            bool m_constant{ }; ///< it cannot be written
            bool m_code{ };
            bool m_protector{ }; ///< it holds the VM and its bytecode, not code of the program
        };

        /// @brief a read from an address that is no number
        struct read_t {
            symbolic::id_t m_address{ symbolic::k_none };
            std::uint8_t   m_size{ };
        };

        /// the jump tables, see tables.cpp
        class c_tables;

        [[nodiscard]] const section_t* section_at( std::uint64_t address, std::uint8_t size ) const;

        /// @brief whether the @p size bytes at @p address cannot be written. the code of the VM is among them
        [[nodiscard]] bool constant_at( std::uint64_t address, std::uint8_t size ) const;

        /// @brief the bytes at @p at, as many as the longest instruction has. empty if there is no code
        [[nodiscard]] std::span< const std::uint8_t > code_at( binary::c_address at ) const;

        /// @brief how the program ends if @p at has an instruction that is there for that. none if it has another one
        [[nodiscard]] arch::e_trap trap_at( binary::c_address at, std::size_t length ) const;

        /// @brief collects the words in which the prologue of @p function saves registers
        void find_save_slots( binary::c_rva function );

        /// @param because see blamed( )
        void fail( std::string why, symbolic::id_t because = symbolic::k_none );

        // values

        [[nodiscard]] std::optional< std::uint64_t > number( const symbolic::id_t e ) const {
            return m_arena.constant_of( e );
        }

        /// @brief @p e, or the number that was decided for it
        [[nodiscard]] symbolic::id_t decided( symbolic::id_t e );

        /// @brief every value @p e can have on this path. none if there are more than @p most
        [[nodiscard]] std::optional< std::vector< std::uint64_t > > values_of(
            symbolic::id_t e, std::size_t most, std::size_t nodes = symbolic::solver::k_nodes_for_values ) const;

        /// @brief the one value of @p e, whatever its symbols are. none if there is no such value, or it is not found
        [[nodiscard]] std::optional< std::uint64_t > always( symbolic::id_t e ) const;

        /// expressions by the ones they stand for
        using memo_t = std::unordered_map< symbolic::id_t, symbolic::id_t >;

        /// @brief what is too hard for the solver
        enum class e_unsolved : std::uint8_t {
            by_unknown,     ///< divisions and products of two unknown values
            by_numbers_too, ///< products with a constant as well
        };

        /// @brief @p e with an unknown in place of everything of kind @p which. what is true of it is true of @p e
        [[nodiscard]] symbolic::id_t generalized( symbolic::id_t e, e_unsolved which );

        /// @brief now that @p e is decided: the conditions of choices in it that can only have one value because of
        ///        that. the VM computes its key and other things by the same conditions
        /// @note also adds to @p state what the decision says about the condition that chose @p e
        [[nodiscard]] memo_t decided_with( state_t& state, symbolic::id_t e );

        /// @brief @p v, or k_none if it is garbage
        [[nodiscard]] symbolic::id_t unless_garbage( symbolic::id_t v ) const;

        // what to decide before an instruction

        [[nodiscard]] symbolic::id_t address_of( const arch::x64::operand_t& op );

        /// @brief @p e as another expression plus a number. of choices that are decided only the chosen side is left
        [[nodiscard]] std::pair< symbolic::id_t, std::uint64_t > without_choices( symbolic::id_t e ) const;

        /// @brief if @p address is either in the stack or not: what decides that
        [[nodiscard]] std::optional< choice_t > stack_or_not( symbolic::id_t address ) const;

        /// @brief whether @p e was computed from an address in the stack
        [[nodiscard]] bool from_the_stack( symbolic::id_t e ) const;

        /// @brief all the addresses in the stack that @p e can be. none if there are too many or others among them
        [[nodiscard]] std::optional< std::vector< std::uint64_t > > places( symbolic::id_t e ) const;

        /// @brief what has to be decided before the memory operands of @p dec have known addresses
        [[nodiscard]] std::optional< choice_t > undecided_address( const arch::x64::instruction_t& dec );

        /// @brief if @p dec divides: whether that raises an exception
        [[nodiscard]] std::optional< choice_t > undecided_division( const arch::x64::instruction_t& dec );

        /// @brief all the places in code or constant data that @p e can be. none if it is a number or anything else
        [[nodiscard]] std::optional< choice_t > place_of_code( symbolic::id_t e );

        /// @brief the choice among m_open that @p e depends on
        [[nodiscard]] std::optional< choice_t > open_in( symbolic::id_t e ) const;

        /// @brief if @p e was read from a jump table: its entry
        [[nodiscard]] std::optional< choice_t > entry_in( symbolic::id_t e );

        /// @brief the same if nothing limits the index. takes the entries around the start of the table for as long as
        ///        they lead to code, because a compiler that knows all the values of an index does not check it
        /// @note none if there is no end to them, at the start or at the end
        [[nodiscard]] std::optional< choice_t > uncounted_entry_in( symbolic::id_t e );

        /// @brief where @p dec goes, if it goes by a register or returns. k_none for any other instruction
        [[nodiscard]] symbolic::id_t goes_to( const arch::x64::instruction_t& dec );

        // single instructions

        /// @brief what is not 0 as long as the repeated instruction @p dec goes on. k_none if it does not repeat
        [[nodiscard]] symbolic::id_t goes_on_repeating( const arch::x64::instruction_t& dec );

        /// @brief one repetition of @p dec. for cmps and scas the check that follows it is a step of its own
        void repeat( const arch::x64::instruction_t& dec );

        /// @brief the conditions for the division @p dec to raise an exception: the divisor is 0, the quotient too wide
        [[nodiscard]] std::array< symbolic::id_t, 2 > no_result( const arch::x64::instruction_t& dec );

        [[nodiscard]] arch::e_trap trap_of_division( const arch::x64::instruction_t& dec );

        /// @brief whether @p dec changes memory in one step for other threads. xchg does that without a prefix
        [[nodiscard]] bool is_atomic( const arch::x64::instruction_t& dec );

        /// @brief runs @p dec, which is_atomic. its read and its write become one effect
        void change_at_once( const arch::x64::instruction_t& dec );

        /// @brief keeps @p dec as an instruction: an effect that computes new symbols. returns false if that is not
        ///        possible, then nothing has changed
        bool compute( const arch::x64::instruction_t& dec );

        /// @brief runs cpuid like the emulator does, for the reason given at load_of_loader. false if the program has
        ///        no loader or it is not known what is asked
        [[nodiscard]] bool answer_cpuid( );

        /// @brief whether @p dec shuffles bytes by an unknown index. as an expression each of them is a choice of 16
        [[nodiscard]] bool chooses_bytes( const arch::x64::instruction_t& dec );

        /// @brief reads the memory operand of @p dec into a register that is free, and makes @p code take it from
        ///        there. none if there is no way to encode that
        [[nodiscard]] std::optional< model::effect_t::held_t > read_apart(
            const arch::x64::instruction_t& dec, std::vector< std::uint8_t >& code );

        /// @brief the upper half of the xmm register @p r, as an input of a computing effect
        [[nodiscard]] symbolic::id_t upper_half( std::uint8_t r );

        /// @brief puts new symbols into everything that @p by writes, and lists them in @p effect
        void name_results( model::effect_t& effect, const arch::x64::instruction_t& by );

        /// @brief half @p half of the register ymm@p reg, see read_xmm
        [[nodiscard]] symbolic::id_t& half_at( std::uint8_t reg, std::uint8_t half );

        void move_x87( const arch::x64::instruction_t& dec );
        void push_x87( const arch::x64::instruction_t& dec );

        /// @brief runs @p code, which converts a number between two formats. it goes in and out in rax and rdx, and the
        ///        x87 stack is left as it was
        /// @param in k_none for a register that is not used
        [[nodiscard]] std::array< symbolic::id_t, 2 > compute_x87(
            std::span< const std::uint8_t > code, const std::array< symbolic::id_t, 2 >& in );

        // memory

        [[nodiscard]] symbolic::id_t load( symbolic::id_t address, std::uint8_t size );
        void                         store( symbolic::id_t address, symbolic::id_t value, std::uint8_t size );

        [[nodiscard]] symbolic::id_t load_stack( binary::c_address at, std::uint8_t size );
        void                         store_stack( binary::c_address at, symbolic::id_t value, std::uint8_t size );

        /// @brief a write to the stack at @p address, which is no number and is indexed from @p from
        void store_indexed(
            symbolic::id_t address, const lowest_place_t& from, symbolic::id_t value, std::uint8_t size );

        /// @brief a read from a fixed address outside of the stack
        [[nodiscard]] symbolic::id_t load_image( std::uint64_t at, std::uint8_t size );

        /// @brief a read from a place outside the image where only the VM looks if the program has a loader: the notes
        ///        which that has made there, and the build number of windows. none for any other address
        /// @note the VM compares what it finds on the computer with these notes, and computes its keys from both. so it
        ///       is constant here. if the function itself depends on the computer, the judge sees that on another one
        [[nodiscard]] std::optional< symbolic::id_t > load_of_loader( symbolic::id_t address, std::uint8_t size );

        /// @brief a read from any other memory. gives what is known to be there without reading it again
        [[nodiscard]] symbolic::id_t load_outside( symbolic::id_t address, std::uint8_t size );

        /// @brief a read of the data that windows keeps for the thread (gs). nothing here writes to it
        [[nodiscard]] symbolic::id_t load_of_thread( symbolic::id_t offset, std::uint8_t size );

        /// @brief a word from one of the places @p at in the stack, whose address is @p e, if all of them hold
        ///        addresses in the VM's code. the result is a symbol that has to be decided once the VM goes there
        [[nodiscard]] std::optional< symbolic::id_t > load_next_place(
            symbolic::id_t e, const std::vector< std::uint64_t >& at );

        /// @brief the word at @p at in the stack. k_none if it is not known
        [[nodiscard]] symbolic::id_t word_at( const binary::c_address at ) const {
            return m_now.m_stack.load( m_arena, at, sizeof( std::uint64_t ) );
        }

        /// @brief the same without what the VM adds when it writes a part of the word again
        [[nodiscard]] symbolic::id_t plain_word_at( const binary::c_address at ) {
            const auto e{ word_at( at ) };

            return e != symbolic::k_none ? m_demanded.whole( e ) : e;
        }

        /// @brief the word at @p at as a number
        [[nodiscard]] std::optional< std::uint64_t > number_at( const binary::c_address at ) const {
            return number( word_at( at ) );
        }

        /// @brief gives a value to all bytes at @p address in the stack that have none: from memory if that part is
        ///        shared, else garbage
        void fill_unwritten( binary::c_address address, std::uint8_t size );

        /// @brief a new effect for a read from @p address. it is not appended yet
        [[nodiscard]] model::effect_t reading( symbolic::id_t address, std::uint8_t size );

        /// @brief appends that effect and gives its value
        [[nodiscard]] symbolic::id_t read_outside( symbolic::id_t address, std::uint8_t size );

        /// @brief appends @p effect, a write or a call. nothing is known of the memory after it
        void append_change( model::effect_t effect );

        /// @brief appends @p effect, an access to memory that is not the function's own, along with what an exception
        ///        does if the access fails
        void append_access( model::effect_t effect );

        // the shared part of the stack, see shared_stack.cpp

        [[nodiscard]] bool is_shared( binary::c_address at ) const noexcept;

        /// @brief whether the byte at @p at belongs to something kept for later. a called function does not change it
        [[nodiscard]] bool is_saved( binary::c_address at );

        /// @brief somebody gets an address at @p place, so the stack is shared from there on. what is known to be in
        ///        that part is written to memory
        void share( const lowest_place_t& place );

        /// @brief appends writes for all that is known in the words from @p from to @p to
        void write_known( binary::c_address from, binary::c_address to );

        /// @brief appends a write of @p value if @p at is shared
        void write_shared( binary::c_address at, symbolic::id_t value, std::uint8_t size );

        /// @brief the stack of the function ends at @p rsp now. nothing below that belongs to anyone
        void raise_shared( binary::c_address rsp );

        /// @brief forgets what is known of the shared part, because somebody may have written there
        /// @param given arguments that may point to a buffer. a saved word is kept, but not if one of these points to
        ///        it: then it is something the VM has left there. the words the prologue saves registers in are no
        ///        buffers
        void lose_shared( std::span< const symbolic::id_t > given = { } );

        /// @brief whether the word at @p at is known to be an address in the stack
        [[nodiscard]] bool holds_address( binary::c_address at );

        /// @brief the function has taken the memory @p taken for its frame. what the VM had left there is gone
        void empty_frame( const vmprotect::c_stack_pointers::range_t& taken );

        /// @brief how a run of the function shows that it has taken @p taken and is here. none if no register points
        ///        there or to the bytecode
        [[nodiscard]] std::optional< emulation::taken_frame_t > taken_here(
            const vmprotect::c_stack_pointers::range_t& taken );

        /// @brief looks whether @p dec, which was just run, has moved the stack pointer that the VM keeps for the
        ///        function
        void follow_stack_pointer( const arch::x64::instruction_t& dec );

        /// @brief takes @p pointers for context_t::m_pointers from now on
        void set_pointers( const std::map< std::string, lowest_place_t >& pointers );

        /// @brief the lowest of all addresses in the stack that @p e was computed from
        [[nodiscard]] std::optional< lowest_place_t > stack_place_in( symbolic::id_t e );

        /// @brief whether memory at @p address may be the shared part. an address given to the function never is
        [[nodiscard]] bool may_be_shared( symbolic::id_t address ) const;

        /// @brief the same as the public one for the current state, with the frame at @p frame
        [[nodiscard]] std::optional< lowest_place_t > lowest_place( symbolic::id_t e, binary::c_address frame );

        [[nodiscard]] binary::c_address frame( ) const { return frame_at( m_now, m_gpr[ arch::k_rsp ] ); }

        /// @brief where the frame begins in the state @p of with @p rsp. null if that is not known
        [[nodiscard]] binary::c_address frame_at( const context_t& of, symbolic::id_t rsp ) const;

        /// @brief the address in the stack that @p address, which is no number, is indexed from. none if that does not
        ///        show
        [[nodiscard]] std::optional< lowest_place_t > indexed_from( symbolic::id_t address ) const;

        /// @brief whether @p address is certainly in the stack: it has no symbol that only may point there
        [[nodiscard]] bool is_in_frame( symbolic::id_t address ) const;

        // calls, see calls.cpp

        /// @brief if @p target is a function that is called, not followed: the effect for the call. the return address
        ///        is on top of the stack
        [[nodiscard]] std::optional< model::effect_t > callee( symbolic::id_t target );

        /// @brief whether a call that returns to @p back is the last thing the function or the current cleanup step
        ///        does
        [[nodiscard]] bool ends_with_call( symbolic::id_t back ) const;

        /// @brief what @p call is given: as many arguments as the function takes, but none from @p end on
        [[nodiscard]] std::vector< symbolic::id_t > arguments( const model::effect_t& call, binary::c_address end );

        void pass_xmms( model::effect_t& call );

        /// @brief whether @p call, which would return to @p returns_to, never does. also notes it as the last call made
        ///        from its depth of the stack
        [[nodiscard]] bool is_last( const model::effect_t& call, binary::c_address returns_to );

        void make_call( model::effect_t call );

        /// @brief puts new symbols into the results of @p call and garbage into everything else it may change
        /// @param is_end it is a tail call, so its results are those of the function
        void take_results( model::effect_t& call, bool is_end );

        /// @brief whether the caller may use what @p call leaves in the register of a second result
        [[nodiscard]] bool may_give_second( const model::effect_t& call ) const;

        /// @brief shares the part of the stack that @p call can access, through its arguments or in a handler that runs
        ///        if it throws
        /// @param frame rsp without the return address
        /// @param made_by the result of callers( )
        void give_frame( model::effect_t& call, binary::c_address frame, std::span< const caller_t > made_by );

        /// @brief ends the path if it runs through the padding behind a function into the next one, right after a call
        ///        and with its frame still on the stack. then that call does not return
        /// @note the protector translates such code as if it went on. its own code also lies over functions that it has
        ///       moved, but it does not run through padding to get there
        void detect_fall_through( );

        /// @brief notes that the last call made with the stack as high as @p rsp does not return, and ends the path.
        ///        false if there was no such call
        [[nodiscard]] bool learn_no_return( binary::c_address rsp );
        [[nodiscard]] bool learn_no_return( const emulation::call_site_t& call );

        /// @brief whether the VM says of itself that it is at @p place, which lies in another virtual function. the
        ///        last call does not return then, and only the code of that one happens to follow it. notes it and ends
        ///        the path
        /// @pre no frames of the running function belong to @p place
        [[nodiscard]] bool runs_into_another( binary::c_address place );

        /// @brief whether the VM jumps to @p to right after a call and finds nothing usable there. the VM runs the
        ///        whole function, and the protector has put a piece of its own in that place which does not enter the
        ///        VM
        [[nodiscard]] bool is_lost_behind_call( binary::c_rva to ) const;

        void go_to( symbolic::id_t target );
        void go_to_code( binary::c_address at );

        [[nodiscard]] bool handles_exceptions( binary::c_rva function );

        void lose_volatiles( const arch::c_register_set& changed );

        // exceptions, see handlers.cpp

        /// @brief who has made the call whose return address is on top of the stack: the innermost function first, the
        ///        recovered one or a handler of it last. empty if the unwind data does not lead there
        [[nodiscard]] std::vector< caller_t > callers( );

        /// @brief the same from @p of on. its frame is not known yet
        [[nodiscard]] std::vector< caller_t > callers_of( caller_t of );

        /// @brief the function that the failing instruction at rip belongs to, even if the VM runs it. none if the VM
        ///        does not show where it is
        [[nodiscard]] std::optional< caller_t > failing( );

        /// @brief works out what an exception does that comes out of @p effect, which was made in @p callers
        void find_unwinding( model::effect_t& effect, std::span< const caller_t > callers, binary::e_exception what );

        /// @brief what the function has in rbp at @p in. none if the unwind data does not say
        [[nodiscard]] std::optional< binary::c_address > frame_register( const caller_t& in ) const;

        /// @brief notes in @p effect that an exception out of it runs @p destructor with the frame at @p frame
        /// @return false if the new code cannot give the destructor what it needs
        [[nodiscard]] bool finds_destroyed(
            model::effect_t& effect, const binary::destructor_t& destructor, binary::c_address frame );

        /// @brief find_unwinding for an exception that the instruction itself raises instead of doing @p effect
        /// @return the function at that point. none if the exception does nothing in it
        [[nodiscard]] std::optional< caller_t > find_unwinding_of_failed( model::effect_t& effect );

        /// @brief ends the path with @p trap, raised by an instruction
        void raise( arch::e_trap trap );

        /// @brief notes the states in which the handlers of @p unwinding begin if the last effect throws, up to the
        ///        first cleanup step that is a part of the function
        /// @param by the function, with the address of the frame that a handler is given
        void note_handlers( std::span< const binary::unwinding_t > unwinding, const caller_t& by );

        /// @brief goes back to where the function was with only @p depth handlers around it, out of any call it had
        ///        made
        void unwind_to( std::size_t depth );

        /// @brief whether the path is in a cleanup step and not in a handler
        [[nodiscard]] bool is_in_step( ) const noexcept {
            return !m_now.m_handling.empty( ) && m_now.m_handling.back( ).is_step( );
        }

        /// @brief calls @p f for every register, and half of one, that calls preserve, except for rsp
        void for_each_kept( const auto& f );

        /// @brief puts these registers on the stack, and behind them the address a handler returns to. they have the
        ///        values they had at the call, and the function goes on with them after the handler
        /// @note windows keeps them somewhere else. on the stack they are part of the state, so they need no special
        ///       treatment where paths join
        void enter_handler( );

        /// @brief takes the same registers back from below @p rsp
        void take_kept( binary::c_address rsp );

        /// @brief the current handler returns the address at which the function goes on
        void leave_handler( );

        /// @brief the current cleanup step is done. the exception goes on, and the path ends
        void leave_step( );

        // memory taken by a size that is no number

        /// @brief if @p target is the function that touches the stack before memory is taken from it, and rax, the
        ///        size, is no number: does the call and makes the memory an effect
        [[nodiscard]] bool reserve( symbolic::id_t target );

        /// @brief whether the function at @p function does nothing but touch the stack down to the size in rax
        [[nodiscard]] bool is_stack_probe( binary::c_address function );

        /// @brief the same, tried with the size @p rax
        [[nodiscard]] bool leaves_all( binary::c_address function, std::uint64_t rax );

        /// @brief whether @p at is in the gap between the reserved memory and the frame. in the real stack they are
        ///        next to each other, so a write there went below rsp and into no memory of the function
        [[nodiscard]] bool is_in_no_memory( binary::c_address at ) const noexcept;

        /// @brief @p value, or the constant for it if it is an address in the reserved memory
        [[nodiscard]] symbolic::id_t placed( symbolic::id_t value );

        const emulation::c_program& m_image;
        vmprotect::c_callees*       m_callees{ };
        std::vector< section_t >    m_sections{ };

        // the function
        binary::c_address             m_entry{ };
        std::set< binary::c_address > m_save_slots{ };  ///< the words its prologue saves registers in
        bool                          m_unwinds{ };     ///< something happens in it when a call throws
        bool                          m_unwinds_any{ }; ///< also when an instruction raises the exception
        shared_t                      m_shares_early{ };
        bool                          m_keeps_addresses{ };
        bool                          m_gives_second{ };

        // the current state, along with the registers of the base class
        context_t                       m_now{ };
        std::vector< model::effect_t >* m_effects{ };
        std::vector< caught_t >         m_caught{ };

        // the current instruction
        binary::c_address      m_next{ };
        arch::x64::c_registers m_before{ }; ///< before it was run, which is what its addresses are computed from
        bool                   m_jumped{ };

        std::optional< emulation::taken_frame_t > m_taken_frame{ }; ///< by the last step

        // how the path has ended
        bool                         m_returned{ };
        arch::e_trap                 m_ended_by{ };
        std::string                  m_error{ };
        symbolic::id_t               m_blamed{ symbolic::k_none };
        std::optional< call_site_t > m_learned{ };

        // found on all paths
        no_return_t                                       m_no_return{ };
        std::set< binary::c_address >                     m_returns{ };
        std::unordered_map< std::string, read_t >         m_reads{ };  ///< by the symbol of the value
        std::unordered_map< std::string, symbolic::id_t > m_chosen{ }; ///< see chosen_places
        std::set< symbolic::id_t >                        m_builds{ }; ///< where the PEB has the build of windows
        bool                                              m_forgets_addresses{ };
        bool                                              m_refuses_call{ };

        // numbers of the next symbols
        std::size_t m_loads{ };
        std::size_t m_garbage{ };
        std::size_t m_calls_made{ };

        // on trial, see c_tables::leads_nowhere
        bool                               m_on_trial{ };    ///< tables are taken as they are found
        std::optional< binary::c_address > m_stack_limit{ }; ///< what the thread says about its stack

        // what was already worked out
        symbolic::c_demanded                                          m_demanded;
        vmprotect::c_fault_frames                                     m_fault_frames{ m_image };
        std::unordered_map< std::uint64_t, arch::x64::instruction_t > m_decoded{ };
        std::unordered_map< binary::c_address, bool >                 m_handles_exceptions{ };
        std::map< binary::c_address, bool >                           m_probes{ }; ///< see is_stack_probe
        memo_t                                                        m_placed{ }; ///< depends on m_now.m_reserve

        /// see stack_place_in. depends on m_now.m_pointers
        std::unordered_map< symbolic::id_t, std::optional< lowest_place_t > > m_stack_places{ };
    };

} // namespace devmp::devirt::recovery::blocks
