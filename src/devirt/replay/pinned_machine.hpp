#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "arch/x64/machine.hpp"
#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "binary/pe/image.hpp"
#include "devirt/replay/consumption.hpp"
#include "devirt/replay/walk.hpp"
#include "devirt/vmprotect/stack_pointer.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/value.hpp"

namespace devmp::devirt::replay {

    /// @brief executes the steps of a recorded run symbolically. values are expressions, but every address is the one
    ///        of the run. if the address depends on the inputs, that becomes a condition of the path
    /// @note a step begins with enter and begin. then the branch or the repetition is taken, and execute does the rest
    class c_pinned_machine final : public arch::x64::c_machine_base {
    public:
        /// @param values of the symbols in the run. those of called functions are added
        c_pinned_machine(
            symbolic::c_arena&          arena,
            const emulation::c_program& image,
            const pinned_seed_t&        seed,
            symbolic::bindings_t&       values );

        /// @param at the number of the step in the walk
        /// @param accesses those of the step
        /// @param next where the run went from here, none if it ended
        /// @note rsp gets its real value at each step. otherwise a value that rsp was added to would depend on every
        ///       push and pop before it
        void enter(
            const emulation::step_t&               step,
            std::uint32_t                          at,
            std::span< const emulation::access_t > accesses,
            std::optional< binary::c_address >     next );

        /// @brief begins with the instruction of the step, and reports its reads to m_effects
        /// @param dec has to live until the next step
        void begin( const arch::x64::instruction_t& dec );

        /// @brief a new piece of the run begins here
        void arrive( std::size_t path_before );

        /// @brief the step is a call of a function outside of the program. @p after is the first step behind it
        void call_outside( const emulation::step_t& after );

        /// @brief adds the condition of a conditional branch to the path, for the side @p went_to
        /// @return false if the model is certain that the other side is taken
        [[nodiscard]] bool took_branch( const arch::x64::instruction_t& dec, binary::c_address went_to );

        /// @brief whether @p dec does anything. rep movs and rep stos do not if rcx is 0
        /// @note a run records one step per repetition. each adds one condition to the path: rcx is 0, is 1, or is not
        ///       0
        [[nodiscard]] bool took_repetition( const arch::x64::instruction_t& dec );

        /// @brief the run ends here because the access of @p dec at @p at fails
        void end_at( const arch::x64::instruction_t& dec, binary::c_address at );

        /// @brief whether @p dec orders memory for other threads: a fence, or a locked change
        /// @note the stack does not count, no other thread uses it
        [[nodiscard]] bool is_atomic( const arch::x64::instruction_t& dec ) const;

        /// @brief whether @p dec writes through a segment, which nothing in the model's memory is
        [[nodiscard]] bool writes_to_thread( const arch::x64::instruction_t& dec ) const;

        /// @brief whether @p dec gets the answer that it got in the run. true for cpuid and rdtsc in an image whose
        ///        loader has run in the emulator
        /// @note the code there compares the processor with what the loader has found, and by the time it picks the
        ///       part of the image to verify next. in any other image the new code executes these instructions itself
        [[nodiscard]] bool has_known_answer( const arch::x64::instruction_t& dec );

        /// @brief sets the registers that @p dec writes to their values in @p after, the registers of the next step
        void take_answer( const arch::x64::instruction_t& dec, const arch::gprs_t& after );

        /// @param does_something the answer of took_repetition
        void execute( const arch::x64::instruction_t& dec, bool does_something );

        [[nodiscard]] std::span< const emulation::access_t > accesses( ) const noexcept { return m_accesses; }

        /// @brief what this step has stored at @p at, null if it did not store there
        [[nodiscard]] const arch::x64::byte_cell_t* stored( binary::c_address at ) const;

        /// @brief a byte that this step has stored only in the model, not in the run
        [[nodiscard]] std::optional< binary::c_address > stored_alone( ) const;

        /// @brief makes the byte at @p at unknown
        void forget( const binary::c_address at ) { m_cells.store_byte( at, { m_arena.unknown( 1 ), 0 } ); }

        /// @brief notices when @p dec has moved the stack pointer of the function
        /// @param after the registers of the next step
        void follow_stack_pointer( const arch::x64::instruction_t& dec, const arch::gprs_t& after );

        /// @brief forgets what is in a frame that was just taken, before @p dec can use it
        void empty_frame( const arch::x64::instruction_t& dec );

        /// @brief forgets the frame if this step has stored in it at an address that may be different in other runs
        void lose_frame( );

        /// @brief moves the final state to @p out. the machine must not be used after that
        void finish( pinned_result_t& out );

        [[nodiscard]] symbolic::c_value read( const arch::x64::operand_t& op, std::uint16_t want_bits ) override;
        void                            write( const arch::x64::operand_t& op, symbolic::c_value value ) override;
        void lea( const arch::x64::operand_t& dst_op, const arch::x64::operand_t& m ) override;
        void push( symbolic::c_value pushed ) override;
        [[nodiscard]] symbolic::c_value pop( ) override;
        void                            push_flags( ) override;
        void                            pop_flags( ) override;
        [[nodiscard]] bool              assume( symbolic::c_value condition ) override;

        // the run has decided where to go. these only add what has to be true for that to the path
        void jump( const arch::x64::instruction_t& dec ) override;
        void call( const arch::x64::instruction_t& dec ) override;
        void ret( std::int64_t extra ) override;

        /// @note the address of a store still becomes a condition of the path. without that, other inputs could store
        ///       somewhere else, and the model would keep an old value there
        void unmodelled( const arch::x64::instruction_t& dec ) override;

    private:
        /// @brief the cells of one size from m_first to m_last, both included
        struct cells_t {
            binary::c_address m_first{ };
            binary::c_address m_last{ };
        };

        /// @brief notes the registers that the address of @p op is made of
        void take_registers_of( const arch::x64::operand_t& op );

        /// @brief the address of @p op in the run, and notes that it was taken from there
        [[nodiscard]] binary::c_address take_address( const arch::x64::operand_t& op );

        /// @brief notes what an access through a symbolic pointer takes from the run. inside of a region this is only
        ///        the region and the alignment, anywhere else the address
        void take_pointer( const arch::x64::operand_t& op, binary::c_address at, std::uint8_t size, bool is_write );

        /// @brief notes the registers that the walk begins with, except those that @p seed has expressions for
        void take_first_registers( const pinned_seed_t& seed );

        void take_gpr( const std::size_t r ) { m_taken.gpr( r, m_registers[ r ] ); }

        /// @brief the access of this step that covers these bytes and has a value, null if there is none
        [[nodiscard]] const emulation::access_t* access_at(
            binary::c_address at, std::uint8_t size, bool is_write ) const;

        /// @brief what the run has read or written there in this step
        [[nodiscard]] std::optional< std::uint64_t > recorded(
            binary::c_address at, std::uint8_t size, bool is_write ) const;

        /// @brief adds the condition that @p e has the value @p real to the path, unless it is a constant
        /// @param counter counts these conditions
        void pin_value( symbolic::id_t e, std::uint64_t real, std::uint32_t& counter );

        [[nodiscard]] binary::c_address stack_top( ) const { return binary::c_address{ m_registers[ arch::k_rsp ] }; }

        /// @brief the address of @p op in the run. if it is symbolic, it becomes a condition of the path
        [[nodiscard]] binary::c_address pin_address( const arch::x64::operand_t& op );

        /// @brief whether the address of the current access has fs or gs in it
        [[nodiscard]] bool is_in_segment( ) const;

        /// @brief the address of @p op in the run
        [[nodiscard]] binary::c_address address_in_run( const arch::x64::operand_t& op ) const;

        /// @brief the address of @p op as an expression, none if it is a constant
        [[nodiscard]] std::optional< symbolic::id_t > symbolic_pointer( const arch::x64::operand_t& op );

        /// @brief the same, with a constant for @p at if it is one
        [[nodiscard]] symbolic::id_t address_of( const arch::x64::operand_t& op, binary::c_address at );

        [[nodiscard]] const region_t* region_of( binary::c_address at, std::uint8_t size ) const;

        [[nodiscard]] bool in_whole_region( binary::c_address at ) const;

        /// @brief all cells that an access at @p at may reach with another pointer: those of its region with the same
        ///        alignment. none if it is in no region, or if there are too many
        [[nodiscard]] std::optional< cells_t > region_cells( binary::c_address at, std::uint8_t size ) const;

        /// @brief all values of pointer @p e, if these are a few addresses in the stack, as for a local array
        /// @param at the one in the run, has to be among them
        [[nodiscard]] std::optional< std::vector< binary::c_address > > stack_addresses(
            symbolic::id_t e, binary::c_address at, std::uint8_t size ) const;

        /// @brief the section with these bytes, null if they are not in the image or may change
        [[nodiscard]] const binary::pe::section_t* constant_section( binary::c_address at, std::uint8_t size ) const;

        /// @brief whether @p e is a place in the image plus something else, like an entry of a table
        [[nodiscard]] bool from_the_image( symbolic::id_t e ) const;

        /// @brief whether these bytes are in the page that the call sets up, see set_constant_memory
        [[nodiscard]] bool in_set_up_page( binary::c_address at, std::uint8_t size ) const;

        /// @brief whether pointer @p e is at one of @p cells
        [[nodiscard]] symbolic::id_t at_a_cell( symbolic::id_t e, const cells_t& cells, std::uint8_t size );
        [[nodiscard]] symbolic::id_t is_at( symbolic::id_t e, binary::c_address at );

        void assume_at_a_cell( symbolic::id_t e, const cells_t& cells, std::uint8_t size );

        /// @brief whether all of these bytes were stored
        [[nodiscard]] bool holds( binary::c_address at, std::uint8_t size ) const;

        /// @brief the bytes there, for an access that the run has not made. unknown if neither the walk nor the image
        ///        nor an earlier read has them
        [[nodiscard]] symbolic::id_t memory_at( binary::c_address at, std::uint8_t size );

        /// @brief what this step loads from there. bytes that the walk has not stored are those of the run
        [[nodiscard]] symbolic::id_t run_load( binary::c_address at, std::uint8_t size );

        /// @brief whether m_effects follows the memory there
        [[nodiscard]] bool of_program( binary::c_address at, std::uint8_t size ) const;

        [[nodiscard]] symbolic::id_t program_load( symbolic::id_t address, binary::c_address at, std::uint8_t size );
        void program_store( symbolic::id_t address, binary::c_address at, std::uint8_t size, symbolic::id_t value );

        /// @brief load and store for instructions that move rsp
        [[nodiscard]] symbolic::id_t stack_load( binary::c_address at );
        void                         stack_store( binary::c_address at, symbolic::id_t value );

        void cell_store( binary::c_address at, symbolic::id_t value, std::uint8_t size );

        [[nodiscard]] symbolic::id_t value_of( const arch::x64::operand_t& op, std::uint16_t want_bits );
        [[nodiscard]] symbolic::id_t value_in_memory( const arch::x64::operand_t& op, std::uint8_t size );

        /// @brief reads through pointer @p e as a choice between all cells it may be at
        [[nodiscard]] symbolic::id_t value_in_region(
            symbolic::id_t e, binary::c_address at, const cells_t& cells, std::uint8_t size );
        [[nodiscard]] symbolic::id_t chosen_cell( symbolic::id_t e, const cells_t& cells, std::uint8_t size );

        /// @brief the same for a pointer into the page of the call, which also has inputs in it
        [[nodiscard]] symbolic::id_t value_in_page( symbolic::id_t e, binary::c_address at, std::uint8_t size );

        /// @brief what the page itself has at @p e. an access that is partly in a region has no value, the page does
        ///        not know the inputs
        [[nodiscard]] symbolic::id_t page_load( symbolic::id_t e, std::uint8_t size );

        /// @brief reads constant data of the image through pointer @p e, none if @p at is not in such data
        [[nodiscard]] std::optional< symbolic::id_t > value_in_constants(
            symbolic::id_t e, binary::c_address at, std::uint8_t size );

        /// @brief the same as a choice between constants, if there are only a few places that @p e can be at
        [[nodiscard]] std::optional< symbolic::id_t > one_of_few( symbolic::id_t e, std::uint8_t size );

        void store( const arch::x64::operand_t& op, symbolic::id_t value );
        void store_in_memory( const arch::x64::operand_t& op, symbolic::id_t value );

        /// @brief stores through pointer @p e to all places it may be at. false if they are not known
        [[nodiscard]] bool store_everywhere(
            symbolic::id_t e, binary::c_address at, symbolic::id_t value, std::uint8_t size );

        /// @brief puts @p stored to @p to if pointer @p e is there. otherwise the old value stays
        /// @param at where the pointer is in this run
        void store_if_there(
            symbolic::id_t e, binary::c_address at, binary::c_address to, symbolic::id_t stored, std::uint8_t size );

        /// @brief goes to the target of an indirect jump or call. false if nothing was assumed about it
        bool follow_target( const arch::x64::instruction_t& dec );

        /// @brief adds the condition that @p target is @p next to the path. if a function outside of the program begins
        ///        there, @p target is kept for its call instead, and the result is false
        bool to_target( symbolic::id_t target, binary::c_address next );

        const emulation::c_program& m_image;

        arch::x64::c_memory         m_cells{ };
        vmprotect::c_stack_pointers m_stack_pointers{ };

        // the current step
        arch::gprs_t                           m_registers{ }; ///< before it, in the run
        std::span< const emulation::access_t > m_accesses{ };
        std::vector< binary::c_address >       m_stored{ }; ///< every byte that the model has stored
        binary::c_address                      m_address{ };
        std::uint8_t                           m_length{ };
        std::optional< binary::c_address >     m_next{ }; ///< where the run went from here

        std::vector< symbolic::id_t >* m_path{ };          ///< see pinned_seed_t::m_path_constraints
        std::span< const region_t >    m_regions{ };       ///< see pinned_seed_t::m_regions
        bool                           m_page_in_cells{ }; ///< see pinned_seed_t::m_page_in_cells

        // conditions of the path, by what they are about
        std::uint32_t m_address_pins{ };
        std::uint32_t m_target_pins{ };
        std::uint32_t m_rsp_pins{ };

        c_effects*            m_effects{ };                 ///< see pinned_seed_t::m_effects
        bool                  m_frame_lost{ };              ///< see lose_frame
        symbolic::id_t        m_called{ symbolic::k_none }; ///< the address of the function that is called next
        symbolic::bindings_t& m_values;

        bool m_flags_of_caller{ }; ///< the flags are still those from before the call

        c_consumption_log m_taken;
    };

} // namespace devmp::devirt::replay
