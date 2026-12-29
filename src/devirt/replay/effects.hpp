#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/memory.hpp"
#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/replay/heads.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    /// @brief whether the symbol @p name stands for a leftover: a value that a register or a word of the stack held by
    ///        accident, neither made by the function nor given to it
    [[nodiscard]] bool is_leftover( std::string_view name ) noexcept;

    /// @brief the prefix of the symbols for what call number @p call left in the registers. the name of the register
    ///        follows it
    [[nodiscard]] std::string left_prefix( std::size_t call );

    /// @brief the symbol for what that call left in the flags register
    [[nodiscard]] std::string left_flags( std::size_t call );

    /// @brief collects the effects of a run while it is walked: calls, and reads and writes of memory others can see
    /// @note nothing is assumed about a called function. whatever memory it could reach is read again after it, and the
    ///       frame is private until its address gets out
    class c_effects {
    public:
        using registers_t = std::array< symbolic::id_t, arch::k_gpr_count >;
        using xmms_t      = std::array< symbolic::id_t, 2 * arch::k_xmm_count >; ///< per half: 2 * register + half

        /// @param heads the places where runs are cut
        /// @param arrivals where @p run arrives at such places, in order
        c_effects(
            symbolic::c_arena&              arena,
            const emulation::c_program&     image,
            const emulation::call_result_t& run,
            c_heads&                        heads,
            std::span< const arrival_t >    arrivals );

        /// @brief the xmm registers on entry to the function
        [[nodiscard]] const xmms_t& entry_xmms( ) const noexcept { return m_entry; }

        /// @brief whether the @p size bytes at @p at are memory that others can see at this point
        [[nodiscard]] bool has( binary::c_address at, std::uint8_t size ) const noexcept;

        /// @brief whether they belong to the frame of the function, and called functions may change it by now
        [[nodiscard]] bool in_frame( binary::c_address at, std::uint8_t size ) const noexcept;

        /// @brief notes the new @p rsp. everything below it is dead and is removed from @p cells
        void stack_at( const binary::c_address rsp, arch::x64::c_memory& cells ) {
            // a piece of the VM that is run on its own may have its frame above the entry already
            if ( const auto to{ std::min( rsp, emulation::c_emulator::k_entry_rsp ) }; m_shared && to > m_frame )
                raise_frame( to, cells );
        }

        /// @brief forgets the frame in @p cells except for what a push saved there
        void lose_frame( arch::x64::c_memory& cells );

        /// @brief the value of a read: what is known to be there, or else a new symbol, which is added to @p bind
        /// @param address the address as an expression, @p at in this run
        /// @param was the value the run read
        [[nodiscard]] symbolic::id_t load(
            symbolic::id_t        address,
            binary::c_address     at,
            std::uint8_t          size,
            std::uint64_t         was,
            std::size_t           path_before,
            symbolic::bindings_t& bind );

        void store(
            symbolic::id_t    address,
            binary::c_address at,
            std::uint8_t      size,
            symbolic::id_t    value,
            std::uint64_t     was,
            std::size_t       path_before );

        /// @brief notes a push of @p value to @p at. compilers save registers this way and the VM its own words, so a
        ///        called function has no business there
        void pushed( binary::c_address at, symbolic::id_t value );

        /// @brief whether @p value, written at @p at, is a return address: an address in the VM's code, or one behind a
        ///        call in the program's. the VM may put it there with a move
        [[nodiscard]] bool is_return_address( binary::c_address at, symbolic::id_t value ) const;

        /// @brief notes a read of the stack. a pushed word counts as saved until it is read. after that the function
        ///        may keep a variable there
        void read( binary::c_address at, std::uint8_t size );

        /// @brief notes a write that is no push
        void written( binary::c_address at, std::uint8_t size );

        /// @brief records the next call, of the function at @p target. afterwards the registers it may change hold new
        ///        symbols, bound in @p bind to their values in @p after, and @p cells has lost everything it may have
        ///        written to
        void call(
            symbolic::id_t        target,
            registers_t&          registers,
            xmms_t&               xmms,
            const arch::gprs_t&   after,
            std::size_t           path_before,
            arch::x64::c_memory&  cells,
            symbolic::bindings_t& bind );

        /// @brief a symbol for the flags after the last call
        [[nodiscard]] symbolic::id_t flags_left( symbolic::bindings_t& bind );

        /// @brief whether step @p step is an arrival
        [[nodiscard]] bool arrives_at( const std::size_t step ) const noexcept {
            return m_visits < m_arrivals.size( ) && m_arrivals[ m_visits ].m_step == step;
        }

        /// @brief begins a new piece of the run here. from now on the state consists of symbols of this visit, bound in
        ///        @p bind to the values of the run (@p real for registers)
        void arrive(
            registers_t&          registers,
            xmms_t&               xmms,
            const arch::gprs_t&   real,
            std::size_t           path_before,
            arch::x64::c_memory&  cells,
            symbolic::bindings_t& bind );

        /// @brief the run ends with a failed access at @p at in its last step
        void end_at( const binary::c_address at ) noexcept { m_end = at; }

        [[nodiscard]] std::optional< binary::c_address > ends_at( ) const noexcept { return m_end; }

        /// @brief the same address as an expression
        void set_end( const symbolic::id_t address ) noexcept { m_end_address = address; }

        [[nodiscard]] symbolic::id_t end_address( ) const noexcept { return m_end_address; }

        /// @brief the values, in this run, of the symbols made at arrivals
        [[nodiscard]] const symbolic::bindings_t& state( ) const noexcept { return m_state; }

        /// @brief the finished description of the run. leftovers are still in its values, as symbols that is_leftover
        ///        recognises
        /// @param path the path condition of the walk
        /// @param halves xmm0 at the end
        [[nodiscard]] model::effect_run_t finish(
            std::vector< symbolic::id_t > path, symbolic::id_t rax, std::span< const symbolic::id_t, 2 > halves );

        /// @brief why the run cannot be described, empty if it can
        [[nodiscard]] const std::string& error( ) const noexcept { return m_error; }

        /// @brief the values, in this run, of the symbols made for reads
        [[nodiscard]] const symbolic::bindings_t& loaded( ) const noexcept { return m_loaded; }

        /// @brief the values, in this run, of the symbols for what calls left in registers
        [[nodiscard]] const symbolic::bindings_t& left( ) const noexcept { return m_left; }

        /// @brief forgets the stack from @p begin to @p end: nothing there belongs to the function
        void forget_stack( binary::c_address begin, binary::c_address end, arch::x64::c_memory& cells );

    private:
        std::optional< binary::c_address > m_end{ };
        symbolic::id_t                     m_end_address{ symbolic::k_none };

        /// @brief what the last write or read showed to be at a place
        struct known_t {
            symbolic::id_t    m_address{ };
            binary::c_address m_at{ };
            std::uint8_t      m_size{ };
            symbolic::id_t    m_value{ };
        };

        [[nodiscard]] bool is_pushed( binary::c_address at, std::uint8_t size ) const;

        /// @brief adds the store @p e to the effects
        void record_store( model::effect_t e );

        /// @brief whether a write of @p size bytes at @p address may overwrite @p k
        [[nodiscard]] bool may_change( const known_t& k, symbolic::id_t address, std::uint8_t size ) const;

        /// @brief turns what the function stored in its frame from @p from to @p to into writes, because others can see
        ///        it from now on
        void write_frame(
            binary::c_address from, binary::c_address to, std::size_t path_before, arch::x64::c_memory& cells );

        /// @brief the same for @p size bytes at @p at as one write
        /// @return false if the function did not store all of them, or if some of them were saved by a push
        bool write_word( binary::c_address at, std::uint8_t size, std::size_t path_before, arch::x64::c_memory& cells );

        void raise_frame( binary::c_address to, arch::x64::c_memory& cells );

        /// @brief pushed words from @p frame on that save nothing become ordinary memory of the frame, which a called
        ///        function may read and write
        void release( binary::c_address frame, std::size_t path_before, arch::x64::c_memory& cells );

        /// @brief whether @p value is what the caller had in a register that functions must preserve
        [[nodiscard]] bool is_callers( symbolic::id_t value ) const;

        /// @brief whether a pushed @p value is worth saving. the leftover of a register that need not be preserved is
        ///        not
        [[nodiscard]] bool is_worth_saving( symbolic::id_t value ) const;

        /// @brief whether @p value, pushed to @p at, is the return address of a call in the program's own code
        [[nodiscard]] bool returns_to_program( binary::c_address at, symbolic::id_t value ) const;

        /// @brief whether the byte at @p at belongs to a word that a push saved and whose address nobody got. called
        ///        functions leave it alone. the same goes for the return address of a function that is still running,
        ///        even if a variable of the VM contains its address by accident
        [[nodiscard]] bool is_saved( binary::c_address at ) const;

        /// @brief notes that called functions can get hold of @p value
        void give( std::uint64_t value );

        /// @brief the effect for the next call, none if it is not clear which function is at @p target
        [[nodiscard]] std::optional< model::effect_t > callee( symbolic::id_t target ) const;

        /// @brief argument @p k of the next call, one that is passed on the stack. k_none if the function put nothing
        ///        there
        [[nodiscard]] symbolic::id_t stack_argument(
            std::size_t k, std::size_t path_before, arch::x64::c_memory& cells, symbolic::bindings_t& bind );

        /// @brief from now on called functions can reach the frame down to @p frame, so it is treated as shared memory
        void share_frame( binary::c_address frame, std::size_t path_before, arch::x64::c_memory& cells );

        /// @brief puts new symbols into the registers that the next call may change
        void leave_registers(
            registers_t& registers, xmms_t& xmms, const arch::gprs_t& after, symbolic::bindings_t& bind );

        struct arriving_t;

        /// @brief what part @p part of the state holds after the arrival
        /// @param value what it held before, k_none for a leftover
        /// @param real its value in the run
        [[nodiscard]] symbolic::id_t arrived(
            arriving_t& at, std::size_t part, symbolic::id_t value, std::optional< std::uint64_t > real );

        void arrive_memory( arriving_t& at, arch::x64::c_memory& cells );

        /// @brief the return addresses among the pushed words, each with its place
        [[nodiscard]] std::vector< std::pair< binary::c_address, std::uint64_t > > returns(
            const arch::x64::c_memory& cells ) const;

        /// @brief the bytes at @p at before step @p step, as far as the accesses of the run show them
        [[nodiscard]] std::uint64_t seen_at( binary::c_address at, std::uint8_t size, std::size_t step ) const;

        /// @brief whether @p e contains only inputs of the function, so that it means the same everywhere in the run
        [[nodiscard]] bool is_of_inputs( symbolic::id_t e );

        /// @brief whether the function computed @p value, the upper half of xmm register @p r. the register then holds
        ///        a vector
        [[nodiscard]] bool has_upper_half( std::size_t r, symbolic::id_t value ) const;

        /// @brief the low half of xmm register @p k as an argument, k_none if the register was not touched since the
        ///        entry or the last call
        [[nodiscard]] symbolic::id_t xmm_argument( std::size_t k, symbolic::id_t value );

        symbolic::c_arena&                           m_arena;
        const emulation::c_program&                  m_image;
        std::span< const emulation::access_t >       m_accesses{ };
        std::span< const emulation::outside_call_t > m_calls{ };
        c_heads&                                     m_heads;
        std::span< const arrival_t >                 m_arrivals{ };
        std::size_t                                  m_visits{ };
        symbolic::bindings_t                         m_state{ };
        symbolic::c_arena::eval_memo_t               m_values{ }; ///< in the run
        std::unordered_map< symbolic::id_t, bool >   m_of_inputs{ };

        /// the variables of the program and of the system
        std::vector< std::pair< binary::c_address, binary::c_address > > m_ranges{ };
        binary::c_address      m_frame{ };  ///< where the frame given away begins, now
        bool                   m_given{ };  ///< the address of the frame got out
        bool                   m_shared{ }; ///< and a call was made since then
        bool                   m_lost{ };   ///< see lose_frame, since the last call
        std::vector< known_t > m_known{ };

        /// the lasting stores to the frame by their address: the index of each effect
        std::multimap< binary::c_address, std::size_t > m_stores{ };
        std::unordered_set< binary::c_address >         m_pushed{ };  ///< bytes put there by a push
        std::unordered_set< binary::c_address >         m_read{ };    ///< the pushed words read since
        std::unordered_set< binary::c_address >         m_returns{ }; ///< the pushed words with returns_to_program

        /// the pushed word that contains each byte
        std::unordered_map< binary::c_address, binary::c_address > m_word_of{ };

        /// words of the shared frame that hold is_callers values. being there does not make them arguments
        std::unordered_set< binary::c_address > m_callers{ };
        std::unordered_set< binary::c_address > m_pointed{ }; ///< words of the frame whose address got out
        xmms_t                                  m_entry{ };
        xmms_t               m_there{ }; ///< the xmm registers as the program's entry or the last call left them
        std::size_t          m_loads{ };
        symbolic::bindings_t m_loaded{ };
        symbolic::bindings_t m_left{ };
        std::size_t          m_made_calls{ };
        std::string          m_error{ };
        model::effect_run_t  m_run{ };
    };

} // namespace devmp::devirt::replay
