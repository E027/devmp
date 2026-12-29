#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>

#include "arch/trap.hpp"
#include "binary/address.hpp"
#include "binary/pe/image.hpp"
#include "binary/unwinding.hpp"
#include "emulation/caller.hpp"
#include "emulation/processor/machine.hpp"

namespace devmp::emulation {

    /// @brief thrown when the tables do not say what an exception does at some place, or the stack is not as they
    ///        describe it
    struct passage_error_t : std::runtime_error {
        using std::runtime_error::runtime_error;
    };

    /// @brief exception code of a throw compiled by MSVC
    inline constexpr std::uint32_t k_cxx_exception{ 0xE06D'7363 };

    /// @brief destructors, filters and handlers run this far below the rsp at the exception. the analysis assumes the
    ///        same distance, so that addresses in their stack agree. the real one is much larger
    inline constexpr std::uint64_t k_handler_depth{ 29 * sizeof( std::uint64_t ) };

    /// @brief exception code of an instruction that ends a run by @p trap, 0 if it raises nothing
    [[nodiscard]] constexpr std::uint32_t code_of( const arch::e_trap trap ) noexcept {
        switch ( trap ) {
            case arch::e_trap::breakpoint:      return 0x8000'0003;
            case arch::e_trap::undefined:       return 0xC000'001D;
            case arch::e_trap::read:
            case arch::e_trap::write:           return 0xC000'0005;
            case arch::e_trap::divide:          return 0xC000'0094;
            case arch::e_trap::divide_overflow: return 0xC000'0095;
            default:                            return 0;
        }
    }

    /// @brief a call that throws
    struct throw_t {
        std::size_t   m_call{ };    ///< which one of the run, from 0
        std::size_t   m_handler{ }; ///< which of the handlers it meets catches it. past the last one nobody does
        std::uint64_t m_object{ };  ///< address of the thrown object
        std::uint32_t m_code{ k_cxx_exception }; ///< of the exception
    };

    /// @brief what a function does with an exception out of the call that returns to an address, or out of the
    ///        instruction there. none if its tables cannot be read
    using passage_of_t = std::function< std::optional< binary::passage_t >( binary::c_address, binary::e_exception ) >;

    /// @brief an exception on its way out of a function, and then out of its callers. it does the work of the system
    ///        and of the compiler's handler: finds who catches it, then has each destructor, filter and handler called,
    ///        one after another. all of these return to layout::k_step_done
    /// @note an exception out of a handler is not followed
    class c_passing_exception {
    public:
        enum class e_next : std::uint8_t {
            runs,       ///< the ret at hand goes to code run for the exception, or to where the function goes on
            leaves,     ///< nobody in this function catches it
            terminates, ///< it would leave a function that lets none out, so the program ends
        };

        /// @brief thrown by a call, at the first instruction of the called function
        c_passing_exception(
            c_machine& machine, const binary::pe::c_image& image, const passage_of_t& passage_of, const throw_t& what );

        /// @brief raised by an instruction of @p in
        c_passing_exception(
            c_machine&                 machine,
            const binary::pe::c_image& image,
            const passage_of_t&        passage_of,
            const throw_t&             what,
            c_caller                   in );

        /// @brief prepares what comes next. to be called at a ret: that of the throwing call first, then that of each
        ///        function run for the exception. for a failing instruction there is no first ret, the caller has to do
        ///        what a ret would
        /// @param returned rax at that ret
        [[nodiscard]] e_next go_on( std::uint64_t returned );

        /// @brief the exception gets to the caller, which finds its own registers
        void leave( );

        /// @brief in the function it is in: where the call it came out of returns to, or the failing instruction
        [[nodiscard]] binary::c_address place( ) const noexcept { return m_in.place( ); }

        [[nodiscard]] const c_caller& from( ) const noexcept { return m_in; }

        /// @brief gives the machine the registers of the function it is in
        void put_registers( ) const { m_in.put_registers( m_machine ); }

        /// @brief whether its handler has started
        [[nodiscard]] bool is_caught( ) const noexcept { return m_caught_by.has_value( ); }

        /// @brief the filters run so far. a 0 stands for the exception handler destroying what was caught before
        ///        (binary::destructor_t::e_given::caught), which is not run
        [[nodiscard]] const std::vector< binary::c_rva >& asked( ) const noexcept { return m_asked; }

        /// @brief whether the function goes on after its handler
        [[nodiscard]] bool is_over( ) const noexcept { return m_over; }

    private:
        /// @brief whether a function that lets no exception out comes before whoever catches it. false if a table on
        ///        the way cannot be read
        [[nodiscard]] bool is_stopped_by_noexcept( ) const;

        void read_passage( );

        /// @brief whether there is something to run for @p step
        [[nodiscard]] bool run_step( const binary::unwinding_t& step );

        /// @brief makes the ret at hand go to @p to, with rsp at @p rsp after it
        void return_to( binary::c_address to, binary::c_address rsp );

        /// @brief makes the ret at hand enter @p function with @p argument as argument @p index. the others are what
        ///        the registers hold
        void call( binary::c_rva function, std::size_t index, std::uint64_t argument );

        void run_destructor( const binary::destructor_t& destructor );
        void run_filter( binary::c_rva filter );
        void run_handler( const binary::catch_t& by );

        c_machine&                 m_machine;
        const binary::pe::c_image& m_image;
        const passage_of_t&        m_passage_of;
        binary::e_exception        m_kind{ };
        throw_t                    m_what{ };

        c_caller                           m_in;            ///< the function it is in
        bool                               m_terminates{ }; ///< found out before anything is destroyed
        std::optional< binary::passage_t > m_passage{ };    ///< of m_in, none if the exception has just got there
        std::size_t                        m_next{ };       ///< step of m_passage
        std::size_t                        m_looked_at{ };  ///< handlers of that step whose filter has run
        std::size_t                        m_passed{ };     ///< handlers that did not catch it
        std::optional< binary::catch_t >   m_caught_by{ };
        std::vector< binary::c_rva >       m_asked{ };
        bool                               m_over{ };
    };

} // namespace devmp::emulation
