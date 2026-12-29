#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/trap.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "emulation/processor/fault.hpp"
#include "emulation/processor/processor.hpp"
#include "emulation/processor/steps.hpp"

namespace devmp::emulation {

    inline constexpr std::uint64_t k_page{ 0x1000 };

    [[nodiscard]] constexpr std::uint64_t page_up( const std::uint64_t value ) noexcept {
        return binary::align_up( value, k_page );
    }

    /// @brief the general-purpose ones come first, in encoding order
    enum class e_register : std::uint8_t {
        rax,
        rcx,
        rdx,
        rbx,
        rsp,
        rbp,
        rsi,
        rdi,
        r8,
        r9,
        r10,
        r11,
        r12,
        r13,
        r14,
        r15,
        rip,
        flags,
        gs_base,
        x87_control,
        mxcsr,
    };

    using xmm_t = std::array< std::uint64_t, 2 >;

    // what a mapped page may be used for
    inline constexpr std::uint32_t k_read{ 1 };
    inline constexpr std::uint32_t k_write{ 2 };
    inline constexpr std::uint32_t k_execute{ 4 };

    /// @brief what a machine can do besides running. fixed when it is made, because Unicorn's hooks are installed once
    enum class e_mode : std::uint8_t {
        record, ///< can record every step and access. a step is an instruction

        /// no hooks per instruction or access, so translated blocks run chained. a step is still an instruction, but
        /// they are counted a block at a time, and writes into code are found after the run
        count_instructions,

        count_blocks, ///< the same with a block as a step, so nothing has to be decoded
    };

    struct machine_options_t {
        e_mode        m_mode{ e_mode::record };
        std::uint64_t m_cycles_per_step{ 4 }; ///< of rdtsc
        processor_t   m_processor{ &machine_cpuid };
    };

    struct run_options_t {
        binary::c_address m_from{ };
        binary::c_address m_until{ }; ///< the run ends there
        std::uint64_t     m_max_steps{ };
        bool              m_record{ }; ///< only with e_mode::record
    };

    /// @brief how a run ended, and what was recorded
    struct run_t {
        c_steps                 m_steps{ };
        std::vector< access_t > m_accesses{ }; ///< in execution order, so sorted by m_step
        fault_t                 m_fault{ };    ///< of kind none if the run got to its end or a callback stopped it
        bool                    m_stopped{ };  ///< by a callback
        std::string             m_reason{ };   ///< unicorn's words for a cpu_exception or an unmapped access

        /// the run has to be repeated from the start: an instruction fails, or is meant to, and only now it is known
        /// which
        bool m_again{ };
    };

    /// @brief an x64 processor and its memory, emulated by Unicorn. knows nothing of Windows or of images: there is
    ///        only what gets mapped, and callbacks stand in for code outside of the emulation
    class c_machine {
    public:
        /// @brief throws std::runtime_error if Unicorn refuses something
        explicit c_machine( const machine_options_t& options = { } );
        ~c_machine( );

        c_machine( const c_machine& )            = delete;
        c_machine& operator=( const c_machine& ) = delete;

        /// @brief maps whole pages of zeroes. false if something is there already
        [[nodiscard]] bool map( binary::c_address address, std::uint64_t size, std::uint32_t use );

        /// @brief maps @p contents, and reset( ) puts them back. they have to outlive the machine
        [[nodiscard]] bool map(
            binary::c_address address, std::span< const std::uint8_t > contents, std::uint32_t use );

        /// @brief maps whole pages with @p filler in every byte
        [[nodiscard]] bool map_filled(
            binary::c_address address, std::uint64_t size, std::uint8_t filler, std::uint32_t use );

        [[nodiscard]] bool unmap( binary::c_address address, std::uint64_t size );

        /// @brief marks [ @p begin, @p end ) as code, somewhere in memory mapped with contents. all pages may be
        ///        writable and executable, so only for marked code Unicorn is told to translate it again after a change
        void add_code( binary::c_address begin, binary::c_address end );

        /// @brief puts back everything mapped with contents. false if Unicorn refuses
        [[nodiscard]] bool reset( );

        /// @brief pages mapped with contents and written since the last reset( ), by the program or by write( )
        [[nodiscard]] std::vector< binary::c_address > written_pages( ) const;

        [[nodiscard]] bool write( binary::c_address address, std::span< const std::uint8_t > bytes );

        /// @brief a write( ) between two runs that may change code, up to the next reset( )
        [[nodiscard]] bool patch( binary::c_address address, std::span< const std::uint8_t > bytes );

        [[nodiscard]] bool read( binary::c_address address, std::span< std::uint8_t > bytes ) const;

        template < class T >
            requires std::is_trivially_copyable_v< T > && ( !std::is_pointer_v< T > )
        [[nodiscard]] bool put( const binary::c_address address, const T& value ) {
            return write( address, { reinterpret_cast< const std::uint8_t* >( &value ), sizeof( T ) } );
        }

        /// @brief none if it is not mapped
        template < class T >
            requires std::is_trivially_copyable_v< T > && ( !std::is_pointer_v< T > )
        [[nodiscard]] std::optional< T > get( const binary::c_address address ) const {
            T value{ };
            return read( address, { reinterpret_cast< std::uint8_t* >( &value ), sizeof( T ) } )
                     ? std::optional{ value }
                     : std::nullopt;
        }

        [[nodiscard]] std::uint64_t reg( e_register r ) const;
        void                        set( e_register r, std::uint64_t value );

        [[nodiscard]] binary::c_address address_in( const e_register r ) const { return binary::c_address{ reg( r ) }; }

        void set( const e_register r, const binary::c_address address ) { set( r, address.value( ) ); }

        // the general-purpose registers by their encoding
        [[nodiscard]] std::uint64_t gpr( const std::size_t i ) const { return reg( static_cast< e_register >( i ) ); }

        void set_gpr( const std::size_t i, const std::uint64_t value ) { set( static_cast< e_register >( i ), value ); }

        [[nodiscard]] arch::gprs_t gprs( ) const;

        [[nodiscard]] xmm_t                                  xmm( std::size_t i ) const;
        void                                                 set_xmm( std::size_t i, const xmm_t& value );
        [[nodiscard]] std::array< xmm_t, arch::k_xmm_count > xmms( ) const;

        /// @brief the registers that carry arguments when a function is entered
        [[nodiscard]] arch::register_arguments_t< std::uint64_t > register_arguments(
            const arch::c_calling_convention& convention ) const;

        // callbacks run inside the emulation: they may change registers and memory, and call stop( ). an exception out
        // of one ends the run, and run( ) rethrows it

        using callback_t = std::function< void( binary::c_address ) >;

        /// @brief before an instruction in [ @p begin, @p end ) runs. such ranges must not overlap
        void on_run_at( binary::c_address begin, binary::c_address end, callback_t f );

        /// @brief before the instruction at @p address runs
        void on_run_at( const binary::c_address address, callback_t f ) {
            on_run_at( address, address + 1, std::move( f ) );
        }

        /// @brief gets where a jump goes and the instruction before it, if it is known. returns where to go instead, or
        ///        none
        using redirect_t = std::function<
            std::optional< binary::c_address >( binary::c_address, std::optional< binary::c_address > ) >;

        /// @brief when the run jumps, calls or returns into [ @p begin, @p end ). not when it just goes on there from
        ///        the instruction before
        void on_jump_into( binary::c_address begin, binary::c_address end, redirect_t f );

        /// @brief at the start of every block
        void on_block( callback_t f );

        /// @brief instead of a syscall instruction. its number is in rax
        void on_system_call( std::function< void( ) > f );

        /// @brief at an exception of the processor or an int instruction, with its number
        void on_interrupt( std::function< void( std::uint32_t ) > f );

        /// @brief when an instruction traps, with the registers it started with. if @p f returns true, the run goes on
        ///        at the rip @p f has set. an empty function turns this off
        /// @note when steps are counted by blocks, the first run only knows the block of a failing access
        ///       (run_t::m_again)
        void on_fault( std::function< bool( const fault_t& ) > f );

        /// @brief makes the first access that @p is_it accepts fail as if nothing were mapped there. only with
        ///        e_mode::record, where every access is seen. an empty function turns this off
        /// @note the first run only finds out which instruction that is (run_t::m_again). a wide access comes in parts,
        ///       but only the first one is asked about, since all of it fails
        void fail_at( std::function< bool( const access_t& ) > is_it );

        /// @brief from a callback: the run is recorded from here on. only with e_mode::record
        void record_now( ) noexcept;

        /// @brief from a callback: ends the run, without a fault
        void stop( );

        [[nodiscard]] run_t run( const run_options_t& options );

        /// @brief of the last run, or of the current one so far
        [[nodiscard]] std::uint64_t steps_run( ) const noexcept;

        struct state_t; ///< in machine_state.hpp, so that nobody else sees Unicorn

    private:
        /// @brief why a run ended that should have got to @p until, if Unicorn says @p error
        [[nodiscard]] fault_t ended_by( int error, binary::c_address until ) const;

        /// @brief the same with the access of fail_at( ) in mind. none if the run has to be repeated
        [[nodiscard]] std::optional< fault_t > ended_or_failed( int error, binary::c_address until );

        /// @brief which trap stopped the processor at @p rip
        /// @param raised number of the exception, none if the bytes there are no instruction
        [[nodiscard]] arch::e_trap trap_at( binary::c_address rip, std::optional< std::uint32_t > raised ) const;

        /// @brief the trap of a division, none for any other instruction
        [[nodiscard]] arch::e_trap division_at( binary::c_address rip ) const;

        /// @brief what @p op holds, zero-extended. none if its memory cannot be read
        /// @param next address of the next instruction
        [[nodiscard]] std::optional< std::uint64_t > value_of(
            const arch::x64::operand_t& op, binary::c_address next ) const;

        std::unique_ptr< state_t > m_state;
    };

} // namespace devmp::emulation
