#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <unicorn/unicorn.h>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/processor/host_processor.hpp"
#include "emulation/processor/machine.hpp"
#include "emulation/processor/watched_memory.hpp"

// shared by machine.cpp and host_instructions.cpp, nobody else should need it
namespace devmp::emulation {

    /// @brief throws if @p error is one
    void check( uc_err error, const char* what );

    /// @brief unicorn's number of @p r
    [[nodiscard]] int id_of( e_register r ) noexcept;

    /// @brief @p size bytes at @p address, or fewer if the memory ends before
    [[nodiscard]] std::vector< std::uint8_t > bytes_at( uc_engine* uc, binary::c_address address, std::size_t size );

    /// @param next address of the next instruction, for rip-relative operands
    [[nodiscard]] binary::c_address address_of(
        const arch::x64::operand_t& op, binary::c_address next, const arch::gprs_t& gprs ) noexcept;

    /// @brief a function as Unicorn wants it
    template < class F >
    [[nodiscard]] void* as_hook( F* const f ) noexcept {
        return reinterpret_cast< void* >( f );
    }

    struct c_machine::state_t {
        struct range_t {
            binary::c_address m_begin{ };
            binary::c_address m_end{ };

            [[nodiscard]] constexpr bool meets(
                const binary::c_address begin, const binary::c_address end ) const noexcept {
                return begin < m_end && m_begin < end;
            }
        };

        /// @brief memory mapped with contents
        struct region_t {
            binary::c_address               m_address{ };
            std::span< const std::uint8_t > m_contents{ };
            c_watched_memory                m_memory;

            /// @brief of the page at offset @p at. shorter than a page where the contents end
            [[nodiscard]] std::span< const std::uint8_t > contents_of( std::size_t at ) const;
        };

        struct running_callback_t {
            state_t*   m_state{ };
            range_t    m_range{ };
            callback_t m_f{ };
        };

        struct jump_callback_t {
            state_t*   m_state{ };
            range_t    m_range{ };
            redirect_t m_f{ };
        };

        struct instruction_t {
            binary::c_address m_address{ };
            std::uint32_t     m_size{ };
        };

        /// @brief the access of fail_at( ), once a run has got to it
        struct failing_t {
            std::uint64_t     m_step{ }; ///< instructions that run before the one that makes it
            binary::c_address m_rip{ };
            access_t          m_access{ };
        };

        enum class e_failing : std::uint8_t {
            nothing,  ///< to fail, or it already has
            sought,   ///< every access is asked about
            found,    ///< just now. the run stops, to be repeated
            expected, ///< at the instruction an earlier run has found
            reached,  ///< that instruction is next
        };

        std::vector< region_t > m_regions{ }; ///< before m_uc, which has pointers to their memory

        struct close_t {
            void operator( )( uc_engine* const uc ) const noexcept { uc_close( uc ); }
        };

        std::unique_ptr< uc_engine, close_t > m_uc{ };
        machine_options_t                     m_options{ };
        std::vector< range_t >                m_code{ };

        // of the current run, or of the last one
        run_t*                         m_run{ }; ///< null between two runs
        std::uint64_t                  m_max_steps{ };
        std::uint64_t                  m_count{ };
        bool                           m_record{ };
        bool                           m_overran{ };
        std::exception_ptr             m_thrown{ };          ///< by a callback
        uc_err                         m_error{ UC_ERR_OK }; ///< set by a hook that has ended the run itself
        std::optional< std::uint32_t > m_raised{ }; ///< the exception that ended it, if there is no callback for that
        tsc_clock_t                    m_clock{ };
        range_t                        m_block_now{ }; ///< only if steps are counted by blocks

        /// instructions in a translated block, by block_key
        std::unordered_map< std::uint64_t, std::uint32_t > m_block_steps{ };

        // instructions that run on the host, see host_instructions.cpp
        c_host_processor                    m_host{ };
        std::unordered_set< std::uint64_t > m_scanned{ };     ///< blocks looked through for them, until code changes
        std::unordered_set< std::uint64_t > m_host_hooked{ }; ///< addresses
        std::vector< binary::c_address >    m_host_found{ };  ///< to be hooked before the run goes on

        std::unordered_set< std::uint64_t > m_closely_watched{ }; ///< blocks where a failing instruction gets known

        std::vector< binary::c_address > m_changed_code{ };      ///< pages the next reset has to have translated again
        bool                             m_changed_code_lost{ }; ///< some page is missing there, so all of the code

        // deques, because hooks keep pointers to the elements
        std::deque< running_callback_t > m_running_callbacks{ };
        std::deque< jump_callback_t >    m_jump_callbacks{ };
        instruction_t                    m_before{ }; ///< the last one m_jump_callbacks were looked through for

        callback_t                              m_on_block{ };
        std::function< void( ) >                m_on_system_call{ };
        std::function< void( std::uint32_t ) >  m_on_interrupt{ };
        std::function< bool( const fault_t& ) > m_on_fault{ };

        std::function< bool( const access_t& ) > m_is_to_fail{ };
        std::optional< failing_t >               m_failing{ };
        e_failing                                m_stage{ };
        access_t                                 m_last_access{ }; ///< its step is counted from 1
        binary::c_address                        m_instruction{ }; ///< the current one, only with e_mode::record

        /// @brief identifies a translated block
        [[nodiscard]] static constexpr std::uint64_t block_key(
            const binary::c_address address, const std::uint32_t size ) noexcept {
            return address.value( ) ^ ( std::uint64_t{ size } << 48U );
        }

        /// @brief calls @p f from a hook. Unicorn is C code, so whatever @p f throws has to end the run instead of
        ///        going through it
        template < class F >
        void guarded( const F& f ) noexcept {
            try {
                f( );
            }
            catch ( const std::bad_alloc& ) {
                m_run->m_fault.m_kind = e_fault::out_of_memory;

                uc_emu_stop( m_uc.get( ) );
            }
            catch ( ... ) {
                m_thrown = std::current_exception( );
                uc_emu_stop( m_uc.get( ) );
            }
        }

        /// @brief ends the run as if Unicorn had failed with @p error
        void fail( uc_err error ) noexcept;

        /// @brief ends the run with a processor exception
        void raise( std::uint32_t number ) noexcept;

        /// @brief ends the run before a step that is one too many
        void run_over_budget( ) noexcept;

        /// @brief whether the instruction in m_before goes on at @p address without jumping there
        [[nodiscard]] bool falls_into( binary::c_address address ) const;

        /// @brief whether @p fault is only known by its block. from now on such a fault is known by its instruction,
        ///        but for this one the run has to be repeated
        [[nodiscard]] bool needs_closer_look( const fault_t& fault );

        /// @brief whether the run goes on after @p fault, because a callback has dealt with it
        [[nodiscard]] bool goes_on_after( const fault_t& fault ) noexcept;

        /// @brief asks whether @p access is the one to fail
        void ask_about( access_t access ) noexcept;

        void note_changed_page( binary::c_address page );

        /// @brief notes the code pages the last run has written, if there was no hook to see it
        void find_changed_code( );

        /// @brief has Unicorn translate that code again
        [[nodiscard]] bool drop_translated( const range_t& code ) const noexcept;

        void add_hook( int type, void* f );

        /// @brief a hook before each instruction in @p range
        void add_code_hook( void* f, void* user, const range_t& range ) const;

        /// @brief instructions in the block of @p size bytes at @p address
        [[nodiscard]] std::uint32_t block_steps( binary::c_address address, std::uint32_t size );

        // in host_instructions.cpp

        /// @brief whether the block about to run has instructions for the host that have no hook yet. the run stops
        ///        then, and has to go on after hook_host_instructions( )
        [[nodiscard]] bool finds_host_instructions( binary::c_address address, std::uint32_t size );

        void hook_host_instructions( );
    };

    // hooks of machine.cpp, called as well for accesses of instructions that run on the host

    void on_memory(
        uc_engine* uc, uc_mem_type type, std::uint64_t at, int size, std::int64_t value, void* user ) noexcept;

    bool on_unmapped(
        uc_engine* uc, uc_mem_type type, std::uint64_t at, int size, std::int64_t value, void* user ) noexcept;

} // namespace devmp::emulation
