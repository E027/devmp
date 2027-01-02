#pragma once

#include <algorithm>
#include <array>
#include <bitset>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "emulation/answers.hpp"
#include "emulation/processor/machine.hpp"
#include "emulation/program.hpp"
#include "emulation/thrown.hpp"

namespace devmp::emulation {

    /// @brief a call of a function that is not run, as it is made
    struct outside_call_t {
        const import_t* m_import{ }; ///< none for a function of the image itself, and for a lent one

        /// set for a function of the image itself, see c_emulator::end_own_calls. with neither it is a lent one
        std::optional< binary::c_rva > m_own{ };

        binary::c_address m_at{ };
        binary::c_address m_rsp{ }; ///< where the return address is
        binary::c_address m_returns_to{ };

        /// as many as the call can have: those in registers, then the words on the stack where the others would be
        std::vector< std::uint64_t >                                 m_arguments{ };
        std::array< xmm_t, arch::c_calling_convention::k_registers > m_xmms{ };

        std::uint64_t m_rax{ }; ///< what it returns

        /// in c_calling_convention::second_result, if it has one
        std::optional< std::uint64_t > m_second{ };

        xmm_t         m_xmm0{ };
        std::uint64_t m_flags{ }; ///< rflags after it

        /// volatile registers it leaves as they were
        arch::c_register_set m_kept{ };

        /// xmm arguments it uses in full width. the convention only passes the low halves
        arch::c_register_set m_vectors{ };

        /// argument registers it does not read, m_arguments has nothing useful for them
        arch::c_register_set m_unread{ };

        /// xmm registers in which the junk still is, so nobody has written an argument there
        arch::c_register_set m_unset{ };

        /// where the return addresses of open recursive calls inside the virtual machine are, the innermost first (see
        /// inner_entry_t)
        std::vector< binary::c_address > m_open{ };

        /// words of the frame where those have saved registers of their callers. found by the numbers of
        /// junk_t::m_saved
        std::vector< binary::c_address > m_saved{ };

        /// set if the call is made while an exception is on its way to a handler: m_rsp of the call that has thrown.
        /// the frame is still as that call left it
        std::optional< binary::c_address > m_thrown_at{ };
    };

    /// @brief how a run gets to a function of the image
    struct arrival_t {
        /// the return address. none for a tail call: it returns to whoever has called the function being run
        std::optional< binary::c_address > m_returns_to{ };

        std::optional< binary::c_address > m_from{ };  ///< the instruction before, if it is in the program's own code
        binary::c_address                  m_entry{ }; ///< of the function being run
    };

    /// @brief names a memory access in terms that hold for any code of the same function, protected or not: the calls
    ///        it makes, and its accesses outside of its own frame
    struct outside_access_t {
        std::size_t       m_calls{ }; ///< calls made before it
        binary::c_address m_address{ };
        bool              m_write{ };
        std::size_t       m_same{ };    ///< accesses of the same kind to the same address since the last of them
        std::size_t       m_handler{ }; ///< which handler catches it if it fails, see throw_t

        [[nodiscard]] auto operator<=>( const outside_access_t& ) const = default;
    };

    inline constexpr std::string_view k_own_prefix{ "sub_" }; ///< starts the names of the image's own functions

    /// @brief a name of the called function for messages, and to tell functions apart. the same in every image of a
    ///        program
    [[nodiscard]] std::string name_of( const outside_call_t& call );

    /// @brief a call in the code: the name of the function, and where it returns to, 0 for a tail call
    struct call_site_t {
        std::string       m_name{ };
        binary::c_address m_returns_to{ };

        [[nodiscard]] auto operator<=>( const call_site_t& ) const = default;
    };

    [[nodiscard]] call_site_t site_of( const outside_call_t& call );

    /// @brief calls that never return
    struct no_return_t {
        std::set< std::string > m_names{ }; ///< of functions that never do
        std::set< call_site_t > m_sites{ }; ///< single calls that do not
        std::size_t m_call{ }; ///< number of a call in the run, from 1, for code with other addresses. 0 for none

        [[nodiscard]] bool contains( const call_site_t& call ) const {
            return m_names.contains( call.m_name ) || m_sites.contains( call );
        }

        [[nodiscard]] bool operator==( const no_return_t& ) const = default;
    };

    /// @brief what a number of junk_t is for. each has its own numbers, up to where the next one starts
    enum class e_junk : std::uint16_t {
        gpr              = 0,
        xmm_low          = 100,
        xmm_high         = 200,
        home             = 300,
        flags_after_call = 400,
        flags_at_entry   = 401,
        caller_frame     = 500,
        inner_words      = 600, ///< see inner_entry_t::m_words
        saved_registers  = 700,
        below_frame      = 1000,
    };

    /// @brief numbers put into registers that carry nothing, to notice code that uses them
    struct junk_t {
        std::uint64_t m_seed{ }; ///< 0 for no junk at all

        /// every bit is inverted. a run with and a run without it show every bit that depends on junk
        bool m_inverted{ };

        /// the same for one half of the volatile xmm registers alone: e_junk::xmm_low or xmm_high
        std::optional< e_junk > m_inverted_half{ };

        bool m_zero{ }; ///< all of it is 0, which junk never is otherwise. shows code that compares it with 0

        /// also where a recursive call inside the virtual machine starts and returns, see inner_entry_t, and in the
        /// frames taken there, see taken_frame_t
        bool m_inside{ };
        bool m_saved{ }; ///< and, as long as that call runs, in the registers it has to preserve

        [[nodiscard]] bool empty( ) const noexcept { return m_seed == 0; }

        [[nodiscard]] std::uint64_t number( e_junk of, std::uint64_t i = 0 ) const noexcept;

        [[nodiscard]] xmm_t xmm( const std::size_t i ) const noexcept {
            return { number( e_junk::xmm_low, i ), number( e_junk::xmm_high, i ) };
        }

        [[nodiscard]] junk_t with_seed( const std::uint64_t seed ) const noexcept {
            auto out{ *this };

            out.m_seed = seed;

            return out;
        }

        /// @brief what calls leave. other numbers than those at the entry
        [[nodiscard]] junk_t left_by_calls( ) const noexcept { return with_seed( ~m_seed ); }
    };

    /// @brief where a function starts when it calls itself inside its virtual machine. such a call never gets to the
    ///        real entry
    struct inner_entry_t {
        binary::c_address m_function{ }; ///< the real entry. a call that does get there is run as well
        binary::c_address m_at{ };       ///< the instruction it starts at

        /// what these hold tells its calls from those of other functions
        std::vector< std::pair< std::size_t, std::uint64_t > > m_registers{ };
        std::size_t m_base{ }; ///< the register that points into the stack. all offsets below are from there
        std::vector< std::uint64_t > m_words{ };  ///< of words that carry nothing
        std::uint64_t                m_return{ }; ///< of its return address
        std::vector< std::uint64_t > m_held{ };   ///< downwards, of words that carry something

        /// downwards, of the stack pointer. it is aligned, so another call may have it elsewhere
        std::uint64_t m_depth{ };

        /// of registers it has to preserve, and which they are
        std::vector< std::pair< std::uint64_t, std::size_t > > m_saved{ };
    };

    /// @brief where a function takes memory of the stack for its frame. the virtual machine has left its data in there,
    ///        and no other machine would leave the same
    struct taken_frame_t {
        binary::c_address m_at{ }; ///< the instruction that runs next then

        /// registers that point to the bytecode. they tell this place from others that run the same instruction
        std::vector< std::pair< std::size_t, std::uint64_t > > m_registers{ };

        std::size_t   m_base{ }; ///< the register that points to the memory
        std::uint64_t m_size{ };
    };

    /// @brief bytes that a call has changed, with what they are now
    using changed_t = std::vector< std::pair< binary::c_address, std::uint8_t > >;

    /// @brief what a call has changed although it belongs to the caller
    struct disturbed_t {
        arch::c_register_set m_registers{ }; ///< non-volatile ones. rsp is compared behind the return
        bool                 m_direction{ }; ///< the direction flag is set
        std::uint64_t        m_x87_control{ arch::k_x87_control };
        std::uint64_t        m_mxcsr{ arch::k_mxcsr }; ///< without arch::k_mxcsr_seen

        /// in the memory of the process outside of the image: the TEB, thread variables, and all that a loader has left
        changed_t m_process{ };

        /// changed words of the caller's frame, as offsets from rsp at the call. a callee may change its stack
        /// arguments, but they are here too
        std::vector< std::uint64_t > m_frame{ };
    };

    /// @brief how @p now differs from @p was, a run of the protected function. empty if it does not
    /// @note a word of the frame only counts if @p now alone has changed it, the protected function may keep numbers of
    ///       its own in its arguments
    [[nodiscard]] std::string difference( const disturbed_t& now, const disturbed_t& was );

    /// @brief what a call has left behind
    struct call_result_t {
        std::uint64_t           m_rax{ };
        c_steps                 m_steps{ };
        std::vector< access_t > m_accesses{ }; ///< in execution order, so sorted by m_step

        std::vector< outside_call_t > m_outside{ }; ///< in execution order, recorded in every mode

        /// volatile registers that are as they were. compilers rely on that for a function no other file can call
        arch::c_register_set m_kept{ };
        disturbed_t          m_disturbed{ };

        /// an exception has left it, which a caller may catch. m_disturbed describes that moment then
        bool m_lets_out{ };
        bool m_handled{ }; ///< an instruction has failed, and code has run for that

        std::vector< binary::c_rva > m_asked{ }; ///< for the last exception, see c_passing_exception::asked

        std::uint64_t m_second{ }; ///< in c_calling_convention::second_result
        xmm_t         m_xmm0{ };

        /// of the xmm registers that carry arguments, those in which the junk still is. nothing is returned in them
        arch::c_register_set m_unset{ };
    };

    /// @brief bytes written over the image for one call. does not own them
    struct image_patch_t {
        binary::c_address               m_address{ };
        std::span< const std::uint8_t > m_bytes{ };
    };

    /// @brief how an emulator runs calls. fixed when it is made, because Unicorn's hooks are installed once
    enum class e_call_mode : std::uint8_t {
        record, ///< can record every step and access, see c_emulator::set_recording

        /// only runs, for the protected code as a black box. much faster, without a hook for every instruction and
        /// access
        oracle,

        /// an oracle with its stack at another address and less aligned, with another caller and another thread. a
        /// function that returns something made of these returns another number here
        elsewhere,

        record_elsewhere, ///< the same, but it can record
    };

    [[nodiscard]] constexpr bool can_record( const e_call_mode mode ) noexcept {
        return mode == e_call_mode::record || mode == e_call_mode::record_elsewhere;
    }

    [[nodiscard]] constexpr bool is_elsewhere( const e_call_mode mode ) noexcept {
        return mode == e_call_mode::elsewhere || mode == e_call_mode::record_elsewhere;
    }

    /// @brief runs single functions of an image as an x64 Windows caller would call them, and records what they do
    /// @note nothing of Windows is there but a TEB. an imported function is a stub: a call of it is answered for as
    ///       answer_calls( ) says, or ends the run. a call of any other address outside of the image ends it as well
    class c_emulator {
    public:
        explicit c_emulator( const c_program& image, e_call_mode mode = e_call_mode::record );
        ~c_emulator( );

        c_emulator( const c_emulator& )            = delete;
        c_emulator& operator=( const c_emulator& ) = delete;

        /// @brief calls the function at @p rva and runs it until it returns. otherwise the error says where it stopped,
        ///        and the trace is lost
        /// @param arguments placed as arch::k_win64 has them, the first four in registers
        /// @param max_steps stops a run that never ends. a virtual instruction takes a few hundred native ones, so even
        ///        a small function needs tens of thousands
        /// @param scratch copied to k_scratch before the call and back after it, for a function that takes a pointer
        /// @param patches written over the image for this call only. each has to lie inside of it
        [[nodiscard]] std::expected< call_result_t, std::string > call(
            binary::c_rva                    rva,
            std::span< const std::uint64_t > arguments,
            std::uint64_t                    max_steps,
            std::span< std::uint8_t >        scratch = { },
            std::span< const image_patch_t > patches = { } );

        /// @brief a call with everything recorded up to its end, however it ended
        struct partial_t {
            call_result_t m_result{ };
            std::string   m_error{ }; ///< empty if it has returned
            fault_t       m_fault{ };
        };

        /// @brief like call( ), but keeps the trace of a run that has not returned. for addresses that may not even be
        ///        a function
        [[nodiscard]] partial_t call_partial(
            binary::c_rva                    rva,
            std::span< const std::uint64_t > arguments,
            std::uint64_t                    max_steps,
            std::span< std::uint8_t >        scratch = { },
            std::span< const image_patch_t > patches = { } );

        /// @brief a little-endian number of @p size bytes, 1 to 8, as the last call left it. none if it is not mapped
        [[nodiscard]] std::optional< std::uint64_t > read( binary::c_address address, std::uint8_t size ) const;

        /// @brief bytes of the headers and of writable data sections that the last call has changed, by address
        [[nodiscard]] changed_t changed_data( ) const;

        /// @brief instructions run by the last call, recorded or not
        [[nodiscard]] std::uint64_t steps_run( ) const noexcept;

        /// @brief whether steps and accesses are kept, as they are at first. an oracle has no use for them, and there
        ///        may be millions
        void set_recording( const bool on ) noexcept { m_recording = on && can_record( m_mode ); }

        /// @brief fills registers that carry no argument at the start of a call, and those an imported function may
        ///        change when it returns. without junk they are 0, and an imported function only changes rax
        /// @note in all modes but record, everything that belongs to the caller gets such numbers too, so that
        ///       disturbed_t shows a change
        void set_junk( const junk_t junk ) noexcept { m_junk = junk; }

        /// @brief low halves of the xmm registers that may carry arguments, null if they carry nothing. a view
        using low_xmms_t = arch::register_arguments_t< std::uint64_t >;

        void set_xmm_arguments( const low_xmms_t* const values ) noexcept { m_xmm_arguments = values; }

        /// @brief functions outside of the image do what @p answers say, in the order they are called. behind the last
        ///        one, and without any, they return @p rest or what any_answer( ) makes up. a view
        void answer_calls(
            const std::span< const answer_t >    answers = { },
            const std::optional< std::uint64_t > rest    = std::nullopt ) noexcept {
            m_answers = answers;
            m_rest    = rest;
        }

        /// @brief calls that do not return, of functions that are not run. the run ends there (e_trap::no_return). a
        ///        view
        /// @param last number of a call that does not return whatever it is (e_trap::cut), from 1. 0 for none
        void set_no_return( const no_return_t* const calls, const std::size_t last = 0 ) noexcept {
            m_no_return = calls;
            m_last_call = last;
        }

        /// @brief numbers of calls that give a second result no matter what own_calls_t says, from 0. a function that
        ///        ends in a tail call passes on whatever that gives, and other code may make a normal call of it. a
        ///        view
        void set_seconds( const std::span< const std::size_t > calls ) noexcept { m_seconds = calls; }

        /// @brief the call that throws, once it is answered for. null for none. if nobody catches that, the run ends
        ///        (e_trap::thrown). a view
        void set_throw( const throw_t* const what ) noexcept { m_throws = what; }

        /// @brief whether exceptions raised by instructions are handled the way thrown ones are. if not, as at first,
        ///        they end the run
        void follow_faults( bool on );

        /// @brief the access that fails as if nothing were mapped there, null for none. only for a mode that can
        ///        record, no other sees every access. a view
        void set_failing( const outside_access_t* which );

        /// @brief as at first: a call of a function outside of the image ends the run (e_fault::called_out)
        void stop_at_calls( ) noexcept { m_answers.reset( ); }

        /// @brief functions of the image that are not run when called: those in m_code that m_is accepts. the other
        ///        members tell what is known of the function at an address
        struct own_calls_t {
            std::vector< std::pair< binary::c_address, binary::c_address > > m_code{ };
            std::function< bool( binary::c_address, const arrival_t& ) >     m_is{ };

            /// how many arguments it takes, including those in registers. none if that is unknown
            std::function< std::optional< std::size_t >( binary::c_address ) > m_arguments{ };

            /// volatile registers it does not change
            std::function< arch::c_register_set( binary::c_address ) > m_keeps{ };

            /// whether it may have a second result
            std::function< bool( binary::c_address ) > m_gives_second{ };

            /// xmm arguments it uses in full width
            std::function< arch::c_register_set( binary::c_address ) > m_vectors{ };

            /// argument registers it does not read
            std::function< arch::c_register_set( binary::c_address ) > m_unread{ };

            /// xmm registers of arguments that it surely reads
            std::function< arch::c_register_set( binary::c_address ) > m_xmms_read{ };

            passage_of_t m_passage_of{ };

            /// for an instruction of a virtual machine: where to find the function that machine runs. none for an
            /// instruction of the function itself
            std::function< std::optional< fault_frame_t >( binary::c_address ) > m_fault_frame_of{ };

            [[nodiscard]] bool gives_second( const binary::c_address at ) const {
                return m_gives_second && m_gives_second( at );
            }
        };

        /// @brief such functions are answered for, like those outside of the image. null, as at first: they are run. a
        ///        view
        void end_own_calls( const own_calls_t* calls );

        /// @brief a part of what a called function is given, in a register or on the stack
        struct given_bytes_t {
            std::optional< std::size_t > m_register{ }; ///< a general-purpose one, none if it is on the stack
            binary::c_address            m_at{ };       ///< where on the stack
            std::uint64_t                m_mask{ };     ///< which bits of the word
            std::uint64_t                m_value{ };
        };

        /// @brief call number @p index of a run, from 0, is not answered: the function is run and recorded from its
        ///        first instruction on, and the run ends when it returns (e_trap::cut, with its rax and xmm0). it has
        ///        to be one of end_own_calls( )
        /// @param other replaces something the function is given
        void follow_own_call(
            const std::optional< std::size_t > index, const std::optional< given_bytes_t >& other = { } ) noexcept {
            m_followed       = index;
            m_followed_other = other;
        }

        /// @brief whenever the run gets to one of these, what carries nothing there gets new numbers, like registers do
        ///        after a call. only with junk. a view
        void set_inner_entries( std::span< const inner_entry_t > entries );

        /// @brief the same for memory taken for a frame
        void set_taken_frames( std::span< const taken_frame_t > frames );

        /// @brief name of the function that has stopped a run since this was last asked, empty if none has
        [[nodiscard]] std::string take_called( ) noexcept { return std::exchange( m_called, { } ); }

        /// @brief @p f gets each call of a function that is not run, once, before it is answered. memory is as the
        ///        caller left it
        void set_watch( std::function< void( const outside_call_t& ) > f ) { m_watch = std::move( f ); }

        /// @brief a function that waits for a call to return
        struct caller_t {
            binary::c_address m_place{ }; ///< where it goes on
            binary::c_address m_end{ };   ///< end of its frame, where its own return address is
        };

        /// @brief at such a call: the function that makes it, then its caller and so on, up to the function being run.
        ///        empty if one of them is unknown, or if the last one was left by a tail call
        [[nodiscard]] std::vector< caller_t > callers( ) const;

        /// @brief false if not all of it is mapped
        [[nodiscard]] bool read( binary::c_address address, std::span< std::uint8_t > bytes ) const {
            return m_machine.read( address, bytes );
        }

        /// rsp when a call starts. the return address is there, the 32-byte home area above it
        static constexpr binary::c_address k_entry_rsp{ 0x0000'7FF0'5AD8'FEF8 };

        /// memory of the caller: the home of the register arguments, then the stack arguments
        static constexpr binary::c_address k_home{ k_entry_rsp + arch::c_calling_convention::k_home_begin };

        static constexpr binary::c_address k_stack_arguments{ k_entry_rsp + arch::k_win64.stack_begin( ) };
        static constexpr binary::c_address k_stack_end{ 0x0000'7FF0'5AD9'0000 };

        /// the largest frame a function is followed with, and where that starts. half of the stack, a virtual machine
        /// has its own below
        static constexpr std::uint64_t     k_max_frame{ 0x80000 };
        static constexpr binary::c_address k_lowest_frame{ k_entry_rsp - k_max_frame };

        [[nodiscard]] static constexpr bool is_stack_argument( const binary::c_address address ) noexcept {
            return address >= k_stack_arguments && address < k_stack_end;
        }

        /// @brief index of the stack argument at @p address
        [[nodiscard]] static constexpr std::size_t stack_argument( const binary::c_address address ) noexcept {
            return arch::k_win64.argument_at( address - k_entry_rsp );
        }

        [[nodiscard]] static constexpr binary::c_address stack_argument_address( const std::size_t index ) noexcept {
            return k_entry_rsp + arch::k_win64.stack_place( index );
        }

        /// where the scratch buffer of a call is, for functions that take a pointer
        static constexpr binary::c_address k_scratch{ 0x0000'7FF0'3000'0000 };
        static constexpr std::size_t       k_scratch_size{ 0x1000 };

        /// @brief a larger buffer holds several objects, one every k_scratch_stride bytes. nothing is mapped between
        ///        them, so running past the end of one does not get into the next
        static constexpr std::size_t k_scratch_stride{ 0x2000 };
        static constexpr std::size_t k_scratch_pages{ 16 };
        static constexpr std::size_t k_max_scratch{ ( k_scratch_pages - 1 ) * k_scratch_stride + k_scratch_size };

        /// @brief numbers of pages that continue into the next one, for objects larger than a page
        using joined_pages_t = std::bitset< k_scratch_pages >;

        /// @brief for the scratch of the next calls, none at first
        void set_joined_pages( const joined_pages_t joined ) noexcept { m_joined = joined; }

        [[nodiscard]] static constexpr bool in_scratch( const binary::c_address address ) noexcept {
            return scratch_offset( address ) < k_max_scratch;
        }

        /// @brief whether it is in the stack a call runs on
        [[nodiscard]] static bool in_stack( binary::c_address address ) noexcept;

        /// @brief where calls return to, somewhere on the page of hlt
        [[nodiscard]] static binary::c_address return_address( e_call_mode mode ) noexcept;

        /// @brief offset in the scratch, too large for any if @p address is before it
        [[nodiscard]] static constexpr std::uint64_t scratch_offset( const binary::c_address address ) noexcept {
            return address - k_scratch;
        }

        /// @brief distance between this emulator's stack and that of the usual modes, modulo 2^64
        [[nodiscard]] std::uint64_t stack_moved( ) const noexcept { return is_elsewhere( m_mode ) ? k_elsewhere : 0; }

        /// @note both halves of an address differ, because a function may take one apart. it is also 16 bytes past a
        ///       page boundary, which shows functions that align their stack to more than the convention does
        static constexpr std::uint64_t k_elsewhere{ 0x5A31'2800'0010ULL - 0x7FF0'5AC9'0000ULL };

        /// the most arguments a call can be given. those on the stack have to fit above rsp
        static constexpr std::size_t k_max_arguments{ 16 };

        /// the most arguments looked at when the code itself calls something
        static constexpr std::size_t k_max_passed{ 32 };

        /// @brief the most arguments a call with this @p rsp can have if nothing is known about the function. the
        ///        caller keeps its own things above everything it passes, and @p in_registers may point to them
        [[nodiscard]] static std::size_t max_passed(
            binary::c_address rsp, std::span< const std::uint64_t > in_registers ) noexcept;

    private:
        /// @brief maps the pages for @p size bytes of scratch, and no more. false if Unicorn refuses
        [[nodiscard]] bool map_scratch( std::size_t size );

        /// @brief how many of @p size bytes are mapped in one piece from @p at on, where a page starts
        [[nodiscard]] std::size_t mapped_from( const std::size_t at, const std::size_t size ) const noexcept {
            const auto to{ m_joined.test( at / k_scratch_stride ) ? k_scratch_stride : k_scratch_size };

            return std::min( to, size - at );
        }

        /// @brief a fresh image with @p patches, @p scratch and an empty stack
        [[nodiscard]] std::expected< void, std::string > set_memory(
            std::span< const std::uint8_t > scratch, std::span< const image_patch_t > patches );

        /// @brief registers and stack as a function finds them at its first instruction
        [[nodiscard]] std::expected< void, std::string > set_arguments( std::span< const std::uint64_t > arguments );

        /// @brief everything before the first instruction of a call
        [[nodiscard]] std::expected< void, std::string > begin(
            binary::c_rva                    rva,
            std::span< const std::uint64_t > arguments,
            std::span< const std::uint8_t >  scratch,
            std::span< const image_patch_t > patches );

        [[nodiscard]] binary::c_address stack_base( ) const noexcept;

        /// @brief moved by less than a page, it gets a page more: otherwise the last arguments a call can have would be
        ///        behind its end
        [[nodiscard]] std::uint64_t stack_size( ) const noexcept;

        /// @brief what a loader left outside of the image, and the TEB if it left none
        void map_process_memory( );

        /// @brief the TEB as every call finds it, and what a loader left behind it
        [[nodiscard]] std::vector< std::uint8_t > thread_block( ) const;

        /// @brief the part of disturbed_t::m_process
        [[nodiscard]] changed_t changed_process( ) const;

        /// @brief at the stub @p address: a function that is not run has been called. without answers the run ends
        ///        there
        void on_outside( binary::c_address address );

        /// @brief at the stub @p address, a mere ret: does what @p script says the called function does
        void answer( std::span< const answer_t > script, const import_t* import, binary::c_address address );

        /// @brief what the script or, behind its end, the caller of answer_calls( ) wants call @p index to do
        [[nodiscard]] answer_t answer_for(
            std::span< const answer_t > script, const outside_call_t& call, std::size_t index ) const;

        /// @brief writes the memory @p does has, moved along with the pointers this run has passed
        void write_answer( const answer_t& does );

        /// @brief whether call @p index comes back, as far as set_no_return( ) knows
        [[nodiscard]] bool returns( const outside_call_t& call, std::size_t index ) const;

        /// @brief the call at hand throws what set_throw( ) says
        void throw_from_call( );

        /// @brief the call that has got to the stub @p address
        [[nodiscard]] outside_call_t called( const import_t* import, binary::c_address address ) const;

        /// @brief at the ret of a throwing call, or of something that was run for the exception: prepares what comes
        ///        next
        void go_on_throwing( );

        /// @brief takes the exception from function to function until one of them runs something
        /// @param returned see c_passing_exception::go_on
        /// @return how the run ends, none if it goes on
        [[nodiscard]] arch::e_trap pass_through( std::uint64_t returned );

        /// @brief at a failing instruction: the tables of the functions say what happens. false if the run ends there
        [[nodiscard]] bool raise( const fault_t& fault );

        /// @brief fills the registers of @p set
        void write_junk( arch::c_register_set set, const junk_t& junk );

        /// @brief the xmm registers of arguments whose lower halves nobody has written since write_junk. none if that
        ///        cannot be told
        [[nodiscard]] arch::c_register_set unset_xmms( ) const;

        /// @brief wherever a called function may leave something, if there is junk at all
        /// @param rsp where its return address is
        void leave_junk( binary::c_address rsp, arch::c_register_set kept = { } );

        /// @brief in volatile registers but @p kept, and in the flags
        void leave_junk_in_registers( arch::c_register_set kept );

        /// @brief in the home of the register arguments, for the function whose return address is at @p returns_from
        void leave_junk_in_home( binary::c_address returns_from, const junk_t& junk );

        /// @brief on the stack below @p place, but not in the words at @p held
        void leave_junk_below( binary::c_address place, std::span< const binary::c_address > held, const junk_t& junk );

        struct saved_register_t {
            std::size_t   m_register{ };
            std::uint64_t m_was{ };
            std::uint64_t m_junk{ }; ///< what is there instead
        };

        /// @brief words above @p rsp where open recursive calls have saved registers, found by their junk
        [[nodiscard]] std::vector< binary::c_address > saved_above( binary::c_address rsp ) const;

        [[nodiscard]] bool holds( std::span< const std::pair< std::size_t, std::uint64_t > > registers ) const;

        /// @brief the run is at the instruction of @p entry
        void on_inner_entry( const inner_entry_t& entry );

        /// @brief the run is at the instruction of @p frame
        void on_taken_frame( const taken_frame_t& frame );

        /// @brief the run is where a recursive call returns to. volatile registers are left like after any other call
        void on_inner_return( );

        /// @brief the run gets to @p address in the code of own_calls_t. returns where to go instead if that is a call
        ///        of a function which is not run
        [[nodiscard]] std::optional< binary::c_address > on_own(
            binary::c_address address, std::optional< binary::c_address > before );

        /// @brief the followed call starts, it is going to return to @p returns_to
        void follow( binary::c_address returns_to );

        /// @brief replaces a part of what the function at hand is given
        void give( const given_bytes_t& other );

        /// @brief at a place the followed call may return to: whether it just has, which ends the run
        [[nodiscard]] bool ends_followed( );

        /// @brief throws std::runtime_error if the machine could not do @p what
        static void require( bool done, std::string_view what );

        /// @brief what is known of the current run. each one starts with a new state
        struct run_state_t {
            binary::c_address             m_entry{ }; ///< of the function being run
            std::vector< outside_call_t > m_outside{ };
            bool                          m_stopped_at_call{ };
            arch::e_trap                  m_left{ }; ///< how it has ended, if it did not return

            std::optional< binary::c_rva > m_going_to{ }; ///< the function of the image that is being called right now
            binary::c_address              m_followed_from{ }; ///< rsp when the followed call started, null before that

            std::unique_ptr< c_passing_exception > m_thrown{ }; ///< the exception that is on its way now
            std::optional< fault_t >     m_raised{ };  ///< what has raised the last one, if it was an instruction
            bool                         m_handled{ }; ///< see call_result_t
            std::vector< binary::c_rva > m_asked{ };   ///< see call_result_t
            std::size_t                  m_same{ };    ///< accesses like m_fails so far, see outside_access_t

            std::uint64_t m_renewed{ }; ///< how often there was new junk, at inner entries and in taken frames

            /// open recursive calls: where the return address is, and registers replaced for junk_t::m_saved
            std::map< binary::c_address, std::vector< saved_register_t > > m_inner_open{ };
        };

        // mapped into the machine, so they have to go after it
        std::vector< std::uint8_t > m_thread_block{ };
        std::vector< std::uint8_t > m_import_stubs{ };

        c_machine   m_machine;
        run_state_t m_run{ };

        // what the calls are asked to do, see the functions that set it
        std::optional< std::span< const answer_t > > m_answers{ };
        std::optional< std::uint64_t >               m_rest{ };
        const no_return_t*                           m_no_return{ };
        std::size_t                                  m_last_call{ };
        std::span< const std::size_t >               m_seconds{ };
        const throw_t*                               m_throws{ };
        const outside_access_t*                      m_fails{ };
        const own_calls_t*                           m_own_calls{ };
        std::optional< std::size_t >                 m_followed{ };
        std::optional< given_bytes_t >               m_followed_other{ };
        std::span< const inner_entry_t >             m_inner_entries{ };
        std::span< const taken_frame_t >             m_taken_frames{ };
        const low_xmms_t*                            m_xmm_arguments{ };
        junk_t                                       m_junk{ };
        joined_pages_t                               m_joined{ };

        /// what write_junk has put last into the lower half of each xmm register
        std::array< std::uint64_t, arch::k_xmm_count > m_xmm_junk{ };

        std::function< void( const outside_call_t& ) > m_watch{ };
        std::size_t                                    m_watched{ }; ///< calls it has seen, also over a repeated run

        // places that have a callback in the machine
        bool                          m_watches_own{ };
        std::set< binary::c_address > m_come_back{ };   ///< where followed calls return to
        std::set< binary::c_address > m_entered_at{ };  ///< inner entries
        std::set< binary::c_address > m_taken_at{ };    ///< taken frames
        std::set< binary::c_address > m_returned_at{ }; ///< where recursive calls return to

        std::string m_called{ }; ///< see take_called

        bool             m_recording{ true };
        e_call_mode      m_mode{ e_call_mode::record };
        std::size_t      m_scratch_pages{ 1 }; ///< how many are mapped now
        joined_pages_t   m_joined_mapped{ };
        const c_program& m_image;
    };

} // namespace devmp::emulation
