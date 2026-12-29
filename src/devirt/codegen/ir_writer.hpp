#pragma once

#include <array>
#include <cstdint>
#include <expected>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/native_function.hpp"
#include "devirt/model/run.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::codegen {

    /// @brief constant data of the image that a model may read, from a section that is neither writable nor executable
    struct c_constant_t {
        binary::c_address           m_address{ };
        std::vector< std::uint8_t > m_bytes{ };
    };

    /// @brief what the function returns when it refuses. without a value it traps (ud2)
    using refusal_t = std::optional< std::uint64_t >;

    /// @brief memory that the function reaches through a pointer. in the analysis each buffer has a page of its own
    ///        (emulation::c_emulator::k_scratch_size)
    struct buffer_argument_t {
        std::string       m_register{ }; ///< the argument that is the pointer: a name of calling_t::m_arguments
        binary::c_address m_address{ };

        /// or the word of an earlier buffer that contains the pointer, by its address in the analysis
        std::optional< binary::c_address > m_cell{ };

        /// 0/1 expressions over the inputs. the function follows the pointer if one of the first list holds and does
        /// not if one of the second does. if none holds it refuses. an empty first list means always
        std::vector< symbolic::id_t > m_followed{ };
        std::vector< symbolic::id_t > m_ignored{ };

        /// the bytes it reaches, relative to the pointer. it refuses if they overlap another buffer or a variable
        std::int64_t  m_from{ };
        std::uint64_t m_size{ };
        bool          m_written{ }; ///< and one of the two is written to

        /// the bytes, relative to the pointer, that are touched whenever the pointer is followed, or an empty range
        /// @note accessible memory ends at a page boundary. a word that is only read sometimes may be read in advance
        ///       if it shares a page with one that is always touched, otherwise the function refuses
        std::pair< std::int64_t, std::int64_t > m_always{ };

        /// whether addresses in this buffer are translated to the caller's memory where the model has them as numbers.
        /// right for a pointer that is returned or stored, but bit tricks on it were only proven for the address of the
        /// analysis. without it they stay numbers, which is enough if the function only reads and writes through the
        /// pointer
        bool m_moves{ true };

        /// the function of the module that takes the call if the word at m_cell is null. it refuses if this is empty
        std::optional< std::string > m_on_null{ };
    };

    /// @brief where the image was loaded in the analysis, for code that goes back into it and refers to it as k_image.
    ///        none if the module carries its constant data itself
    using image_base_t = std::optional< binary::c_address >;

    inline constexpr const char* k_image{ "devmp_image" }; ///< the symbol of the image's first byte

    /// @brief the symbol that a function jumps to when it has no answer: the original body, still protected, which the
    ///        rebuild keeps and binds. not used if refusals return a marker or trap
    inline constexpr const char* k_fallback{ "devmp_fallback" };

    // the symbol of the program's exception handler, which the function had, by whose name LLVM knows what to tell it
    inline constexpr const char* k_handler{ "__CxxFrameHandler3" };        ///< MSVC's for C++
    inline constexpr const char* k_handler_of_c{ "__C_specific_handler" }; ///< windows' own for C

    [[nodiscard]] constexpr bool is_handler( const std::string_view symbol ) noexcept {
        return symbol == k_handler || symbol == k_handler_of_c;
    }

    /// @brief the symbol for the program's __except filter at @p rva
    [[nodiscard]] std::string filter_name( binary::c_rva rva );

    /// @brief the address behind such a symbol, none for other symbols
    [[nodiscard]] std::optional< binary::c_rva > filter_of( std::string_view symbol );

    /// @brief the symbol of the function in the module that calls the filter at @p rva with the frame of the new code
    [[nodiscard]] std::string frame_filter_name( binary::c_rva rva );

    /// @brief a marker symbol for the step in which the program's handler destroys the exception it caught before
    ///        (binary::destructor_t::e_given::caught)
    inline constexpr const char* k_done_with{ "devmp_done_with" };

    /// @brief the other symbols that the machine code of a module may refer to without defining them
    inline constexpr std::array< std::string_view, 5 > k_elsewhere{ k_image, k_fallback, k_handler, k_handler_of_c,
                                                                    k_done_with };

    /// @brief what happens to a call with a null argument: another function of the module takes it, or, without a name,
    ///        it is refused
    struct on_null_t {
        std::size_t m_argument{ }; ///< which, from 0
        std::string m_function{ };
    };

    /// @brief volatile registers that the code preserves although a function need not, in the groups that LLVM knows
    struct preserved_t {
        bool m_gprs{ }; ///< rcx, rdx, r8, r9, r10
        bool m_r11{ };
        bool m_xmms{ }; ///< xmm0 to xmm5, and everything m_gprs stands for

        /// @brief adds every group that has one of @p wanted
        constexpr void add( const arch::c_register_set wanted ) noexcept {
            m_r11  = m_r11 || wanted.meets( k_only_r11 );
            m_gprs = m_gprs || wanted.meets( arch::k_win64.volatile_gprs( ) - k_only_r11 );
            m_xmms = m_xmms || wanted.meets( arch::k_win64.volatiles( ) - arch::k_win64.volatile_gprs( ) );
        }

        [[nodiscard]] constexpr arch::c_register_set registers( ) const noexcept {
            arch::c_register_set out{ };

            if ( m_r11 )
                out = out | k_only_r11;

            if ( m_gprs || m_xmms )
                out = out | ( arch::k_win64.volatile_gprs( ) - k_only_r11 );

            if ( m_xmms )
                out = out | ( arch::k_win64.volatiles( ) - arch::k_win64.volatile_gprs( ) );

            return out;
        }

    private:
        static constexpr arch::c_register_set k_only_r11{ arch::c_register_set::of( arch::e_gpr::r11 ) };
    };

    /// @brief the interface of the function: what it gets from its caller and what it gives back
    struct calling_t {
        /// the symbol of each argument, first the four in registers by their names, then those on the stack. empty for
        /// an argument that is not read
        std::vector< std::string > m_arguments{ std::from_range, arch::k_win64.register_names( ) };

        bool m_returns{ true };     ///< if false, rax is a register like any other
        bool m_returns_floating{ }; ///< there is a result in xmm0, alone or besides rax
        bool m_returns_second{ };   ///< there is one in c_calling_convention::second_result besides rax

        preserved_t m_preserved{ }; ///< rax belongs to them too if nothing is returned

        /// what every byte of its frame holds at first, set to make reads of unwritten memory visible. none for
        /// anything
        std::optional< std::uint8_t > m_frame_holds{ };

        /// reads and writes of foreign memory keep their number and order, so that on a bad pointer the same access
        /// fails first
        bool m_in_order{ };

        /// its frame has to exist during every call, for exceptions. only a tail call of the original stays a jump
        bool m_stays{ };

        /// arguments and their home stay where the caller put them, because someone gets their address: a variadic
        /// function walks from one to the next, or an exception handler reads those on the stack
        bool m_arguments_in_place{ };

        const char* m_handler{ k_handler }; ///< gets effect_t::m_unwinding, see is_handler
        bool        m_of_free_pascal{ }; ///< the handler is Free Pascal's and not the one for C, see k_of_free_pascal

        bool m_destroys_on_any{ }; ///< effect_t::m_unwinding is for every exception, not only for thrown ones

        /// an exception out of a call may end the program, so its calls need tables
        bool m_ends_with_a_throw{ };

        std::set< binary::c_rva > m_frame_filters{ }; ///< the filters (binary::catch_t::m_filter) that read the frame

        std::vector< on_null_t > m_on_null{ }; ///< checked on entry in this order, before anything is read
    };

    /// @brief writes @p f as IR. memory is only read where the model reads it, never in advance for the other arm of a
    ///        choice. fails if an expression divides or has no value, or if the code gets too long
    [[nodiscard]] std::expected< symbolic::llvm::c_module, std::string > write_native_ir(
        const symbolic::c_arena&        arena,
        const model::native_function_t& f,
        const std::string&              name,
        refusal_t                       refusal,
        const calling_t&                calling = { } );

    /// @brief writes @p model as IR. it answers like model::run_function_model and refuses where that has no value
    /// @note words of buffers are read on entry, if the pointer is followed on that input, and those that changed are
    ///       written back at the end. other memory comes from @p constants. inputs that belong to no buffer are
    ///       variables of @p image, used in place
    /// @return an error for a variable without an image, or if a trace wrote memory that the model does not contain
    [[nodiscard]] std::expected< symbolic::llvm::c_module, std::string > write_model_ir(
        const symbolic::c_arena&             arena,
        const model::function_model_t&       model,
        std::span< const buffer_argument_t > buffers,
        std::span< const c_constant_t >      constants,
        const std::string&                   name,
        refusal_t                            refusal,
        image_base_t                         image   = std::nullopt,
        const calling_t&                     calling = { } );

    /// @brief the interface of the function of @p tree: the arguments it has symbols for, left in place if it passes on
    ///        an address among them
    [[nodiscard]] calling_t calling_of( const symbolic::c_arena& arena, model::c_effect_tree tree );

    /// @brief the part of the stack that belonged to the function in the analysis
    struct frame_place_t {
        binary::c_address m_begin{ };
        binary::c_address m_end{ };
    };

    /// @brief the exception handlers in the code that write_effects_ir makes of @p tree, by their numbers in its tables
    ///        (binary::pe::fill_in_catches)
    [[nodiscard]] std::vector< binary::catch_t > catches_of(
        const model::c_effect_tree& tree, const frame_place_t& stack );

    /// @brief writes @p tree as IR, with its reads, writes and calls in order
    /// @note the shared part of the frame, inside @p stack, keeps its layout. imported functions are called through
    ///       their slots in @p image. the function refuses at the unknown side of a branch
    /// @return an error if such a side comes after a call or a write, or if a value is not known
    [[nodiscard]] std::expected< symbolic::llvm::c_module, std::string > write_effects_ir(
        symbolic::c_arena&          arena,
        model::c_effect_tree        tree,
        const frame_place_t&        stack,
        const emulation::c_program& image,
        const std::string&          name,
        refusal_t                   refusal,
        const calling_t&            calling );

} // namespace devmp::devirt::codegen
