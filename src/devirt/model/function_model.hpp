#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/address.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::model {

    /// @brief a place in the bytecode: the handler, and the virtual instruction pointer it is run with
    using position_t = std::pair< binary::c_address, std::uint64_t >;

    /// @brief state_var_t::m_register for a half of an xmm register is this + 2 * register + half
    inline constexpr std::uint8_t k_xmm_base{ 16 };

    /// @brief a part of the state of a loop
    struct state_var_t {
        bool              m_is_register{ };
        std::uint8_t      m_register{ }; ///< a general-purpose register, or half of an xmm register from k_xmm_base on
        binary::c_address m_address{ };  ///< of a part in memory
        std::uint8_t      m_size{ };     ///< in bytes, 8 for a register
        std::string       m_name{ };     ///< its symbol in the expressions of the loop
        bool              m_constant{ }; ///< proven to be the same in every iteration

        /// the result, the exit or a continue condition depends on it, directly or through the transition. anything
        /// else is bookkeeping of the VM and is not stepped
        bool           m_live{ };
        std::uint64_t  m_value{ };   ///< the constant if m_constant is set
        symbolic::id_t m_initial{ }; ///< at the head when the loop is entered, over the inputs

        /// @brief whether it is a half of an xmm register. traces have no values of these: they are computed, first by
        ///        the code before the loop, then iteration by iteration, and checked wherever they get into a register
        ///        or memory the trace does have
        [[nodiscard]] bool is_xmm( ) const noexcept { return m_is_register && m_register >= k_xmm_base; }

        /// @brief where a part in memory lies
        [[nodiscard]] binary::cell_t cell( ) const noexcept { return { m_address, m_size }; }
    };

    /// @brief starts the name of a part no run has ever set. nothing binds such a symbol, so its use is noticed
    inline constexpr std::string_view k_undefined_prefix{ "undefined " };

    /// @brief what @p s holds at the head if no run has set it
    [[nodiscard]] inline symbolic::id_t undefined_initial( symbolic::c_arena& arena, const state_var_t& s ) {
        return arena.symbol( std::string{ k_undefined_prefix } + s.m_name, s.m_size );
    }

    /// @brief whether @p id is such a value
    [[nodiscard]] inline bool is_undefined_initial( const symbolic::c_arena& arena, const symbolic::id_t id ) {
        if ( id == symbolic::k_none )
            return false;

        const auto& n{ arena.at( id ) };
        return n.m_kind == symbolic::e_kind::symbol && n.m_symbol.starts_with( k_undefined_prefix );
    }

    /// @brief a way through the body of a loop
    struct loop_path_t {
        symbolic::id_t m_continue{ }; ///< 0/1 over the state: this way is taken and the loop goes on

        /// what each part holds after it, k_none for constants
        std::vector< symbolic::id_t > m_next{ };

        /// iterations of the trace that went this way, the most in one trace if there are several
        std::size_t m_observed{ };

        /// assumptions in m_continue about pointers and jump targets. over the state of a loop they limit the way to
        /// values that were seen
        std::uint32_t m_address_pins{ };
        std::uint32_t m_target_pins{ };
    };

    /// @brief a way out of a loop to the end of the function
    struct exit_t {
        std::size_t    m_from{ };      ///< the cut point it leaves from. 0 if there is only one loop
        symbolic::id_t m_condition{ }; ///< 0/1 over the state there
        symbolic::id_t m_result{ };    ///< rax at the end, over the same state

        /// what each output cell holds at the end, over the same state
        std::vector< symbolic::id_t > m_memory{ };

        [[nodiscard]] bool operator==( const exit_t& ) const = default;
    };

    /// @brief a loop
    struct loop_model_t {
        position_t                 m_position{ }; ///< of its head, which tells it from other loops of the function
        std::vector< state_var_t > m_vars{ };
        symbolic::id_t             m_entry_path{ }; ///< 0/1 over the inputs: this way leads to the loop
        std::vector< loop_path_t > m_paths{ };

        /// the first one is from the trace that showed the loop, the others are from other traces
        std::vector< exit_t > m_exits{ };

        /// @brief whether a trace went one way at least twice
        [[nodiscard]] bool some_path_repeats( ) const noexcept {
            return std::ranges::any_of( m_paths, []( const loop_path_t& p ) { return p.m_observed > 1; } );
        }

        /// @brief index of the part with that name
        [[nodiscard]] std::optional< std::size_t > index_of( std::string_view name ) const noexcept;
    };

    /// @brief the head of one of several loops, with the state it has there
    struct cut_point_t {
        position_t                 m_position{ }; ///< handler and virtual instruction pointer
        binary::c_address          m_rsp{ };      ///< stack pointer of the processor, the same every time
        std::vector< state_var_t > m_vars{ }; ///< their names start with the number of the cut point, like "h1.S.rcx"
    };

    /// @brief a way from one cut point to the next
    struct transition_t {
        std::size_t    m_from{ };
        std::size_t    m_to{ };
        symbolic::id_t m_condition{ }; ///< 0/1 over the state at m_from

        /// what each part of the state at m_to holds then, k_none for constants
        std::vector< symbolic::id_t > m_next{ };
        std::size_t                   m_observed{ }; ///< how often the trace went there
    };

    /// @brief loops with ways between them, like nested ones
    struct machine_model_t {
        std::vector< cut_point_t >  m_cuts{ };
        std::size_t                 m_entry{ }; ///< the first cut point. only its m_initial are used, over the inputs
        symbolic::id_t              m_entry_path{ }; ///< 0/1 over the inputs: this way leads there
        std::vector< transition_t > m_transitions{ };
        std::vector< exit_t >       m_exits{ };
        std::size_t                 m_steps{ }; ///< transitions in the trace
    };

    /// @brief a way through the function
    struct path_alt_t {
        std::vector< std::uint64_t > m_args{ };   ///< inputs of the trace it was taken from
        symbolic::id_t               m_path{ };   ///< 0/1 over the inputs: the function goes this way
        std::optional< std::size_t > m_loop{ };   ///< in function_model_t::m_loops, if there is a loop on it
        symbolic::id_t               m_result{ }; ///< rax over the inputs, if there is no loop

        /// in function_model_t::m_machines, if there are several loops
        std::optional< std::size_t > m_machine{ };

        /// what each output cell holds at the end, over the inputs, if there is no loop
        std::vector< symbolic::id_t > m_memory{ };

        /// @brief whether there is no loop on it
        [[nodiscard]] bool is_straight( ) const noexcept { return !m_loop && !m_machine; }
    };

    /// @brief memory the function reads before it writes there: a global variable or a word of a buffer
    struct memory_input_t {
        binary::c_address m_address{ };
        std::uint8_t      m_size{ };
        std::string       m_name{ };

        [[nodiscard]] binary::cell_t cell( ) const noexcept { return { m_address, m_size }; }
    };

    /// @brief what a function does, as expressions over its inputs. how that was found out is in recovery::search_t
    struct function_model_t {
        /// @brief memory whose contents belong to the result, which are all memory inputs. every list of memory in the
        ///        model has this order
        std::vector< memory_input_t > m_outputs{ };

        /// @brief bytes outside the stack and the output cells that a trace has written. the model has nothing about
        ///        them, so it is only complete if this is empty
        std::vector< binary::c_address > m_unmodelled_writes{ };

        bool m_writes_memory{ }; ///< a trace has written an output cell

        std::vector< loop_model_t > m_loops{ };

        /// several loops in one trace, see devirt/recovery/loops/transitions
        std::vector< machine_model_t > m_machines{ };
        std::vector< path_alt_t >      m_alts{ };

        /// it is proven that some entry condition holds for every input. says nothing about the ways inside of loops
        bool m_complete{ };

        /// @brief whether some way through the function changes output cell @p output
        [[nodiscard]] bool changes( const symbolic::c_arena& arena, std::size_t output ) const;
    };

    /// @brief how a model has answered for some inputs
    struct loop_eval_t {
        enum class e_status : std::uint8_t {
            ok,        ///< it has a result
            off_path,  ///< the inputs lead somewhere no trace went
            unmodeled, ///< no way and no exit fits the state, or several contradict each other, or a value is unknown
            limit,     ///< more iterations than allowed
        };

        e_status      m_status{ };
        std::uint64_t m_value{ };
        std::uint64_t m_iterations{ };

        /// what each output cell holds at the end, if the status is ok
        std::vector< std::uint64_t > m_memory{ };
    };

} // namespace devmp::devirt::model
