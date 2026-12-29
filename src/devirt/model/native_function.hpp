#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::model {

    struct native_store_t {
        symbolic::id_t m_address{ };
        symbolic::id_t m_value{ }; ///< as wide as the store

        [[nodiscard]] bool operator==( const native_store_t& ) const = default;
    };

    /// @brief a load that is made after the stores of a branch
    struct native_reload_t {
        std::string    m_name{ }; ///< the symbol for its value in m_next and m_result
        symbolic::id_t m_address{ };
        std::uint8_t   m_size{ };
    };

    /// @brief a way out of a block, taken where all of its terms are odd
    /// @note everything is computed from the state the block was entered with. then the stores are made, then the next
    ///       block gets its variables. only the reloads read memory after the stores
    struct native_branch_t {
        std::vector< symbolic::id_t >  m_terms{ };  ///< tried in this order: a load in one may need those before it
        std::vector< native_store_t >  m_stores{ }; ///< in the order they are made
        std::vector< native_reload_t > m_reloads{ };
        std::optional< std::size_t >   m_target{ }; ///< the next block, none if the function returns
        std::vector< symbolic::id_t >  m_next{ };   ///< the variables of the target. k_none for one without a value
        symbolic::id_t                 m_result{ }; ///< rax, if the function returns
    };

    struct native_variable_t {
        std::string  m_name{ };
        std::uint8_t m_size{ };
    };

    struct native_block_t {
        std::vector< native_variable_t > m_vars{ };
        std::vector< native_branch_t >   m_branches{ };
        bool                             m_covered{ }; ///< proven: one of the branches is always taken
    };

    /// @brief a function as code over its arguments and the memory of the process
    /// @note a load node reads that memory. the arguments are the symbols rcx, rdx, r8 and r9 in every block
    struct native_function_t {
        std::vector< native_block_t > m_blocks{ }; ///< the first one is the entry, it has no variables
        bool                          m_loops{ };  ///< some block may be entered twice
        bool                          m_writes{ }; ///< some branch stores to memory
    };

    /// @brief the memory a native function runs on
    struct native_memory_t {
        std::function< std::optional< std::uint64_t >( std::uint64_t address, std::uint8_t size ) > m_read{ };

        /// false if it is not writable there
        std::function< bool( std::uint64_t address, std::uint8_t size, std::uint64_t value ) > m_write{ };
    };

    /// @brief how a run of a native function ended
    struct native_run_t {
        std::optional< std::uint64_t > m_value{ }; ///< rax, none if the function has no answer

        /// it reads or writes what the memory refuses. in a process it would fault, or take whatever is at that address
        bool m_faulted{ };
    };

    /// @brief runs a native function many times, with its expressions compiled once
    class c_native_runner {
    public:
        c_native_runner( const symbolic::c_arena& arena, const native_function_t& f );

        /// @brief the function on @p arguments, which are given by register, and @p memory. it has no answer if no
        ///        branch is taken, a value it needs is missing, the code faults, or after @p max_steps branches
        /// @note only what the code really computes can fault: of a select that is the arm it takes
        /// @note loads read @p memory and not the constant memory of the arena, so runs on different memories may go on
        ///       side by side
        [[nodiscard]] native_run_t run(
            const symbolic::bindings_t& arguments, const native_memory_t& memory, std::uint64_t max_steps ) const;

        /// @brief how many nodes a step through each block may evaluate
        [[nodiscard]] std::vector< std::size_t > nodes_per_block( ) const;

    private:
        class c_run;

        /// @brief a value of the state: which one, and how wide it is
        struct place_t {
            std::size_t  m_index{ };
            std::uint8_t m_size{ };
        };

        struct program_t {
            symbolic::c_compiled       m_code{ };
            std::vector< std::size_t > m_symbols{ }; ///< which values of the state they are
        };

        struct branch_t {
            program_t                    m_terms{ };
            program_t                    m_before{ }; ///< where to store, what, the results, where to load again
            program_t                    m_after{ };  ///< the results once more, some of them use a reload
            std::vector< std::uint8_t >  m_stores{ }; ///< their sizes
            std::vector< place_t >       m_reloads{ };
            std::optional< std::size_t > m_target{ };
        };

        struct block_t {
            std::vector< place_t >  m_vars{ };
            std::vector< branch_t > m_branches{ };
            bool                    m_covered{ };
        };

        [[nodiscard]] std::size_t index_of( const std::string& symbol );
        [[nodiscard]] program_t   compiled( const symbolic::c_arena& arena, std::span< const symbolic::id_t > roots );
        [[nodiscard]] branch_t    compiled( const symbolic::c_arena& arena, const native_branch_t& b );

        std::unordered_map< std::string, std::size_t > m_state{ }; ///< which value of the state a symbol is
        std::vector< block_t >                         m_blocks{ };
    };

} // namespace devmp::devirt::model
