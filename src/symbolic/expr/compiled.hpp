#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    using values_t = std::vector< std::optional< std::uint64_t > >;

    /// @brief expressions laid out once to be evaluated many times. gives what c_arena::evaluate does
    /// @note both arms of a select are computed: evaluating has no effects, so the other one changes nothing
    class c_compiled {
    public:
        c_compiled( ) = default;

        /// @param given count as symbols without a name, the first ones. what they are made of is not looked at
        c_compiled( const c_arena& arena, std::span< const id_t > roots, std::span< const id_t > given = { } );

        /// @brief each one once, in the order run( ) wants their values
        [[nodiscard]] std::span< const symbol_t > symbols( ) const noexcept { return m_symbols; }

        [[nodiscard]] std::size_t nodes( ) const noexcept { return m_nodes.size( ); }

        [[nodiscard]] std::size_t roots( ) const noexcept { return m_roots.size( ); }

        /// @brief computes @p values, one per node
        /// @param memory what loads read. given separately, so that runs on different memories can go on side by side
        /// @param refused gets for every node whether its value needs a read @p memory does not allow. only the arm a
        ///        select takes counts, code computing the value would fault there
        void run(
            std::span< const std::optional< std::uint64_t > > symbols,
            const c_arena::constant_memory_t&                 memory,
            values_t&                                         values,
            std::vector< std::uint8_t >*                      refused = nullptr ) const;

        /// @brief computes only @p nodes, over the values an earlier run( ) left
        void run_nodes(
            std::span< const std::uint32_t >                  nodes,
            std::span< const std::optional< std::uint64_t > > symbols,
            const c_arena::constant_memory_t&                 memory,
            values_t&                                         values ) const;

        /// @brief what run_nodes( ) has to compute when only the symbols marked in @p changing have new values
        [[nodiscard]] std::vector< std::uint32_t > dependents( std::span< const std::uint8_t > changing ) const;

        /// @brief the value of root @p r after a run
        [[nodiscard]] std::optional< std::uint64_t > root( const std::size_t r, const values_t& values ) const {
            return value_at( m_roots[ r ], values );
        }

        [[nodiscard]] bool is_refused( const std::size_t r, const std::span< const std::uint8_t > refused ) const {
            return is_marked( m_roots[ r ], refused );
        }

    private:
        static constexpr std::uint32_t k_nowhere{ 0xFFFF'FFFF };

        /// @brief the nodes of the arena are wide and far apart, here are only the parts a run needs
        struct operation_t {
            std::uint64_t                  m_value{ };    ///< of a constant; for a symbol or a chain, which one
            std::array< std::uint32_t, 3 > m_operands{ }; ///< places among the values
            e_kind                         m_kind{ };
            std::uint8_t                   m_width{ };
            bool                           m_is_chain{ };
        };

        [[nodiscard]] std::optional< std::uint64_t > compute(
            const operation_t&                                n,
            std::span< const std::optional< std::uint64_t > > symbols,
            const c_arena::constant_memory_t&                 memory,
            const values_t&                                   values ) const;

        /// @brief whether the value of @p n needs a refused read, other than its own, by the marks of its operands
        [[nodiscard]] bool takes_refused(
            const operation_t& n, const values_t& values, std::span< const std::uint8_t > refused ) const;

        [[nodiscard]] static std::optional< std::uint64_t > value_at(
            const std::uint32_t place, const values_t& values ) {
            return place != k_nowhere ? values[ place ] : std::nullopt;
        }

        [[nodiscard]] static bool is_marked(
            const std::uint32_t place, const std::span< const std::uint8_t > marks ) noexcept {
            return place != k_nowhere && marks[ place ] != 0;
        }

        std::vector< operation_t >    m_nodes{ }; ///< operands before what uses them
        std::vector< std::uint32_t >  m_roots{ };
        symbols_t                     m_symbols{ };
        std::vector< select_chain_t > m_chains{ };
    };

} // namespace devmp::symbolic
