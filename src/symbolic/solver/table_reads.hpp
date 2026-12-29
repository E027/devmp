#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <vector>

#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bdd.hpp"
#include "symbolic/solver/bit_vectors.hpp"

namespace devmp::symbolic::solver {

    /// @brief loads from constant data at an address that depends on symbols, like those of a switch from its jump
    ///        table
    /// @note nothing is known of what lies outside of the constant data. a read there gives new variables, and a result
    ///       that still depends on them in the end is no result
    class c_table_reads {
    public:
        /// @brief the places that a load may read, all the same length
        struct entries_t {
            std::vector< std::uint64_t > m_addresses{ };
            bits_t                       m_conditions{ }; ///< where each of them is the one that is read
        };

        /// @param first_free the variables from it on belong to nobody else
        c_table_reads( const c_arena& arena, c_bdd& bdd, const std::uint32_t first_free ) noexcept
            : m_arena{ arena },
              m_bdd{ bdd },
              m_first_free{ first_free } {}

        /// @brief from now on only addresses count that are taken where @p care holds
        void restrict_to( const c_bdd::ref_t care ) noexcept { m_care = care; }

        /// @brief the @p size bytes at @p address. none without constant data, or with too many places to read from
        [[nodiscard]] std::optional< bits_t > read( const bits_t& address, std::uint8_t size );

        /// @brief every place in the constant data that @p address may be. none as for read( )
        [[nodiscard]] std::optional< entries_t > entries( const bits_t& address );

        /// @brief a value of @p width bits that is @p values[ i ] where entry i of @p entries is read. an entry without
        ///        a value counts as outside
        [[nodiscard]] std::optional< bits_t > by_entry(
            const entries_t& entries, const values_t& values, std::size_t width );

        /// @brief whether something that depends on @p variables depends on what is outside of the constant data
        [[nodiscard]] bool is_from_outside( const std::set< std::uint32_t >& variables ) const {
            return !variables.empty( ) && *variables.rbegin( ) >= m_first_free;
        }

        /// @brief whether that is possible at all
        [[nodiscard]] bool has_read_outside( ) const noexcept { return m_unknown != 0; }

    private:
        static constexpr std::size_t k_max_entries{ 4096 };

        /// @brief whether there is constant data between @p first and @p last
        [[nodiscard]] bool has_data( std::uint64_t first, std::uint64_t last ) const;

        /// @brief a new variable
        [[nodiscard]] c_bdd::ref_t unknown( ) { return m_bdd.var( m_first_free + m_unknown++ ); }

        const c_arena& m_arena;
        c_bdd&         m_bdd;
        std::uint32_t  m_first_free{ };
        std::uint32_t  m_unknown{ }; ///< new variables so far
        c_bdd::ref_t   m_care{ c_bdd::k_true };
    };

} // namespace devmp::symbolic::solver
