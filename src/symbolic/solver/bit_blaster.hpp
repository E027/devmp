#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/solver/bdd.hpp"
#include "symbolic/solver/bit_vectors.hpp"
#include "symbolic/solver/table_reads.hpp"
#include "symbolic/solver/table_values.hpp"

namespace devmp::symbolic::solver {

    /// @brief expressions as diagrams, one per bit. two of them are equal for all values of the symbols if their
    ///        diagrams are the same
    /// @note some have no diagram: those with a division or a product without a constant side, for which it would grow
    ///       exponentially, or with a symbol that is not among the known ones. then there is no answer, as with too
    ///       many nodes
    class c_bit_blaster {
    public:
        /// @param symbols all that may occur in the expressions
        /// @param table_values for one that is made anew for every question: what those before it had to compute
        c_bit_blaster(
            const c_arena&                    arena,
            symbols_t                         symbols,
            std::size_t                       max_nodes    = c_bdd::k_usual_nodes,
            std::shared_ptr< c_table_values > table_values = nullptr );

        // m_tables refers to m_bdd
        c_bit_blaster( const c_bit_blaster& )            = delete;
        c_bit_blaster& operator=( const c_bit_blaster& ) = delete;

        ~c_bit_blaster( ) = default;

        [[nodiscard]] const symbols_t& symbols( ) const noexcept { return m_symbols; }

        [[nodiscard]] c_bdd& bdd( ) noexcept { return m_bdd; }

        [[nodiscard]] const c_bdd& bdd( ) const noexcept { return m_bdd; }

        [[nodiscard]] std::optional< bits_t > blast( id_t id );

        /// @brief whether the two are equal for all values of the symbols. the narrower one is zero-extended
        [[nodiscard]] std::optional< bool > equivalent( id_t a, id_t b );

        /// @brief the symbols that @p id really depends on, with the number of the highest bit it needs, from 1
        [[nodiscard]] std::optional< std::unordered_map< std::string, std::uint32_t > > bits_used( id_t id );

        /// @brief values of the symbols for which @p id is not 0. bits that do not matter are as in @p defaults, or 0
        [[nodiscard]] std::optional< bindings_t > satisfying( id_t id, const bindings_t& defaults );

        /// @brief the value of @p id, if it is the same for all values of the symbols
        [[nodiscard]] std::optional< std::uint64_t > constant( id_t id );

        /// @brief from now on only values of the symbols count for which @p care holds. what is asked about other ones
        ///        gets any answer, so that equivalent( ) and bits_used( ) mean nothing any more
        /// @note a switch reads its table after a bounds check. without the check any constant data of the image could
        ///       be read there
        void restrict_to( c_bdd::ref_t care );

    private:
        static constexpr id_t k_many{ 0xFFFF'FFFF };

        /// @brief @p id with the bits read outside of the constant data still in it
        [[nodiscard]] const std::optional< bits_t >& blasted( id_t id );

        /// @brief what has to be in m_done before @p id
        [[nodiscard]] operands_t needed_for( id_t id );

        /// @brief @p id from its operands
        [[nodiscard]] std::optional< bits_t > from_operands( id_t id );

        [[nodiscard]] std::optional< bits_t > symbol( const node_t& n );

        /// @brief the only load through which symbols reach @p id, k_none if there are others or no load at all
        [[nodiscard]] id_t only_load( id_t id );

        /// @brief puts @p id into m_done, computed for every entry of the table that @p load, its only load, reads
        /// @note made of the bits of the entries instead, a jump target that is decrypted after the load would not fit
        ///       into any diagram
        [[nodiscard]] bool by_table( id_t id, id_t load );

        [[nodiscard]] std::optional< std::set< std::uint32_t > > variables( id_t id );

        // bit 0 of all symbols first, then bit 1 of all: in this order a sum or a comparison has a small diagram

        [[nodiscard]] std::uint32_t variable( const std::size_t symbol, const std::size_t bit ) const noexcept {
            return static_cast< std::uint32_t >( bit * m_symbols.size( ) + symbol );
        }

        [[nodiscard]] const std::string& name_of( const std::uint32_t variable ) const {
            return m_symbols[ variable % m_symbols.size( ) ].m_name;
        }

        [[nodiscard]] std::uint32_t bit_of( const std::uint32_t variable ) const noexcept {
            return static_cast< std::uint32_t >( variable / m_symbols.size( ) );
        }

        const c_arena& m_arena;
        symbols_t      m_symbols{ };
        c_bdd          m_bdd;
        c_table_reads  m_tables;
        c_bdd::ref_t   m_care{ c_bdd::k_true };

        std::shared_ptr< c_table_values > m_table_values{ };

        std::unordered_map< std::uint32_t, c_bdd::ref_t >   m_fixed{ }; ///< variables with one value where m_care holds
        std::unordered_map< id_t, std::optional< bits_t > > m_done{ };

        /// per load, see c_table_reads::entries
        std::unordered_map< id_t, std::optional< c_table_reads::entries_t > > m_entries{ };

        std::unordered_map< id_t, id_t > m_only_load{ }; ///< k_many if there are others
    };

} // namespace devmp::symbolic::solver
