#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <set>
#include <span>
#include <utility>
#include <vector>

namespace devmp::symbolic::solver {

    /// @brief binary decision diagrams, reduced and ordered: equal functions are the same node. so comparing two
    ///        results is a proof, and a diagram has only the variables its function depends on
    class c_bdd {
    public:
        using ref_t = std::uint32_t; ///< a function of the variables

        static constexpr ref_t k_false{ 0 };
        static constexpr ref_t k_true{ 1 };

        static constexpr std::size_t k_usual_nodes{ 3'000'000 };

        explicit c_bdd( std::size_t max_nodes = k_usual_nodes );

        /// @brief the function that is variable @p index. lower ones are tested first
        [[nodiscard]] ref_t var( std::uint32_t index );

        /// @brief @p f ? @p g : @p h
        [[nodiscard]] ref_t ite( ref_t f, ref_t g, ref_t h );

        [[nodiscard]] ref_t land( const ref_t a, const ref_t b ) { return ite( a, b, k_false ); }

        [[nodiscard]] ref_t lor( const ref_t a, const ref_t b ) { return ite( a, k_true, b ); }

        [[nodiscard]] ref_t lnot( const ref_t a ) { return ite( a, k_false, k_true ); }

        [[nodiscard]] ref_t lxor( const ref_t a, const ref_t b ) { return ite( a, lnot( b ), b ); }

        [[nodiscard]] static constexpr bool is_constant( const ref_t f ) noexcept { return f <= k_true; }

        /// @brief whether max_nodes were not enough. every result since then is meaningless
        [[nodiscard]] bool overflow( ) const noexcept { return m_overflow; }

        [[nodiscard]] std::size_t size( ) const noexcept { return m_nodes.size( ); }

        [[nodiscard]] bool empty( ) const noexcept { return m_nodes.size( ) == k_constants; }

        /// @brief how often ite( ) had something to do: the work done, the same on every machine
        [[nodiscard]] std::uint64_t operations( ) const noexcept { return m_operations; }

        /// @brief the variables that any of @p roots depends on
        [[nodiscard]] std::set< std::uint32_t > support( std::span< const ref_t > roots ) const;

        /// @brief values of some variables that make @p f true, whatever the others are. none if @p f is never true
        [[nodiscard]] std::optional< std::vector< std::pair< std::uint32_t, bool > > > any_sat( ref_t f ) const;

    private:
        static constexpr std::size_t k_constants{ 2 }; ///< the first nodes, false and true

        struct node_t {
            std::uint32_t m_var{ };
            ref_t         m_low{ };  ///< the function where the variable is 0
            ref_t         m_high{ }; ///< the function where it is 1

            [[nodiscard]] bool operator==( const node_t& ) const noexcept = default;
        };

        struct question_t {
            ref_t m_f{ }; ///< never a constant, so k_false marks a free slot
            ref_t m_g{ };
            ref_t m_h{ };

            [[nodiscard]] bool operator==( const question_t& ) const noexcept = default;
        };

        struct answer_t {
            question_t m_question{ };
            ref_t      m_result{ };
        };

        /// @brief the node that tests @p var. there is one at most, which is what makes equal functions equal
        [[nodiscard]] ref_t make( std::uint32_t var, ref_t low, ref_t high );

        /// @brief where @p n is in m_unique, or the free slot for it
        [[nodiscard]] std::size_t slot_of( const node_t& n ) const noexcept;

        /// @brief where @p q is in m_answers, or the free slot for it
        [[nodiscard]] std::size_t slot_of( const question_t& q ) const noexcept;

        void grow_unique( );
        void grow_answers( );

        [[nodiscard]] std::uint32_t top( const ref_t f ) const noexcept { return m_nodes[ f ].m_var; }

        std::vector< node_t > m_nodes{ };

        // hash tables with open addressing, at most half full
        std::vector< ref_t >    m_unique{ };  ///< all nodes, k_false marks a free slot
        std::vector< answer_t > m_answers{ }; ///< all that ite( ) computed

        std::size_t   m_answer_count{ };
        std::size_t   m_max_nodes{ };
        std::uint64_t m_operations{ };
        bool          m_overflow{ };
    };

} // namespace devmp::symbolic::solver
