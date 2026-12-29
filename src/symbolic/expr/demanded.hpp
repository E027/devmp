#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <unordered_map>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/known_bits.hpp"

namespace devmp::symbolic {

    /// @brief for every operand of @p n, which is no leaf, the bits of it that the bits @p bits of the result depend
    ///        on. all of them where the operation is not looked into
    /// @param known of the expressions in @p arena
    [[nodiscard]] std::array< std::uint64_t, 3 > bits_of_operands(
        const c_arena& arena, c_known_bits& known, const node_t& n, std::uint64_t bits );

    /// @brief makes expressions again for only the bits of them that are read
    /// @note code that writes a byte of a register and reads another one leaves masks and pieces behind that nobody
    ///       looks at. here every operation asks its operands only for the bits its own ones come from. what then
    ///       depends on no input is a constant, whatever it was computed from
    /// @note a constant keeps only the bits asked for, but an address stays whole (c_arena::is_address)
    class c_demanded {
    public:
        explicit c_demanded( c_arena& arena ) noexcept : m_arena{ arena }, m_known{ arena, k_max_known } {}

        /// @brief an expression as wide as @p e that has the same bits @p bits. the others may be anything
        /// @note what is made for only some bits is entered into c_arena::copies
        [[nodiscard]] id_t in( id_t e, std::uint64_t bits );

        /// @brief the same value as @p e
        [[nodiscard]] id_t whole( id_t e );

    private:
        static constexpr std::size_t k_max_known{ 20'000 }; ///< nodes looked at for the known bits of one

        struct key_t {
            id_t          m_e{ };
            std::uint64_t m_bits{ };

            [[nodiscard]] bool operator==( const key_t& ) const noexcept = default;
        };

        struct hash_t {
            [[nodiscard]] std::size_t operator( )( const key_t& k ) const noexcept;
        };

        /// @brief a value that consists of bits of another one, all moved by the same distance. the rest of it is 0
        struct piece_t {
            id_t          m_of{ k_none };
            int           m_left{ };    ///< how much higher they are than in m_of, less than 0 for lower
            std::uint64_t m_mask{ };    ///< where they are now
            std::uint64_t m_flipped{ }; ///< those of them that are inverted
        };

        void keep( const key_t& key, id_t made );

        /// @brief what in( ) gives if it is known already, else none and it is put into m_missing
        [[nodiscard]] std::optional< id_t > ask( id_t e, std::uint64_t bits );

        /// @brief @p e over operands that were asked for the bits needed. none if one of them is missing
        [[nodiscard]] std::optional< id_t > made( id_t e, std::uint64_t bits );

        /// @brief the bits @p bits of an and, an or or a sum that carries nothing, over the operands @p of
        [[nodiscard]] id_t masked( const node_t& n, const operands_t& of, std::uint64_t bits );

        /// @brief the bits @p bits of the shift @p n by a constant, over @p moved
        [[nodiscard]] id_t shifted( const node_t& n, id_t moved, std::uint64_t bits );

        /// @brief an operation on constants that one condition chooses, as a choice between two results
        [[nodiscard]] id_t without_choices( id_t e );

        /// @brief @p e, made for @p asked, as the single value all its pieces are from
        [[nodiscard]] id_t without_pieces( id_t e, const key_t& asked );

        /// @brief a flag that was computed by arithmetic, as the comparison it stands for (bit_test.hpp)
        /// @param bits what @p e was made for
        [[nodiscard]] id_t without_arithmetic( id_t e, std::uint64_t bits );

        /// @brief whether a value of few bits is 0, the same way
        [[nodiscard]] id_t without_arithmetic( id_t e, const node_t& compared );

        /// @brief @p e as a piece, of itself if it is none of another value
        [[nodiscard]] piece_t piece_of( id_t e );

        /// @brief what @p n may be a piece of the same value with
        [[nodiscard]] operands_t pieces_in( const node_t& n ) const;

        /// @brief the piece @p e is, from those in it
        [[nodiscard]] piece_t joined( id_t e ) const;

        c_arena&                                  m_arena;
        c_known_bits                              m_known;
        std::unordered_map< key_t, id_t, hash_t > m_done{ };
        std::vector< key_t >                      m_missing{ };
        std::unordered_map< id_t, piece_t >       m_pieces{ };
    };

} // namespace devmp::symbolic
