#pragma once

#include <concepts>
#include <cstdint>
#include <optional>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    /// @brief a node together with its arena, so that expressions can be written as such: ( x ^ y ) >> 4
    /// @note both sides of an operator have one width, a plain number takes that of the value left of it. everything is
    ///       unsigned, >> fills with zeroes. comparisons have names, since they give a value and no bool
    class c_value {
    public:
        /// @brief the right side of an operator, a value or a plain number
        class c_operand {
        public:
            constexpr c_operand( const c_value& value ) noexcept : m_number{ }, m_id{ value.m_id } {}

            constexpr c_operand( const std::integral auto number ) noexcept
                : m_number{ static_cast< std::uint64_t >( number ) } {}

            /// @brief an id is an integer as well, and would be taken for a number to count with
            constexpr c_operand( id_t ) = delete;

        private:
            friend class c_value;

            std::uint64_t m_number;
            id_t          m_id{ k_none }; ///< k_none for a number
        };

        constexpr c_value( c_arena& arena, const id_t id ) noexcept : m_arena{ &arena }, m_id{ id } {}

        [[nodiscard]] static c_value number( c_arena& arena, const std::uint64_t v, const std::uint8_t width ) {
            return { arena, arena.constant( v, width ) };
        }

        [[nodiscard]] static c_value unknown( c_arena& arena, const std::uint8_t width ) {
            return { arena, arena.unknown( width ) };
        }

        [[nodiscard]] constexpr id_t id( ) const noexcept { return m_id; }

        [[nodiscard]] constexpr c_arena& arena( ) const noexcept { return *m_arena; }

        [[nodiscard]] std::uint8_t width( ) const noexcept { return m_arena->at( m_id ).m_width; }

        /// @brief none if it is no constant
        [[nodiscard]] std::optional< std::uint64_t > constant( ) const { return m_arena->constant_of( m_id ); }

        /// @brief the number @p v, as wide as this
        [[nodiscard]] c_value same_width( const std::uint64_t v ) const { return number( *m_arena, v, width( ) ); }

        /// @brief the low @p bytes bytes, or this with zeroes above
        [[nodiscard]] c_value as( const std::uint8_t bytes ) const { return with( m_arena->extract( m_id, bytes ) ); }

        /// @brief bit @p n, 0 or 1, as wide as this
        [[nodiscard]] c_value bit( const c_operand n ) const { return *this >> value_of( n ).as( width( ) ) & 1; }

        /// @brief 1 or 0, as wide as the two compared
        [[nodiscard]] c_value compare( const e_kind kind, const c_operand other ) const {
            return with( m_arena->compare( kind, m_id, value_of( other ).m_id ) );
        }

        // flags: comparisons in one byte

        [[nodiscard]] c_value equals( const c_operand o ) const { return compare( e_kind::cmp_eq, o ).as( 1 ); }

        [[nodiscard]] c_value differs( const c_operand o ) const { return compare( e_kind::cmp_ne, o ).as( 1 ); }

        [[nodiscard]] c_value below( const c_operand o ) const { return compare( e_kind::cmp_ult, o ).as( 1 ); }

        [[nodiscard]] c_value above( const c_operand o ) const { return compare( e_kind::cmp_ugt, o ).as( 1 ); }

        [[nodiscard]] c_value at_least( const c_operand o ) const { return compare( e_kind::cmp_uge, o ).as( 1 ); }

        /// @brief the top bit
        [[nodiscard]] c_value sign( ) const { return compare( e_kind::cmp_slt, 0 ).as( 1 ); }

        /// @brief @p yes where this is not 0, else @p no
        [[nodiscard]] c_value choose( const c_value yes, const c_value no ) const {
            return with( m_arena->select( m_id, yes.m_id, no.m_id ) );
        }

        /// @brief for a kind that is chosen at run time or has no operator here
        [[nodiscard]] c_value apply( const e_kind kind, const c_operand other ) const {
            return with( m_arena->binary( kind, m_id, value_of( other ).m_id ) );
        }

        [[nodiscard]] c_value operator+( const c_operand o ) const { return apply( e_kind::add, o ); }

        [[nodiscard]] c_value operator-( const c_operand o ) const { return apply( e_kind::sub, o ); }

        [[nodiscard]] c_value operator*( const c_operand o ) const { return apply( e_kind::mul, o ); }

        [[nodiscard]] c_value operator&( const c_operand o ) const { return apply( e_kind::bit_and, o ); }

        [[nodiscard]] c_value operator|( const c_operand o ) const { return apply( e_kind::bit_or, o ); }

        [[nodiscard]] c_value operator^( const c_operand o ) const { return apply( e_kind::bit_xor, o ); }

        [[nodiscard]] c_value operator<<( const c_operand o ) const { return apply( e_kind::shl, o ); }

        [[nodiscard]] c_value operator>>( const c_operand o ) const { return apply( e_kind::shr, o ); }

        [[nodiscard]] c_value operator~( ) const { return *this ^ ~std::uint64_t{ }; }

        [[nodiscard]] c_value operator-( ) const { return same_width( 0 ) - *this; }

        c_value& operator|=( const c_operand o ) { return *this = *this | o; }

        c_value& operator+=( const c_operand o ) { return *this = *this + o; }

    private:
        [[nodiscard]] c_value with( const id_t id ) const noexcept { return { *m_arena, id }; }

        [[nodiscard]] c_value value_of( const c_operand o ) const {
            return o.m_id != k_none ? with( o.m_id ) : same_width( o.m_number );
        }

        c_arena* m_arena;
        id_t     m_id;
    };

} // namespace devmp::symbolic
