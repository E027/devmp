#pragma once

#include <array>
#include <atomic>
#include <bit>
#include <compare>
#include <concepts>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace devmp::symbolic {

    /// @brief an expression: the index of its node in a c_arena. equal expressions of one arena have equal ids
    using id_t = std::uint32_t;

    inline constexpr id_t k_none{ 0 }; ///< no expression

    /// @brief a symbol with a name that begins so has no value: an answer that reads one is outside of the model
    inline constexpr std::string_view k_unmodeled_prefix{ "unmodeled " };

    /// @brief what a read past the end of an input buffer gives
    inline constexpr std::string_view k_past_buffer{ "unmodeled past an input buffer" };

    /// @brief what a read gives that takes only a part of an input cell
    inline constexpr std::string_view k_across_cells{ "unmodeled straddles an input cell" };

    /// @brief what a node computes, cut to its width. widths are in bytes
    enum class e_kind : std::uint8_t {
        constant,
        symbol,
        add,
        sub,
        nand,
        nor,
        bit_and,
        bit_or,
        bit_xor,
        shl, ///< by the bits of m_b that shift_count_mask( ) leaves
        shr, ///< the same, zeroes come in from above
        mul,
        udiv,
        sdiv,
        umod,
        smod,
        load,    ///< memory at m_a. m_b is a constant with the size
        extract, ///< the low bytes of m_a, or m_a with zeroes above it. m_b is a constant with their number
        unknown, ///< nothing is known of the value. m_value tells it from the others

        // comparisons give 1 or 0. the width is that of the two compared
        cmp_eq,
        cmp_ne,
        cmp_slt,
        cmp_sle,
        cmp_sgt,
        cmp_sge,
        cmp_ult,
        cmp_ule,
        cmp_ugt,
        cmp_uge,

        select, ///< m_a != 0 ? m_b : m_c
    };

    [[nodiscard]] constexpr bool is_comparison( const e_kind kind ) noexcept {
        return kind >= e_kind::cmp_eq && kind <= e_kind::cmp_uge;
    }

    /// @brief the comparison that holds exactly where @p kind does not
    [[nodiscard]] constexpr e_kind negated( const e_kind kind ) noexcept {
        switch ( kind ) {
            case e_kind::cmp_eq:  return e_kind::cmp_ne;
            case e_kind::cmp_ne:  return e_kind::cmp_eq;
            case e_kind::cmp_ult: return e_kind::cmp_uge;
            case e_kind::cmp_uge: return e_kind::cmp_ult;
            case e_kind::cmp_ule: return e_kind::cmp_ugt;
            case e_kind::cmp_ugt: return e_kind::cmp_ule;
            case e_kind::cmp_slt: return e_kind::cmp_sge;
            case e_kind::cmp_sge: return e_kind::cmp_slt;
            case e_kind::cmp_sle: return e_kind::cmp_sgt;
            case e_kind::cmp_sgt: return e_kind::cmp_sle;
            default:              return kind;
        }
    }

    /// @brief whether every bit of the result depends on the same bit of the operands only
    [[nodiscard]] constexpr bool is_bitwise( const e_kind kind ) noexcept {
        return kind == e_kind::bit_and
            || kind == e_kind::bit_or
            || kind == e_kind::bit_xor
            || kind == e_kind::nand
            || kind == e_kind::nor;
    }

    [[nodiscard]] constexpr bool is_division( const e_kind kind ) noexcept {
        return kind == e_kind::udiv || kind == e_kind::umod || kind == e_kind::sdiv || kind == e_kind::smod;
    }

    [[nodiscard]] constexpr bool is_leaf( const e_kind kind ) noexcept {
        return kind == e_kind::constant || kind == e_kind::symbol || kind == e_kind::unknown;
    }

    [[nodiscard]] constexpr std::uint64_t low_bits( const std::integral auto count ) noexcept {
        return count >= 64 ? ~std::uint64_t{ } : ( std::uint64_t{ 1 } << count ) - 1U;
    }

    /// @brief all ones in the low @p bytes bytes
    [[nodiscard]] constexpr std::uint64_t width_mask( const std::uint8_t bytes ) noexcept {
        return low_bits( bytes * 8 );
    }

    /// @brief the bits of its count that a shift of @p bytes bytes reads
    /// @note llvm makes widths of 3, 5, 6 and 7 bytes. the count may reach the width there, then every bit is shifted
    ///       out
    [[nodiscard]] constexpr std::uint64_t shift_count_mask( const std::uint8_t bytes ) noexcept {
        return std::bit_ceil( bytes * 8U ) - 1U;
    }

    /// @brief what the bitwise @p kind makes of @p a and @p b, in all 64 bits
    [[nodiscard]] constexpr std::uint64_t apply_bitwise(
        const e_kind kind, const std::uint64_t a, const std::uint64_t b ) noexcept {
        switch ( kind ) {
            case e_kind::bit_and: return a & b;
            case e_kind::bit_or:  return a | b;
            case e_kind::bit_xor: return a ^ b;
            case e_kind::nand:    return ~( a & b );
            case e_kind::nor:     return ~( a | b );
            default:              return 0;
        }
    }

    /// @brief whether the comparison @p kind holds for two values of @p width bytes
    [[nodiscard]] bool holds( e_kind kind, std::uint64_t a, std::uint64_t b, std::uint8_t width ) noexcept;

    /// @brief what @p kind makes of two values of @p width bytes. none without one of them, for a kind that is no such
    ///        operation, and where the processor raises #DE instead of giving a result
    [[nodiscard]] std::optional< std::uint64_t > operate(
        e_kind kind, std::uint8_t width, std::optional< std::uint64_t > a, std::optional< std::uint64_t > b ) noexcept;

    struct node_t {
        e_kind        m_kind{ };
        std::uint8_t  m_width{ }; ///< in bytes, almost always 1, 2, 4 or 8
        id_t          m_a{ };
        id_t          m_b{ };
        id_t          m_c{ };      ///< of a select only
        std::uint64_t m_value{ };  ///< of a constant, or the number of an unknown
        std::string   m_symbol{ }; ///< the name of a symbol

        [[nodiscard]] bool operator==( const node_t& ) const = default;
    };

    using operands_t = std::array< id_t, 3 >; ///< k_none where there are fewer

    /// @brief what @p n is computed from. the size a load or an extract keeps in m_b is none of it
    [[nodiscard]] constexpr operands_t operands( const node_t& n ) noexcept {
        if ( is_leaf( n.m_kind ) )
            return { };
        if ( n.m_kind == e_kind::extract || n.m_kind == e_kind::load )
            return { n.m_a };

        return { n.m_a, n.m_b, n.m_c };
    }

    struct symbol_t {
        std::string  m_name{ };
        std::uint8_t m_width{ }; ///< in bytes

        [[nodiscard]] auto operator<=>( const symbol_t& ) const = default;
    };

    using symbols_t = std::vector< symbol_t >;

    /// @brief a value for each symbol, by name
    using bindings_t = std::unordered_map< std::string, std::uint64_t >;

    /// @brief an expression for each symbol, by name
    using replacements_t = std::unordered_map< std::string, id_t >;

    /// @brief a chain of selects k == c0 ? a0 : k == c1 ? a1 : ... as a table. k and the arms are expressions in an
    ///        arena, and places among the values in c_compiled
    struct select_chain_t {
        std::uint32_t                                            m_key{ };
        std::vector< std::pair< std::uint64_t, std::uint32_t > > m_arms{ }; ///< by constant, ascending
        std::uint32_t                                            m_default{ };

        /// @brief the arm taken where k is @p key
        [[nodiscard]] std::uint32_t arm( std::uint64_t key ) const;
    };

    /// @brief the expressions of one analysis. equal ones are kept once, and simplified as they are built
    /// @note building may move the nodes, so a reference from at( ) is good only until the next one is built
    class c_arena {
    public:
        c_arena( );

        [[nodiscard]] const node_t& at( const id_t id ) const noexcept { return m_nodes[ id ]; }

        [[nodiscard]] std::size_t size( ) const noexcept { return m_nodes.size( ); }

        /// @brief a number no other arena of the process has, not even a copy of this one. ids mean something in their
        ///        own arena only, so whoever caches them needs it
        [[nodiscard]] std::uint64_t serial( ) const noexcept { return m_serial.m_value; }

        /// @brief none if @p id is no constant
        [[nodiscard]] std::optional< std::uint64_t > constant_of( id_t id ) const noexcept;

        /// @brief whether @p id may have no value although all symbols have one: a division, a load or an unknown is in
        ///        it
        [[nodiscard]] bool may_lack_value( const id_t id ) const noexcept { return m_partial[ id ]; }

        [[nodiscard]] id_t constant( std::uint64_t value, std::uint8_t width );
        [[nodiscard]] id_t symbol( std::string name, std::uint8_t width );

        /// @brief a new one every time: nothing says that two of them are equal
        [[nodiscard]] id_t unknown( std::uint8_t width );

        /// @brief the low @p width bytes of @p id, or @p id with zeroes above it
        [[nodiscard]] id_t extract( id_t id, std::uint8_t width );
        [[nodiscard]] id_t load( id_t address, std::uint8_t width );

        /// @brief as wide as the wider operand, the other one is zero-extended to it
        [[nodiscard]] id_t binary( e_kind kind, id_t a, id_t b );

        /// @brief a node as wide as the two compared, or one byte with the answer if both are constants
        [[nodiscard]] id_t compare( e_kind kind, id_t a, id_t b );

        /// @brief as wide as the wider arm
        [[nodiscard]] id_t select( id_t condition, id_t yes, id_t no );

        /// @brief @p n, which is no leaf, with other operands of the same values. as wide as before
        /// @note their widths may be others: a comparison that becomes a constant is one byte
        [[nodiscard]] id_t with_operands( const node_t& n, operands_t to );

        /// @brief the same for a node of this arena. it stays as it is if @p to is what it has already
        [[nodiscard]] id_t with_operands( id_t id, const operands_t& to );

        /// @brief @p id with expressions in place of symbols
        /// @param memo what was rebuilt already. good for one @p replacement only
        [[nodiscard]] id_t substitute(
            id_t id, const replacements_t& replacement, std::unordered_map< id_t, id_t >& memo );

        /// @brief adds the names of all symbols in @p id to @p out
        void collect_symbols( id_t id, std::set< std::string >& out ) const;

        /// @brief none if it hangs on a symbol that has no value here, or something in it has none (may_lack_value)
        [[nodiscard]] std::optional< std::uint64_t > evaluate( id_t id, const bindings_t& values ) const;

        using eval_memo_t = std::unordered_map< id_t, std::optional< std::uint64_t > >;

        /// @brief the same for several expressions with the same @p values
        /// @param memo what was evaluated already. a node put there by the caller has the value it was given
        [[nodiscard]] std::optional< std::uint64_t > evaluate(
            id_t id, const bindings_t& values, eval_memo_t& memo ) const;

        /// @brief the chain that starts at @p id, nullptr if there is none worth a table
        [[nodiscard]] const select_chain_t* select_chain( id_t id ) const;

        /// @brief a formula, cut after @p max_length characters
        /// @note a shared part is written wherever it is used: the whole text may be exponentially longer than the
        ///       expression
        [[nodiscard]] std::string print( id_t id, std::size_t max_length = std::string::npos ) const;

        /// @brief memory that is never written, the read-only data of the image: loads evaluate through it. at first
        ///        there is none
        using constant_memory_t =
            std::function< std::optional< std::uint64_t >( std::uint64_t address, std::uint8_t size ) >;

        struct range_t {
            std::uint64_t m_begin{ };
            std::uint64_t m_size{ };
        };

        /// @param ranges where @p memory has data. without them nobody can go through a table in it
        void set_constant_memory( constant_memory_t memory, std::vector< range_t > ranges = { } ) {
            m_constant_memory = std::move( memory );
            m_constant_ranges = std::move( ranges );
        }

        [[nodiscard]] const constant_memory_t& constant_memory( ) const noexcept { return m_constant_memory; }

        [[nodiscard]] const std::vector< range_t >& constant_ranges( ) const noexcept { return m_constant_ranges; }

        [[nodiscard]] std::optional< std::uint64_t > read_constant(
            const std::uint64_t address, const std::uint8_t size ) const {
            return m_constant_memory ? m_constant_memory( address, size ) : std::nullopt;
        }

        /// @brief constants from m_begin on are addresses: whoever writes the code puts other ones there
        struct addresses_t {
            std::uint64_t m_begin{ };
            std::uint64_t m_size{ };
            std::uint64_t m_step{ 1 }; ///< a power of two, they move by a multiple of it
            bool          m_halves{ }; ///< a constant of 4 bytes may be the lower half of one
        };

        void set_addresses( std::vector< addresses_t > addresses ) { m_addresses = std::move( addresses ); }

        /// @brief whether @p n is a constant that may be such an address, or minus one, with other values in @p bits
        ///        after the move: only a whole one can be put right. the sign is not looked at, a comparison may have
        ///        turned it
        [[nodiscard]] bool is_address( const node_t& n, std::uint64_t bits ) const;

        /// @brief an expression made again for only some bits of an older one: in the others the two may differ
        struct copy_t {
            id_t          m_copy{ };
            id_t          m_of{ };
            std::uint64_t m_bits{ };

            [[nodiscard]] auto operator<=>( const copy_t& ) const noexcept = default;
        };

        void add_copy( const copy_t& c ) { m_copies.push_back( c ); }

        /// @brief in the order they were added, some of them more than once
        [[nodiscard]] const std::vector< copy_t >& copies( ) const noexcept { return m_copies; }

    private:
        /// @brief a new number for every arena, copied and moved ones too
        struct serial_t {
            std::uint64_t m_value{ next( ) };

            serial_t( ) = default;

            serial_t( const serial_t& ) noexcept : serial_t{ } {}

            serial_t( serial_t&& ) noexcept : serial_t{ } {}

            ~serial_t( ) = default;

            serial_t& operator=( const serial_t& ) noexcept {
                m_value = next( );
                return *this;
            }

            serial_t& operator=( serial_t&& ) noexcept {
                m_value = next( );
                return *this;
            }

            [[nodiscard]] static std::uint64_t next( ) noexcept {
                static std::atomic< std::uint64_t > counter{ };
                return ++counter;
            }
        };

        [[nodiscard]] id_t intern( node_t node );

        [[nodiscard]] std::uint8_t wider_of( id_t a, id_t b ) const noexcept;

        /// @brief what a select between a 32-bit and a 64-bit division comes to, if it is one. compilers choose the
        ///        short one where both operands fit because it is faster, the long one gives the same there
        [[nodiscard]] std::optional< id_t > wide_division( id_t condition, id_t yes, id_t no ) const;

        /// @brief one node, its operands already in the memo of whoever asks
        template < class ValueOf >
        [[nodiscard]] std::optional< std::uint64_t > evaluate_node(
            id_t id, const bindings_t& values, const ValueOf& value_of ) const;

        [[nodiscard]] std::optional< std::uint64_t > evaluate_memo(
            id_t id, const bindings_t& values, eval_memo_t& memo ) const;

        serial_t                                                 m_serial{ };
        std::vector< node_t >                                    m_nodes{ };
        std::vector< bool >                                      m_partial{ }; ///< per node, see may_lack_value
        std::unordered_map< std::uint64_t, std::vector< id_t > > m_index{ };   ///< nodes by their hash
        std::uint32_t                                            m_unknowns{ };

        /// chains by their first select, found when first asked for
        mutable std::unordered_map< id_t, std::optional< select_chain_t > > m_select_chains{ };

        constant_memory_t          m_constant_memory{ };
        std::vector< range_t >     m_constant_ranges{ };
        std::vector< addresses_t > m_addresses{ };
        std::vector< copy_t >      m_copies{ };
    };

    /// @brief whether both of two 0/1 conditions hold
    /// @note one that may have no value is asked only where the other holds, which is what guards it. if both may have
    ///       none, @p x goes first: the conditions of a path stay in the order they were met
    [[nodiscard]] id_t both( c_arena& arena, id_t x, id_t y );

    /// @brief whether at least one of two 0/1 conditions holds
    [[nodiscard]] id_t either( c_arena& arena, id_t x, id_t y );

    /// @brief whether all of them hold, 1 if there are none
    [[nodiscard]] id_t conjunction( c_arena& arena, std::span< const id_t > path );

    /// @brief whether the 0/1 condition @p x does not hold
    [[nodiscard]] id_t negation( c_arena& arena, id_t x );

    /// @brief an expression and the value it is known to have
    struct fact_t {
        id_t          m_id{ };
        std::uint64_t m_value{ };

        [[nodiscard]] auto operator<=>( const fact_t& ) const noexcept = default;
    };

    /// @brief what @p c says if it compares something with a constant for equality
    [[nodiscard]] std::optional< fact_t > fact_of( const c_arena& arena, id_t c );

    /// @brief the two conditions both( ) made @p c of, in order
    [[nodiscard]] std::optional< std::pair< id_t, id_t > > both_of( const c_arena& arena, id_t c );

    /// @brief the conditions @p c is a conjunction of, first to last. @p c alone if it is none
    [[nodiscard]] std::vector< id_t > conjuncts( const c_arena& arena, id_t c );

    /// @brief whether @p pointer is one of @p first, @p first + @p size, ... @p last
    /// @param size a power of two
    [[nodiscard]] id_t at_a_cell(
        c_arena& arena, id_t pointer, std::uint64_t first, std::uint64_t last, std::uint8_t size );

    /// @brief the number of nodes under @p root, shared ones counted once. stops at @p most
    [[nodiscard]] std::size_t size_of( const c_arena& arena, id_t root, std::size_t most = 1'000'000 );

} // namespace devmp::symbolic
