#include <algorithm>
#include <array>
#include <bit>
#include <utility>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    namespace {

        /// @brief a sum of one value and a constant
        struct added_t {
            id_t          m_to{ k_none };
            std::uint64_t m_constant{ }; ///< good in the low bits of the sum
        };

        /// @brief what bitwise operations with constants make of one value: ( m_of & m_kept ) ^ m_flipped
        struct masked_t {
            id_t          m_of{ k_none }; ///< k_none: a constant
            std::uint64_t m_kept{ };
            std::uint64_t m_flipped{ };
            std::size_t   m_operations{ }; ///< as many as it is made with now

            /// @brief what comes out where all bits of the value are 0, or all are 1
            [[nodiscard]] constexpr std::uint64_t of_zeroes( ) const noexcept { return m_flipped; }

            [[nodiscard]] constexpr std::uint64_t of_ones( ) const noexcept { return m_kept ^ m_flipped; }

            /// @brief as many operations as it needs, with @p mask for its width
            [[nodiscard]] constexpr std::size_t needs( const std::uint64_t mask ) const noexcept {
                if ( m_kept == 0 )
                    return 0;
                if ( m_kept == mask )
                    return m_flipped != 0 ? 1 : 0;

                return m_flipped == 0 || m_flipped == ( ~m_kept & mask ) ? 1 : 2;
            }
        };

        /// @brief some bytes of a value, each in its own place, and zeroes around them
        struct field_t {
            id_t         m_of{ k_none };
            std::uint8_t m_first{ };
            std::uint8_t m_end{ };
        };

        /// @brief the two operands of an operation, if one of them is a constant
        struct with_constant_t {
            id_t                           m_value{ k_none };
            std::optional< std::uint64_t > m_constant{ }; ///< none: neither is, m_value is the first
        };

        /// @brief looks for something simpler than one operation. the rules see the operands and what those are made
        ///        of, no further, and answer k_none where they do not apply
        class c_simplifier {
        public:
            c_simplifier( c_arena& arena, const e_kind kind, const std::uint8_t width, const id_t a, const id_t b )
                : m_arena{ arena },
                  m_kind{ kind },
                  m_width{ width },
                  m_mask{ width_mask( width ) },
                  m_a{ a },
                  m_b{ b },
                  m_constant_a{ arena.constant_of( a ) },
                  m_constant_b{ arena.constant_of( b ) } {}

            [[nodiscard]] id_t simpler( ) {
                // a division that traps has no value and stays what it is
                if ( const auto value{ operate( m_kind, m_width, m_constant_a, m_constant_b ) } )
                    return constant( *value );

                if ( is_bitwise( m_kind ) )
                    return simpler_bitwise( );

                switch ( m_kind ) {
                    case e_kind::add:
                    case e_kind::sub: return simpler_sum( );
                    case e_kind::shl:
                    case e_kind::shr:
                        return m_constant_b && ( *m_constant_b & shift_count_mask( m_width ) ) == 0 ? whole( m_a )
                                                                                                    : k_none;
                    case e_kind::mul: return simpler_product( );
                    default:          return k_none;
                }
            }

        private:
            [[nodiscard]] id_t constant( const std::uint64_t value ) { return m_arena.constant( value, m_width ); }

            /// @brief @p x as wide as the operation
            [[nodiscard]] id_t whole( const id_t x ) { return m_arena.extract( x, m_width ); }

            [[nodiscard]] bool is_whole( const id_t x ) const { return m_arena.at( x ).m_width == m_width; }

            [[nodiscard]] with_constant_t with_constant( const id_t a, const id_t b ) const {
                if ( const auto c{ m_arena.constant_of( a ) } )
                    return { b, c };

                return { a, m_arena.constant_of( b ) };
            }

            [[nodiscard]] id_t simpler_product( ) {
                const auto [ x, c ]{ with_constant( m_a, m_b ) };

                if ( c == 0U )
                    return constant( 0 );

                return c == 1U ? whole( x ) : k_none;
            }

            [[nodiscard]] id_t simpler_sum( ) {
                const auto adds{ m_kind == e_kind::add };

                if ( m_constant_b == 0U )
                    return whole( m_a );
                if ( adds && m_constant_a == 0U )
                    return whole( m_b );
                if ( !adds && m_a == m_b )
                    return constant( 0 );

                // ( x + c1 ) + c2, and the same with one or both of them taken away
                const auto is_first{ adds && m_constant_a };

                if ( const auto c{ is_first ? m_constant_a : m_constant_b } )
                    if ( const auto inner{ added_to( is_first ? m_b : m_a ) } )
                        return m_arena.binary(
                            e_kind::add, inner->m_to, constant( inner->m_constant + ( adds ? *c : 0 - *c ) ) );

                return without_opposites( );
            }

            /// @brief @p sum taken apart, if it is a value and a constant added or taken away
            [[nodiscard]] std::optional< added_t > added_to( const id_t sum ) const {
                const auto& n{ m_arena.at( sum ) };

                if ( ( n.m_kind != e_kind::add && n.m_kind != e_kind::sub ) || n.m_width != m_width )
                    return std::nullopt;

                if ( const auto c{ m_arena.constant_of( n.m_b ) } )
                    return added_t{ n.m_a, n.m_kind == e_kind::sub ? 0 - *c : *c };
                if ( const auto c{ m_arena.constant_of( n.m_a ) }; c && n.m_kind == e_kind::add )
                    return added_t{ n.m_b, *c };

                return std::nullopt;
            }

            /// @brief a sum without what is added in one place and taken away in another: ( x + y ) - y
            [[nodiscard]] id_t without_opposites( ) {
                struct term_t {
                    id_t m_of{ k_none };
                    bool m_is_taken{ }; ///< away

                    [[nodiscard]] bool undoes( const term_t& other ) const noexcept {
                        return m_of == other.m_of && m_is_taken != other.m_is_taken;
                    }
                };

                constexpr std::size_t k_max_terms{ 8 };

                const auto is_sum{ [ this ]( const id_t x ) {
                    const auto& n{ m_arena.at( x ) };
                    return ( n.m_kind == e_kind::add || n.m_kind == e_kind::sub ) && n.m_width == m_width;
                } };

                // within one operand it was done when that was built
                if ( m_constant_a || m_constant_b || ( !is_sum( m_a ) && !is_sum( m_b ) ) )
                    return k_none;

                std::vector< term_t > left{ { m_b, m_kind == e_kind::sub }, { m_a, false } };
                std::vector< term_t > terms{ };
                auto                  found{ false };

                while ( !left.empty( ) ) {
                    const auto term{ left.back( ) };

                    left.pop_back( );

                    if ( is_sum( term.m_of ) && terms.size( ) + left.size( ) + 2 <= k_max_terms ) {
                        const auto& n{ m_arena.at( term.m_of ) };

                        left.push_back( { n.m_b, term.m_is_taken != ( n.m_kind == e_kind::sub ) } );
                        left.push_back( { n.m_a, term.m_is_taken } );
                    }
                    else if ( const auto other{ std::ranges::find_if(
                                  terms, [ & ]( const term_t& t ) { return t.undoes( term ); } ) };
                              other != terms.end( ) ) {
                        terms.erase( other );

                        found = true;
                    }
                    else {
                        terms.push_back( term );
                    }
                }

                if ( !found )
                    return k_none;

                // what is added goes first
                std::ranges::stable_partition( terms, []( const term_t& t ) { return !t.m_is_taken; } );

                auto out{ constant( 0 ) };

                for ( const auto& t : terms )
                    out = m_arena.binary( t.m_is_taken ? e_kind::sub : e_kind::add, out, t.m_of );

                return out;
            }

            [[nodiscard]] id_t simpler_bitwise( ) {
                using rule_t = id_t ( c_simplifier::* )( );

                constexpr std::array< rule_t, 7 > k_rules{ &c_simplifier::with_own_complement,
                                                           &c_simplifier::value_less_constant,
                                                           &c_simplifier::with_fewer,
                                                           &c_simplifier::difference,
                                                           &c_simplifier::joined_constants,
                                                           &c_simplifier::joined_fields,
                                                           &c_simplifier::one_operand };

                for ( const auto rule : k_rules )
                    if ( const auto out{ ( this->*rule )( ) }; out != k_none )
                        return out;

                return k_none;
            }

            /// @brief what @p kind of @p a and @p b is the bitwise complement of, k_none if it is none
            [[nodiscard]] id_t complemented( const e_kind kind, const id_t a, const id_t b ) const {
                if ( kind == e_kind::nand || kind == e_kind::nor )
                    return a == b && is_whole( a ) ? a : k_none;
                if ( kind != e_kind::bit_xor )
                    return k_none;

                const auto [ x, c ]{ with_constant( a, b ) };

                return c == m_mask && is_whole( x ) ? x : k_none;
            }

            [[nodiscard]] id_t complemented( const id_t x ) const {
                const auto& n{ m_arena.at( x ) };
                return n.m_width == m_width ? complemented( n.m_kind, n.m_a, n.m_b ) : k_none;
            }

            /// @brief x & ~x and the like. vmprotect writes a zero as r & ~r, through its nand and nor handlers
            [[nodiscard]] id_t with_own_complement( ) {
                if ( complemented( m_a ) != m_b && complemented( m_b ) != m_a )
                    return k_none;

                return constant( m_kind == e_kind::bit_and || m_kind == e_kind::nor ? 0 : m_mask );
            }

            /// @brief ~( ~x + c ) is x - c
            [[nodiscard]] id_t value_less_constant( ) {
                const auto sum{ complemented( m_kind, m_a, m_b ) };
                const auto added{ sum != k_none ? added_to( sum ) : std::nullopt };

                if ( !added )
                    return k_none;

                const auto x{ complemented( added->m_to ) };

                return x != k_none ? m_arena.binary( e_kind::add, x, constant( 0 - added->m_constant ) ) : k_none;
            }

            /// @brief ~( x + y ) is ~x - y, and ~( x - y ) is ~x + y, where ~x is no longer than x. vmprotect has no
            ///        subtraction and writes a - b as ~( ~a + b )
            [[nodiscard]] id_t difference( ) {
                const auto of{ complemented( m_kind, m_a, m_b ) };

                if ( of == k_none )
                    return k_none;

                const auto n{ m_arena.at( of ) }; // a copy: building moves the nodes

                if ( n.m_kind == e_kind::sub ) {
                    const auto x{ inverted( n.m_a ) };
                    return x != k_none ? m_arena.binary( e_kind::add, x, n.m_b ) : k_none;
                }

                if ( n.m_kind != e_kind::add )
                    return k_none;

                for ( const auto& [ x, y ] : { std::pair{ n.m_a, n.m_b }, std::pair{ n.m_b, n.m_a } } )
                    if ( const auto not_x{ inverted( x ) }; not_x != k_none )
                        return m_arena.binary( e_kind::sub, not_x, y );

                return k_none;
            }

            /// @brief ~x if that takes no more operations than x
            [[nodiscard]] id_t inverted( const id_t x ) {
                if ( m_arena.constant_of( x ) || !is_whole( x ) )
                    return k_none;
                if ( const auto of{ complemented( x ) }; of != k_none )
                    return of;

                auto what{ masked( x ) };

                what.m_flipped ^= m_mask;

                return what.needs( m_mask ) <= what.m_operations ? build( what ) : k_none;
            }

            /// @brief @p x through the bitwise operations with constants it is made with, a few at most
            [[nodiscard]] masked_t masked( const id_t x ) const {
                constexpr std::size_t k_max_operations{ 4 };

                if ( const auto c{ m_arena.constant_of( x ) } )
                    return { .m_flipped = *c };

                masked_t out{ .m_of = x, .m_kept = m_mask };

                for ( ; out.m_operations < k_max_operations; ++out.m_operations ) {
                    const auto& n{ m_arena.at( out.m_of ) };

                    if ( n.m_width != m_width || !is_bitwise( n.m_kind ) )
                        break;

                    const auto [ value, c ]{ with_constant( n.m_a, n.m_b ) };

                    // a narrower value has zeroes above it
                    if ( ( !c && n.m_a != n.m_b ) || !is_whole( value ) )
                        break;
                    if ( c && cuts_address( *c, ~out.m_kept & m_mask ) )
                        break;

                    const auto of_zeroes{ apply_bitwise( n.m_kind, 0, c.value_or( 0 ) ) & m_mask };
                    const auto of_ones{ apply_bitwise( n.m_kind, m_mask, c.value_or( m_mask ) ) & m_mask };

                    out.m_of = value;
                    out.m_flipped ^= of_zeroes & out.m_kept;
                    out.m_kept &= of_zeroes ^ of_ones;
                }

                return out;
            }

            /// @brief whether @p c is an address that would lose some of the bits @p removed. what is left of it is
            ///        a number for this one address only, and it even looks like another address
            [[nodiscard]] bool cuts_address( const std::uint64_t c, const std::uint64_t removed ) const {
                const node_t address{ .m_kind = e_kind::constant, .m_width = m_width, .m_value = c };

                return removed != c
                    && removed != ( ~c & m_mask )
                    && m_arena.is_address( address, removed )
                    && m_arena.is_address( address, ~removed & m_mask );
            }

            [[nodiscard]] id_t build( const masked_t& what ) {
                if ( what.m_kept == 0 )
                    return constant( what.m_flipped );

                const auto value{ whole( what.m_of ) };

                if ( what.m_kept == m_mask ) {
                    if ( what.m_flipped == m_mask )
                        return m_arena.binary( e_kind::nand, value, value );

                    return what.m_flipped == 0 ? value
                                               : m_arena.binary( e_kind::bit_xor, value, constant( what.m_flipped ) );
                }

                const auto flipped{ constant( what.m_flipped ) };

                if ( what.m_flipped == ( ~what.m_kept & m_mask ) )
                    return m_arena.binary( e_kind::bit_or, value, flipped );

                const auto kept{ m_arena.binary( e_kind::bit_and, value, constant( what.m_kept ) ) };

                if ( what.m_flipped == 0 )
                    return kept;

                const auto is_apart{ ( what.m_flipped & what.m_kept ) == 0 };

                return m_arena.binary( is_apart ? e_kind::bit_or : e_kind::bit_xor, kept, flipped );
            }

            /// @brief several operations on one value and constants as fewer
            [[nodiscard]] id_t with_fewer( ) {
                const auto x{ masked( m_a ) };
                const auto y{ masked( m_b ) };

                if ( x.m_of != k_none && y.m_of != k_none && x.m_of != y.m_of )
                    return k_none;

                // each bit is decided by what a 0 and a 1 there give
                const auto     of_zeroes{ apply_bitwise( m_kind, x.of_zeroes( ), y.of_zeroes( ) ) & m_mask };
                const auto     of_ones{ apply_bitwise( m_kind, x.of_ones( ), y.of_ones( ) ) & m_mask };
                const masked_t made{ .m_of         = x.m_of != k_none ? x.m_of : y.m_of,
                                     .m_kept       = of_zeroes ^ of_ones,
                                     .m_flipped    = of_zeroes,
                                     .m_operations = 1 + x.m_operations + ( m_a != m_b ? y.m_operations : 0 ) };

                const auto is_cut{ [ & ]( const masked_t& operand ) {
                    return made.m_kept != 0 && cuts_address( operand.m_flipped, operand.m_kept & ~made.m_kept );
                } };

                return made.needs( m_mask ) < made.m_operations && !is_cut( x ) && !is_cut( y ) ? build( made )
                                                                                                : k_none;
            }

            /// @brief ( x ^ c1 ) ^ c2, and the same with & and |. only for an x narrower than the operation, the others
            ///        are done by with_fewer( )
            [[nodiscard]] id_t joined_constants( ) {
                const auto [ value, outer ]{ with_constant( m_a, m_b ) };
                const auto& n{ m_arena.at( value ) };

                if ( !outer
                     || n.m_kind != m_kind
                     || n.m_width != m_width
                     || m_kind == e_kind::nand
                     || m_kind == e_kind::nor )
                    return k_none;

                const auto [ x, inner ]{ with_constant( n.m_a, n.m_b ) };

                return inner ? m_arena.binary( m_kind, x, constant( apply_bitwise( m_kind, *inner, *outer ) ) )
                             : k_none;
            }

            /// @brief what an operation is that changes nothing of @p x or only inverts it
            [[nodiscard]] id_t one_operand( ) {
                if ( m_a == m_b && ( m_kind == e_kind::bit_and || m_kind == e_kind::bit_or ) )
                    return m_a;

                // nand( x, x ) is built as nand( x, ~0 ) is
                if ( m_a == m_b && m_kind == e_kind::nand )
                    return m_arena.binary( e_kind::nand, m_a, constant( m_mask ) );

                const auto [ x, c ]{ with_constant( m_a, m_b ) };

                if ( !c )
                    return k_none;
                if ( m_kind == e_kind::bit_or || m_kind == e_kind::bit_xor )
                    return *c == 0 ? whole( x ) : k_none;
                if ( m_kind != e_kind::bit_and )
                    return k_none;

                // above a value that was widened there is nothing to keep
                const auto& n{ m_arena.at( x ) };
                const auto  is_widened{ n.m_kind == e_kind::extract && m_arena.at( n.m_a ).m_width < n.m_width };
                const auto  may_be_set{ is_widened ? width_mask( m_arena.at( n.m_a ).m_width ) : m_mask };

                return ( *c & may_be_set ) == may_be_set ? whole( x ) : k_none;
            }

            /// @brief two fields of one value next to each other are one. a value the vm moves byte by byte is put
            ///        together like that
            [[nodiscard]] id_t joined_fields( ) {
                if ( m_kind != e_kind::bit_or )
                    return k_none;

                const auto x{ field_of( m_a ) };
                const auto y{ field_of( m_b ) };

                if ( !x || !y || x->m_of != y->m_of || ( x->m_end != y->m_first && y->m_end != x->m_first ) )
                    return k_none;

                const auto bytes{ width_mask( std::max( x->m_end, y->m_end ) )
                                  & ~width_mask( std::min( x->m_first, y->m_first ) ) };
                const auto mask{ m_arena.constant( bytes, m_arena.at( x->m_of ).m_width ) };

                return whole( m_arena.binary( e_kind::bit_and, x->m_of, mask ) );
            }

            /// @brief @p id as bytes of some value: v & M, or ( ( v >> 8k ) & M ) << 8k
            [[nodiscard]] std::optional< field_t > field_of( const id_t id ) const {
                const auto& n{ m_arena.at( id ) };

                if ( n.m_kind != e_kind::shl )
                    return masked_bytes( n );

                const auto count{ m_arena.constant_of( n.m_b ) };
                const auto low{ masked_bytes( m_arena.at( n.m_a ) ) };

                if ( !count || *count == 0 || *count % 8 != 0 || !low || low->m_first != 0 )
                    return std::nullopt;

                const auto& moved{ m_arena.at( low->m_of ) };
                const auto  first{ *count / 8 };

                // a count past the width would wrap
                if ( moved.m_kind != e_kind::shr
                     || m_arena.constant_of( moved.m_b ) != count
                     || first >= moved.m_width
                     || first + low->m_end > n.m_width )
                    return std::nullopt;

                return field_t{ moved.m_a, static_cast< std::uint8_t >( first ),
                                static_cast< std::uint8_t >( first + low->m_end ) };
            }

            /// @brief v & M with whole bytes in M, or v cut and widened again
            [[nodiscard]] std::optional< field_t > masked_bytes( const node_t& n ) const {
                if ( n.m_kind == e_kind::extract ) {
                    const auto& cut{ m_arena.at( n.m_a ) };
                    return cut.m_kind == e_kind::extract ? std::optional{ field_t{ cut.m_a, 0, cut.m_width } }
                                                         : std::nullopt;
                }

                if ( n.m_kind != e_kind::bit_and )
                    return std::nullopt;

                const auto [ value, mask ]{ with_constant( n.m_a, n.m_b ) };

                if ( !mask || *mask == 0 )
                    return std::nullopt;

                const auto first{ static_cast< std::uint8_t >( std::countr_zero( *mask ) / 8 ) };
                const auto end{ static_cast< std::uint8_t >( ( std::bit_width( *mask ) + 7 ) / 8 ) };

                return *mask == ( width_mask( end ) & ~width_mask( first ) )
                         ? std::optional{ field_t{ value, first, end } }
                         : std::nullopt;
            }

            c_arena&                       m_arena;
            e_kind                         m_kind;
            std::uint8_t                   m_width;
            std::uint64_t                  m_mask;
            id_t                           m_a;
            id_t                           m_b;
            std::optional< std::uint64_t > m_constant_a;
            std::optional< std::uint64_t > m_constant_b;
        };

    } // namespace

    id_t c_arena::binary( const e_kind kind, const id_t a, const id_t b ) {
        const auto width{ wider_of( a, b ) };

        if ( const auto out{ c_simplifier{ *this, kind, width, a, b }.simpler( ) }; out != k_none )
            return out;

        // ~x is kept as nand( x, x )
        if ( kind == e_kind::nand )
            for ( const auto& [ x, other ] : { std::pair{ a, b }, std::pair{ b, a } } )
                if ( constant_of( other ) == width_mask( width ) ) {
                    const auto operand{ extract( x, width ) };
                    return intern( { .m_kind = kind, .m_width = width, .m_a = operand, .m_b = operand } );
                }

        return intern( { .m_kind = kind, .m_width = width, .m_a = a, .m_b = b } );
    }

} // namespace devmp::symbolic
