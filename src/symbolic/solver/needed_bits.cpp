#include "needed_bits.hpp"

#include <array>
#include <bit>
#include <cstddef>
#include <optional>
#include <unordered_map>
#include <vector>

namespace devmp::symbolic::solver {

    namespace {

        using symbolic::e_kind;

        constexpr std::size_t k_max_visits{ 400'000 }; ///< a node counts once for every set of its bits read

        /// @brief a node and the bits of it that are read
        struct read_t {
            symbolic::id_t m_id{ symbolic::k_none };
            std::uint64_t  m_bits{ };

            bool operator==( const read_t& ) const = default;
        };

        struct hash_t {
            std::size_t operator( )( const read_t& r ) const noexcept {
                return ( std::size_t{ r.m_id } * 0x9E37'79B9'7F4A'7C15ULL ) ^ ( r.m_bits * 0xBF58'476D'1CE4'E5B9ULL );
            }
        };

        using reads_t = std::array< read_t, 3 >;

        /// @brief every bit up to the highest of @p bits: what a sum or a product takes those bits from
        [[nodiscard]] std::uint64_t and_below( const std::uint64_t bits ) {
            return bits == 0 ? 0 : ~std::uint64_t{ } >> std::countl_zero( bits );
        }

        [[nodiscard]] std::optional< std::uint64_t > constant_of(
            const symbolic::c_arena& arena, const symbolic::id_t id ) {
            const auto& n{ arena.at( id ) };
            return n.m_kind == e_kind::constant ? std::optional{ n.m_value } : std::nullopt;
        }

        /// @brief the bits an expression has whatever its inputs are
        struct known_t {
            std::uint64_t m_zeros{ };
            std::uint64_t m_ones{ };

            /// @brief the bits that are 1 for some inputs, as far as is known
            [[nodiscard]] std::uint64_t maybe( ) const noexcept { return ~m_zeros; }
        };

        /// @brief the bits a sum of @p a and @p b may take a carry into
        [[nodiscard]] std::uint64_t carries( const known_t& a, const known_t& b ) {
            // the carries grow with the operands, so the largest operands have them all
            return ( a.maybe( ) + b.maybe( ) ) ^ a.maybe( ) ^ b.maybe( );
        }

        class c_known {
        public:
            explicit c_known( const symbolic::c_arena& arena ) : m_arena{ arena } {}

            [[nodiscard]] known_t of( const symbolic::id_t id ) {
                std::vector< symbolic::id_t > stack{ id };

                while ( !stack.empty( ) ) {
                    const auto  at{ stack.back( ) };
                    const auto& n{ m_arena.at( at ) };
                    const auto  waits{ stack.size( ) };

                    if ( !m_of.contains( at ) )
                        for ( const auto child : { n.m_a, n.m_b, n.m_c } )
                            if ( child != symbolic::k_none && !m_of.contains( child ) )
                                stack.push_back( child );

                    if ( stack.size( ) != waits )
                        continue;

                    stack.pop_back( );

                    if ( !m_of.contains( at ) )
                        m_of.emplace( at, computed( n ) );
                }

                return m_of.at( id );
            }

        private:
            [[nodiscard]] known_t computed( const symbolic::node_t& n ) const {
                const auto mask{ symbolic::width_mask( n.m_width ) };
                const auto at{ [ & ]( const symbolic::id_t x ) { return m_of.at( x ); } };
                const auto within{
                    [ & ]( const known_t& k ) { return known_t{ k.m_zeros | ~mask, k.m_ones & mask }; } };
                const auto unless{ []( const bool plain, const known_t& k ) {
                    return plain ? k : known_t{ .m_zeros = k.m_ones, .m_ones = k.m_zeros };
                } };

                if ( symbolic::is_comparison( n.m_kind ) )
                    return { ~std::uint64_t{ 1 }, 0 };

                switch ( n.m_kind ) {
                    case e_kind::constant: return within( { ~n.m_value, n.m_value } );
                    case e_kind::extract:  return within( at( n.m_a ) );
                    case e_kind::select:
                        return within(
                            { at( n.m_b ).m_zeros & at( n.m_c ).m_zeros, at( n.m_b ).m_ones & at( n.m_c ).m_ones } );
                    case e_kind::bit_and:
                    case e_kind::nand:    {
                        const auto zeros{ at( n.m_a ).m_zeros | at( n.m_b ).m_zeros };
                        const auto ones{ at( n.m_a ).m_ones & at( n.m_b ).m_ones };
                        return within( unless( n.m_kind == e_kind::bit_and, { zeros, ones } ) );
                    }
                    case e_kind::bit_or:
                    case e_kind::nor:    {
                        const auto zeros{ at( n.m_a ).m_zeros & at( n.m_b ).m_zeros };
                        const auto ones{ at( n.m_a ).m_ones | at( n.m_b ).m_ones };
                        return within( unless( n.m_kind == e_kind::bit_or, { zeros, ones } ) );
                    }
                    case e_kind::bit_xor: {
                        const auto a{ at( n.m_a ) };
                        const auto b{ at( n.m_b ) };
                        return within(
                            { ( a.m_zeros & b.m_zeros ) | ( a.m_ones & b.m_ones ),
                              ( a.m_zeros & b.m_ones ) | ( a.m_ones & b.m_zeros ) } );
                    }
                    case e_kind::add: {
                        const auto a{ at( n.m_a ) };
                        const auto b{ at( n.m_b ) };
                        const auto clear{ ~carries( a, b ) };
                        return within(
                            { clear & a.m_zeros & b.m_zeros,
                              clear & ( ( a.m_ones & b.m_zeros ) | ( a.m_zeros & b.m_ones ) ) } );
                    }
                    case e_kind::shl:
                    case e_kind::shr: {
                        const auto by{ constant_of( m_arena, n.m_b ) };

                        if ( !by )
                            return within( { } );

                        const auto count{ *by & symbolic::shift_count_mask( n.m_width ) };
                        const auto a{ at( n.m_a ) };

                        return n.m_kind == e_kind::shl ? within( { ~( a.maybe( ) << count ), a.m_ones << count } )
                                                       : within( { ~( a.maybe( ) >> count ), a.m_ones >> count } );
                    }
                    default: return within( { } );
                }
            }

            const symbolic::c_arena&                      m_arena;
            std::unordered_map< symbolic::id_t, known_t > m_of{ };
        };

        /// @brief the bits of @p n's operands that @p bits of it come from
        [[nodiscard]] reads_t reads_of(
            const symbolic::c_arena& arena, c_known& known, const symbolic::node_t& n, const std::uint64_t bits ) {
            constexpr auto k_all{ ~std::uint64_t{ } };
            const auto     both{ [ & ]( const std::uint64_t of_each ) {
                return reads_t{ { { n.m_a, of_each }, { n.m_b, of_each }, { } } };
            } };

            switch ( n.m_kind ) {
                case e_kind::constant:
                case e_kind::symbol:
                case e_kind::unknown:  return { };
                case e_kind::extract:  return { { { n.m_a, bits }, { }, { } } };
                case e_kind::load:     return { { { n.m_a, k_all }, { }, { } } };
                case e_kind::select:   return { { { n.m_a, k_all }, { n.m_b, bits }, { n.m_c, bits } } };
                case e_kind::bit_xor:  return both( bits );
                case e_kind::add:      {
                    const auto a{ known.of( n.m_a ) };
                    const auto b{ known.of( n.m_b ) };
                    const auto each{ bits | and_below( bits & carries( a, b ) ) };

                    // no carry comes from the bits below as long as those known to be 0 stay 0
                    const auto below{ and_below( bits ) };

                    return {
                        { { n.m_a, each | ( below & a.m_zeros ) }, { n.m_b, each | ( below & b.m_zeros ) }, { } } };
                }
                case e_kind::sub:
                case e_kind::mul:     return both( and_below( bits ) );
                case e_kind::bit_and:
                case e_kind::nand:
                case e_kind::bit_or:
                case e_kind::nor:     {
                    // where one side decides the bit whatever its inputs are, the other is not read
                    const auto ands{ n.m_kind == e_kind::bit_and || n.m_kind == e_kind::nand };
                    const auto decided{ [ & ]( const symbolic::id_t side ) {
                        return ands ? known.of( side ).m_zeros : known.of( side ).m_ones;
                    } };
                    const auto by_b{ decided( n.m_b ) };

                    // decided by both: b is the one read
                    return { { { n.m_a, bits & ~by_b }, { n.m_b, bits & ( by_b | ~decided( n.m_a ) ) }, { } } };
                }
                case e_kind::shl:
                case e_kind::shr: {
                    const auto by{ constant_of( arena, n.m_b ) };

                    if ( !by )
                        return both( k_all );

                    const auto count{ *by & symbolic::shift_count_mask( n.m_width ) };

                    return {
                        { { n.m_a, n.m_kind == e_kind::shl ? bits >> count : bits << count }, { n.m_b, k_all }, { } } };
                }
                default: return both( k_all );
            }
        }

        /// @brief @p id, a node @p n, over what its operands became
        [[nodiscard]] symbolic::id_t rebuilt(
            symbolic::c_arena&                                          arena,
            const symbolic::id_t                                        id,
            const symbolic::node_t&                                     n,
            const reads_t&                                              reads,
            const std::unordered_map< read_t, symbolic::id_t, hash_t >& done ) {
            symbolic::operands_t now{ symbolic::k_none, symbolic::k_none, symbolic::k_none };
            auto                 same{ true };

            for ( std::size_t i{ }; i < reads.size( ); ++i ) {
                if ( reads[ i ].m_id == symbolic::k_none )
                    continue;

                now[ i ] = done.at( reads[ i ] );
                same     = same && now[ i ] == reads[ i ].m_id;
            }

            return same ? id : arena.with_operands( n, now );
        }

    } // namespace

    symbolic::id_t needed_bits( symbolic::c_arena& arena, const symbolic::id_t id, const std::uint64_t needed ) {
        const auto of{ [ & ]( const symbolic::id_t x, const std::uint64_t bits ) {
            return read_t{ x, bits & symbolic::width_mask( arena.at( x ).m_width ) };
        } };

        std::unordered_map< read_t, symbolic::id_t, hash_t > done{ };
        c_known                                              known{ arena };
        const auto                                           root{ of( id, needed ) };
        std::vector< std::pair< read_t, bool > >             stack{ { root, false } };

        while ( !stack.empty( ) ) {
            const auto [ at, opened ]{ stack.back( ) };

            if ( done.contains( at ) ) {
                stack.pop_back( );
                continue;
            }

            if ( done.size( ) > k_max_visits )
                return id;

            const auto n{ arena.at( at.m_id ) }; // a copy: building grows the arena

            if ( const auto k{ known.of( at.m_id ) }; ( at.m_bits & ~( k.m_zeros | k.m_ones ) ) == 0 ) {
                done.emplace( at, arena.constant( k.m_ones & at.m_bits, n.m_width ) );
                stack.pop_back( );
                continue;
            }

            auto reads{ reads_of( arena, known, n, at.m_bits ) };

            for ( auto& r : reads )
                if ( r.m_id != symbolic::k_none )
                    r = of( r.m_id, r.m_bits );

            if ( !opened ) {
                stack.back( ).second = true;

                for ( const auto& r : reads )
                    if ( r.m_id != symbolic::k_none && !done.contains( r ) )
                        stack.emplace_back( r, false );

                continue;
            }

            stack.pop_back( );
            done.emplace( at, rebuilt( arena, at.m_id, n, reads, done ) );
        }

        return done.at( root );
    }

} // namespace devmp::symbolic::solver
