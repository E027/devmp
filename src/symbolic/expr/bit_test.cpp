#include "bit_test.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <map>
#include <ranges>
#include <set>
#include <span>
#include <utility>
#include <vector>

namespace devmp::symbolic {

    namespace {

        constexpr std::size_t   k_max_gates{ 64 };
        constexpr std::size_t   k_max_sums{ 8 };
        constexpr std::uint64_t k_minus_one{ ~std::uint64_t{ } }; ///< the factor of a value that is subtracted

        using factors_t = std::map< id_t, std::uint64_t >; ///< how often each value is in a sum, none 0 times

        struct sum_t {
            factors_t     m_factors{ };
            std::uint64_t m_constant{ };

            [[nodiscard]] bool operator==( const sum_t& ) const = default;
        };

        /// @brief m_a * a + m_b * b + m_constant, a sum in terms of two values
        struct linear_t {
            std::uint64_t m_a{ };
            std::uint64_t m_b{ };
            std::uint64_t m_constant{ };

            [[nodiscard]] constexpr std::uint64_t at( const std::uint64_t a, const std::uint64_t b ) const noexcept {
                return m_a * a + m_b * b + m_constant;
            }

            [[nodiscard]] constexpr bool is_constant( ) const noexcept { return m_a == 0 && m_b == 0; }

            [[nodiscard]] constexpr bool has_both( ) const noexcept { return m_a != 0 && m_b != 0; }
        };

        /// @brief one bit of the network
        struct gate_t {
            /// a constant, a bit of a sum (extract), a comparison of two sums, or an operation on gates before this one
            e_kind m_kind{ e_kind::constant };

            /// the bit itself, the sum and which bit of it, the two sums, or the gates
            std::array< std::size_t, 3 > m_of{ };
            std::uint8_t                 m_width{ }; ///< of a comparison, in bytes
        };

        /// @brief from m_from on, up to the next run, the answer is m_is_set
        struct run_t {
            std::uint64_t m_from{ };
            bool          m_is_set{ };
        };

        [[nodiscard]] constexpr std::uint64_t sign_of( const std::uint8_t width ) noexcept {
            return std::uint64_t{ 1 } << ( width * 8U - 1U );
        }

        /// @brief 1, 2, 4 or 8
        [[nodiscard]] constexpr std::uint8_t bytes_of( const std::size_t bits ) noexcept {
            return static_cast< std::uint8_t >( std::bit_ceil( ( bits + 7 ) / 8 ) );
        }

        /// @brief x if @p n is ~x, else k_none
        [[nodiscard]] id_t inverted( const c_arena& arena, const node_t& n ) {
            const auto is_all_ones{
                [ & ]( const id_t e ) { return arena.constant_of( e ) == width_mask( n.m_width ); } };

            if ( ( n.m_kind == e_kind::nand || n.m_kind == e_kind::nor ) && n.m_a == n.m_b )
                return n.m_a;
            if ( n.m_kind != e_kind::bit_xor )
                return k_none;
            if ( is_all_ones( n.m_b ) )
                return n.m_a;

            return is_all_ones( n.m_a ) ? n.m_b : k_none;
        }

        /// @brief whether @p e is @p of & c, with bit @p bit in c
        [[nodiscard]] bool keeps_bit( const c_arena& arena, const id_t e, const id_t of, const std::size_t bit ) {
            const auto& n{ arena.at( e ) };

            if ( n.m_kind != e_kind::bit_and || ( n.m_a != of && n.m_b != of ) )
                return false;

            const auto mask{ arena.constant_of( n.m_a == of ? n.m_b : n.m_a ) };

            return mask && ( *mask >> bit & 1U ) != 0;
        }

        void drop_zeroes( factors_t& factors ) {
            std::erase_if( factors, []( const auto& each ) { return each.second == 0; } );
        }

        /// @brief @p of_a times @p a and @p of_b times @p b
        [[nodiscard]] factors_t combined(
            const factors_t& a, const std::uint64_t of_a, const factors_t& b, const std::uint64_t of_b ) {
            factors_t out{ };

            for ( const auto& [ from, times ] : { std::pair{ &a, of_a }, std::pair{ &b, of_b } } )
                for ( const auto& [ e, factor ] : *from )
                    out[ e ] += factor * times;

            drop_zeroes( out );

            return out;
        }

        /// @brief the low @p bits bits of @p e as a sum
        [[nodiscard]] sum_t sum_of( const c_arena& arena, const id_t e, const std::size_t bits ) {
            constexpr std::size_t k_max_terms{ 32 };

            struct term_t {
                id_t          m_e{ };
                std::uint64_t m_factor{ };
            };

            sum_t                 out{ };
            std::vector< term_t > left{ { e, 1 } };

            for ( std::size_t terms{ }; !left.empty( ); ++terms ) {
                if ( terms == k_max_terms )
                    return { .m_factors = { { e, 1 } } };

                const auto [ x, factor ]{ left.back( ) };
                const auto& n{ arena.at( x ) };

                left.pop_back( );

                if ( n.m_kind == e_kind::constant ) {
                    out.m_constant += factor * n.m_value;
                    continue;
                }

                // of something narrower the bits above it are 0, they would not be the same in a sum of its operands
                if ( n.m_width * std::size_t{ 8 } < bits ) {
                    out.m_factors[ x ] += factor;
                    continue;
                }

                if ( n.m_kind == e_kind::extract ) {
                    left.emplace_back( n.m_a, factor );
                }
                else if ( n.m_kind == e_kind::add || n.m_kind == e_kind::sub ) {
                    left.emplace_back( n.m_a, factor );
                    left.emplace_back( n.m_b, n.m_kind == e_kind::add ? factor : 0 - factor );
                }
                else if ( const auto of{ inverted( arena, n ) }; of != k_none ) {
                    out.m_constant -= factor; // ~y is 0 - y - 1
                    left.emplace_back( of, 0 - factor );
                }
                else {
                    out.m_factors[ x ] += factor;
                }
            }

            drop_zeroes( out.m_factors );

            return out;
        }

        struct case_t {
            std::uint64_t m_a{ };
            std::uint64_t m_b{ };
        };

        /// @brief a pair of numbers of @p width bytes for each case: both signs, and a - b being 0, below 80..0h,
        ///        80..0h itself, or above
        [[nodiscard]] constexpr std::array< case_t, 12 > cases_of( const std::uint8_t width ) noexcept {
            const auto s{ sign_of( width ) };

            return { { { 5, 5 },
                       { s + 5, s + 5 },
                       { 7, 5 },
                       { s + 7, s + 5 },
                       { s + 5, 7 },
                       { 5, s + 7 },
                       { s + 5, 5 },
                       { 5, s + 5 },
                       { 5, 7 },
                       { s + 5, s + 7 },
                       { s + 7, 5 },
                       { 7, s + 5 } } };
        }

        /// @brief a bit as gates over bits of sums and comparisons of sums
        /// @note if one value is in all of the sums, each of those bits changes in few places, and between two of them
        ///       the answer is the same. with two values it depends on both signs and on what is left of the one
        ///       without the other: a few cases, all of which are tried
        class c_bit_network {
        public:
            c_bit_network( c_arena& arena, c_known_bits& known ) noexcept : m_arena{ arena }, m_known{ known } {}

            /// @brief lays out the bits @p bits of @p e, the last gate is whether one of them is set. false if it takes
            ///        too many
            [[nodiscard]] bool build( const id_t e, std::uint64_t bits ) {
                std::optional< std::size_t > any{ };

                for ( ; bits != 0; bits &= bits - 1 ) {
                    const auto key{ origin( { e, static_cast< std::size_t >( std::countr_zero( bits ) ) } ) };

                    if ( !add_gate( key ) || m_gates.size( ) == k_max_gates )
                        return false;

                    const auto one{ m_gate_of.at( key ) };

                    m_gates.push_back( { .m_kind = e_kind::bit_or, .m_of = { any.value_or( one ), one } } );

                    any = m_gates.size( ) - 1;
                }

                join_masked( );

                return any.has_value( );
            }

            /// @brief the answer as a comparison of the only value in it with a constant
            [[nodiscard]] std::optional< id_t > of_one( const e_bits_asked asked ) {
                const auto                first{ only_value( ) };
                const auto                negative{ combined( first.m_factors, k_minus_one, { }, 0 ) };
                std::vector< sum_t >      values{ };
                std::optional< answer_t > out{ };

                // one of the sums, or its complement, may be what is compared with 0. it goes with its constant then,
                // that may be an address
                for ( const auto i : sums_used( ) )
                    if ( const auto& s{ m_sums[ i ].m_sum }; s.m_factors == first.m_factors )
                        values.push_back( s );
                    else if ( s.m_factors == negative )
                        values.push_back( { .m_factors = first.m_factors, .m_constant = 0 - s.m_constant - 1 } );

                values.push_back( first );

                for ( const auto& v : values ) {
                    if ( out && out->m_is_simple )
                        break;

                    if ( const auto test{ of_value( v, asked ) }; test && ( !out || test->m_is_simple ) )
                        out = test;
                }

                return out.transform( []( const answer_t& o ) { return o.m_test; } );
            }

            /// @brief the answer as a comparison of the two values in it
            [[nodiscard]] std::optional< id_t > of_two( ) {
                const auto width{ width_read( ) };

                // cases_of has nothing on other bits than the sign
                if ( !std::ranges::all_of( m_gates, [ width ]( const gate_t& g ) {
                         return g.m_kind == e_kind::extract ? g.m_of[ 1 ] + 1 == width * std::size_t{ 8 }
                                                            : !is_comparison( g.m_kind ) || g.m_width == width;
                     } ) )
                    return std::nullopt;

                const auto size_of{ [ this ]( const std::size_t i ) { return m_sums[ i ].m_sum.m_factors.size( ); } };
                auto       used{ sums_used( ) | std::ranges::to< std::vector >( ) };

                std::erase_if( used, [ & ]( const std::size_t i ) { return size_of( i ) == 0; } );

                // the values themselves before their difference
                std::ranges::stable_sort( used, { }, size_of );

                for ( std::size_t j{ 1 }; j < used.size( ); ++j )
                    for ( std::size_t i{ }; i < j; ++i )
                        if ( const auto out{ comparison_of( used[ i ], used[ j ], width ) } )
                            return out;

                return std::nullopt;
            }

        private:
            using key_t     = std::pair< id_t, std::size_t >; ///< an expression and which bit of it. k_none for a 0
            using linears_t = std::vector< linear_t >;        ///< the sums, in the same order

            struct part_t {
                sum_t m_sum{ };
                id_t  m_node{ }; ///< an expression with this value
            };

            struct answer_t {
                id_t m_test{ };
                bool m_is_simple{ }; ///< with one constant
            };

            [[nodiscard]] bool add_gate( const key_t& key ) {
                std::vector< key_t > left{ key };

                while ( !left.empty( ) ) {
                    const auto next{ left.back( ) };

                    if ( m_gate_of.contains( next ) ) {
                        left.pop_back( );
                        continue;
                    }

                    if ( left.size( ) > k_max_gates || m_gates.size( ) == k_max_gates || m_sums.size( ) > k_max_sums )
                        return false;

                    const auto before{ left.size( ) };
                    const auto gate{ gate_for( next, left ) };

                    if ( left.size( ) != before )
                        continue;

                    left.pop_back( );
                    m_gate_of.emplace( next, m_gates.size( ) );
                    m_gates.push_back( gate );
                }

                return true;
            }

            /// @brief where the bit @p key comes from, through extracts and shifts
            [[nodiscard]] key_t origin( key_t key ) const {
                auto& [ e, bit ]{ key };

                while ( e != k_none ) {
                    const auto& n{ m_arena.at( e ) };
                    const auto  bits{ n.m_width * std::size_t{ 8 } };

                    if ( bit >= bits )
                        return { };

                    if ( n.m_kind == e_kind::extract ) {
                        e = n.m_a;
                        continue;
                    }

                    const auto is_left{ n.m_kind == e_kind::shl };
                    const auto by{ m_arena.constant_of( n.m_b ) };

                    if ( ( !is_left && n.m_kind != e_kind::shr ) || !by )
                        break;

                    const auto count{ *by & shift_count_mask( n.m_width ) };

                    if ( is_left ? bit < count : bit + count >= bits )
                        return { };

                    bit = is_left ? bit - count : bit + count;

                    e = n.m_a;
                }

                return key;
            }

            /// @brief the gate for the bit @p key. what has to be there before it is added to @p missing
            [[nodiscard]] gate_t gate_for( const key_t& key, std::vector< key_t >& missing ) {
                const auto [ e, bit ]{ key };

                if ( e == k_none )
                    return { };

                const auto& n{ m_arena.at( e ) };

                if ( n.m_kind == e_kind::constant )
                    return { .m_of = { n.m_value >> bit & 1U } };
                if ( is_comparison( n.m_kind ) )
                    return bit == 0 ? comparison( n ) : gate_t{ };
                if ( is_bitwise( n.m_kind ) )
                    return operation( n.m_kind, std::array{ key_t{ n.m_a, bit }, key_t{ n.m_b, bit } }, missing );

                if ( has_no_carry( n, bit ) )
                    return operation(
                        e_kind::bit_xor, std::array{ key_t{ n.m_a, bit }, key_t{ n.m_b, bit } }, missing );

                if ( n.m_kind == e_kind::select )
                    if ( const auto ones{ m_known.of( n.m_a ).maybe_ones( ) }; std::has_single_bit( ones ) )
                        return operation(
                            e_kind::select,
                            std::array{ key_t{ n.m_a, std::countr_zero( ones ) }, key_t{ n.m_b, bit },
                                        key_t{ n.m_c, bit } },
                            missing );

                return { .m_kind = e_kind::extract, .m_of = { index_of( e, bit + 1 ), bit } };
            }

            /// @brief whether bit @p bit of a sum comes from the same bit of the two operands alone
            [[nodiscard]] bool has_no_carry( const node_t& n, const std::size_t bit ) {
                if ( n.m_kind != e_kind::add )
                    return n.m_kind == e_kind::sub && bit == 0;

                return ( m_known.of( n.m_a ).maybe_ones( ) & m_known.of( n.m_b ).maybe_ones( ) & low_bits( bit ) ) == 0;
            }

            [[nodiscard]] gate_t operation(
                const e_kind kind, const std::span< const key_t > from, std::vector< key_t >& missing ) const {
                gate_t out{ .m_kind = kind };

                for ( std::size_t i{ }; i < from.size( ); ++i ) {
                    const auto key{ origin( from[ i ] ) };
                    const auto known{ m_gate_of.find( key ) };

                    if ( known != m_gate_of.end( ) )
                        out.m_of[ i ] = known->second;
                    else
                        missing.push_back( key );
                }

                return out;
            }

            [[nodiscard]] gate_t comparison( const node_t& n ) {
                const auto bits{ n.m_width * std::size_t{ 8 } };

                return { .m_kind  = n.m_kind,
                         .m_of    = { index_of( n.m_a, bits ), index_of( n.m_b, bits ) },
                         .m_width = n.m_width };
            }

            /// @brief the place in m_sums of the low @p bits bits of @p e
            [[nodiscard]] std::size_t index_of( const id_t e, const std::size_t bits ) {
                auto       sum{ sum_of( m_arena, e, bits ) };
                const auto at{ std::ranges::find( m_sums, sum, &part_t::m_sum ) };
                const auto index{ static_cast< std::size_t >( at - m_sums.begin( ) ) };

                if ( at == m_sums.end( ) )
                    m_sums.push_back( { std::move( sum ), e } );

                return index;
            }

            /// @brief takes a bit of x from the sum x & c where there is one, so that both are one value
            void join_masked( ) {
                for ( auto& g : m_gates ) {
                    if ( g.m_kind != e_kind::extract )
                        continue;

                    const auto of{ m_sums[ g.m_of[ 0 ] ].m_node };
                    const auto masked{ std::ranges::find_if( m_sums, [ & ]( const part_t& p ) {
                        const auto& factors{ p.m_sum.m_factors };
                        return factors.size( ) == 1 && keeps_bit( m_arena, factors.begin( )->first, of, g.m_of[ 1 ] );
                    } ) };

                    if ( masked != m_sums.end( ) )
                        g.m_of[ 0 ] = index_of( masked->m_sum.m_factors.begin( )->first, g.m_of[ 1 ] + 1 );
                }
            }

            [[nodiscard]] std::set< std::size_t > sums_used( ) const {
                std::set< std::size_t > out{ };

                for ( const auto& g : m_gates ) {
                    if ( g.m_kind == e_kind::extract || is_comparison( g.m_kind ) )
                        out.insert( g.m_of[ 0 ] );

                    if ( is_comparison( g.m_kind ) )
                        out.insert( g.m_of[ 1 ] );
                }

                return out;
            }

            /// @brief how many bytes of the sums the gates read
            [[nodiscard]] std::uint8_t width_read( ) const {
                std::uint8_t out{ 1 };

                for ( const auto& g : m_gates )
                    if ( g.m_kind == e_kind::extract )
                        out = std::max( out, bytes_of( g.m_of[ 1 ] + 1 ) );
                    else if ( is_comparison( g.m_kind ) )
                        out = std::max( out, g.m_width );

                return out;
            }

            /// @brief the first sum that is no constant, without its constant. at least one value in it is added
            [[nodiscard]] sum_t only_value( ) const {
                for ( const auto i : sums_used( ) )
                    if ( const auto& factors{ m_sums[ i ].m_sum.m_factors }; !factors.empty( ) )
                        return { .m_factors = std::ranges::contains( factors | std::views::values, 1U )
                                                ? factors
                                                : combined( factors, k_minus_one, { }, 0 ) };

                return { };
            }

            /// @brief the sums that are used, in terms of @p a and @p b. none if one of them has something else in it
            [[nodiscard]] std::optional< linears_t > in_terms_of( const sum_t& a, const sum_t& b ) const {
                using factor_t = std::uint64_t;

                constexpr std::array k_factors{ std::pair{ factor_t{ 0 }, factor_t{ 0 } },
                                                std::pair{ factor_t{ 1 }, factor_t{ 0 } },
                                                std::pair{ k_minus_one, factor_t{ 0 } },
                                                std::pair{ factor_t{ 0 }, factor_t{ 1 } },
                                                std::pair{ factor_t{ 0 }, k_minus_one },
                                                std::pair{ factor_t{ 1 }, k_minus_one },
                                                std::pair{ k_minus_one, factor_t{ 1 } } };

                linears_t out( m_sums.size( ) );

                for ( const auto i : sums_used( ) ) {
                    const auto& sum{ m_sums[ i ].m_sum };
                    const auto  found{ std::ranges::find_if( k_factors, [ & ]( const auto& w ) {
                        return combined( a.m_factors, w.first, b.m_factors, w.second ) == sum.m_factors;
                    } ) };

                    if ( found == k_factors.end( ) )
                        return std::nullopt;

                    out[ i ] = { .m_a = found->first,
                                 .m_b = found->second,
                                 .m_constant =
                                     sum.m_constant - found->first * a.m_constant - found->second * b.m_constant };
                }

                return out;
            }

            /// @brief the answer where the two values are @p a and @p b
            [[nodiscard]] bool is_set( const linears_t& sums, const std::uint64_t a, const std::uint64_t b ) const {
                std::array< std::uint64_t, k_max_gates > bits{ };

                for ( std::size_t i{ }; i < m_gates.size( ); ++i ) {
                    const auto& [ kind, of, width ]{ m_gates[ i ] };
                    const auto& [ x, y, z ]{ of };

                    if ( kind == e_kind::constant )
                        bits[ i ] = x;
                    else if ( kind == e_kind::extract )
                        bits[ i ] = sums[ x ].at( a, b ) >> y & 1U;
                    else if ( kind == e_kind::select )
                        bits[ i ] = bits[ bits[ x ] != 0 ? y : z ];
                    else if ( is_bitwise( kind ) )
                        bits[ i ] = apply_bitwise( kind, bits[ x ], bits[ y ] ) & 1U;
                    else
                        bits[ i ] = holds(
                                        kind, sums[ x ].at( a, b ) & width_mask( width ),
                                        sums[ y ].at( a, b ) & width_mask( width ), width )
                                      ? 1
                                      : 0;
                }

                return bits[ m_gates.size( ) - 1 ] != 0;
            }

            /// @brief the answer as a comparison of @p value with a constant
            [[nodiscard]] std::optional< answer_t > of_value( const sum_t& value, const e_bits_asked asked ) {
                const auto sums{ in_terms_of( value, { } ) };

                if ( !sums )
                    return std::nullopt;

                const auto width{ width_read( ) };
                const auto y{ node_of( value, width ) };
                const auto most{ y ? m_known.of( *y ).maybe_ones( ) & width_mask( width ) : 0 };
                const auto places{ y ? changes( *sums, most, width ) : std::nullopt };

                if ( !places )
                    return std::nullopt;

                std::vector< run_t > runs{ };

                for ( const auto at : *places )
                    if ( const auto now{ is_set( *sums, at, 0 ) }; runs.empty( ) || runs.back( ).m_is_set != now )
                        runs.push_back( { at, now } );

                const auto only{ only_bit( ) };
                const auto is_simple{ runs.size( ) < 3 || is_one_constant( runs, width ) };

                if ( only && !is_simple )
                    return asked == e_bits_asked::decide ? sign_test( *only, *sums ) : std::nullopt;

                // the bit of a value itself, there is no arithmetic to get rid of
                if ( only && asked == e_bits_asked::are_part && ( *sums )[ only->m_of[ 0 ] ].m_constant == 0 )
                    return std::nullopt;

                return comparison_of( *y, width, runs, most ).transform( [ & ]( const id_t e ) {
                    return answer_t{ without_constant( e, value, width ), is_simple };
                } );
            }

            /// @brief the bit of a sum the whole network is made of, if there is just one
            [[nodiscard]] std::optional< gate_t > only_bit( ) const {
                std::optional< gate_t > out{ };

                for ( const auto& g : m_gates ) {
                    if ( is_comparison( g.m_kind ) || ( out && g.m_kind == e_kind::extract ) )
                        return std::nullopt;

                    if ( g.m_kind == e_kind::extract )
                        out = g;
                }

                return out;
            }

            /// @brief the answer as a test of the sign that @p bit is, if it is one
            [[nodiscard]] std::optional< answer_t > sign_test( const gate_t& bit, const linears_t& sums ) {
                const auto [ sum, place, unused ]{ bit.m_of };
                const auto width{ bytes_of( place + 1 ) };

                if ( place + 1 != width * std::size_t{ 8 } )
                    return std::nullopt;

                const auto is_same{ is_set( sums, 0, 0 ) == ( ( sums[ sum ].at( 0, 0 ) >> place & 1U ) != 0 ) };

                return answer_t{ .m_test = m_arena.compare(
                                     is_same ? e_kind::cmp_slt : e_kind::cmp_sge,
                                     m_arena.extract( m_sums[ sum ].m_node, width ), m_arena.constant( 0, width ) ),
                                 .m_is_simple = true };
            }

            /// @brief @p sum as an expression of @p width bytes. none if there is no value in it, or one more than once
            [[nodiscard]] std::optional< id_t > node_of( const sum_t& sum, const std::uint8_t width ) {
                auto out{ k_none };

                // what is added first, then what is subtracted
                for ( const auto wanted : { std::uint64_t{ 1 }, k_minus_one } )
                    for ( const auto& [ e, factor ] : sum.m_factors ) {
                        if ( factor != 1 && factor != k_minus_one )
                            return std::nullopt;
                        if ( factor != wanted )
                            continue;

                        const auto x{ m_arena.extract( e, width ) };

                        out = out == k_none ? x : m_arena.binary( wanted == 1 ? e_kind::add : e_kind::sub, out, x );
                    }

                if ( out == k_none )
                    return std::nullopt;

                return m_arena.binary( e_kind::add, out, m_arena.constant( sum.m_constant, width ) );
            }

            /// @brief whether three runs come from a comparison with one constant: a single value differs from all
            ///        others, or the comparison is a signed one
            [[nodiscard]] static bool is_one_constant( const std::span< const run_t > runs, const std::uint8_t width ) {
                const auto sign{ sign_of( width ) };

                return runs.size( ) == 3
                    && ( runs[ 2 ].m_from - runs[ 1 ].m_from == 1
                         || runs[ 1 ].m_from == sign
                         || runs[ 2 ].m_from == sign );
            }

            /// @brief every value from 0 to @p most, 0 itself included, at which a gate may change. none if there are
            ///        too many
            [[nodiscard]] std::optional< std::vector< std::uint64_t > > changes(
                const linears_t& sums, const std::uint64_t most, const std::uint8_t width ) const {
                std::vector< std::uint64_t > out{ 0 };

                for ( const auto& g : m_gates )
                    if ( ( g.m_kind == e_kind::extract && !add_flips( out, sums[ g.m_of[ 0 ] ], g.m_of[ 1 ], most ) )
                         || ( is_comparison( g.m_kind ) && !add_limits( out, g, sums, most ) ) )
                        return std::nullopt;

                for ( auto& at : out )
                    at &= width_mask( width );

                std::ranges::sort( out );

                out.erase( std::ranges::unique( out ).begin( ), out.end( ) );

                std::erase_if( out, [ most ]( const std::uint64_t at ) { return at > most; } );

                return out;
            }

            /// @brief adds where bit @p bit of @p sum flips on the way up to @p most. false if it does so too often
            [[nodiscard]] static bool add_flips(
                std::vector< std::uint64_t >& out,
                const linear_t&               sum,
                const std::size_t             bit,
                const std::uint64_t           most ) {
                constexpr std::uint64_t k_max_flips{ 4 };

                if ( sum.is_constant( ) )
                    return true;
                if ( most >> bit > k_max_flips )
                    return false;

                // y + c passes a multiple of 2^bit at 0 - c, and c - y at c + 1
                const auto first{ ( sum.m_a == 1 ? 0 - sum.m_constant : sum.m_constant + 1 ) & low_bits( bit ) };

                for ( std::uint64_t i{ }; i <= most >> bit; ++i )
                    out.push_back( first + ( i << bit ) );

                return true;
            }

            /// @brief adds where the comparison @p g may change. false if it is not between the value and a constant,
            ///        or reads fewer bytes than @p most has
            [[nodiscard]] static bool add_limits(
                std::vector< std::uint64_t >& out, const gate_t& g, const linears_t& sums, const std::uint64_t most ) {
                const auto& a{ sums[ g.m_of[ 0 ] ] };
                const auto& b{ sums[ g.m_of[ 1 ] ] };

                if ( a.is_constant( ) && b.is_constant( ) )
                    return true;
                if ( ( !a.is_constant( ) && !b.is_constant( ) ) || most > width_mask( g.m_width ) )
                    return false;

                const auto& moved{ a.is_constant( ) ? b : a };
                const auto  limit{ a.is_constant( ) ? a.m_constant : b.m_constant };

                for ( const auto v : { std::uint64_t{ }, limit, limit + 1, sign_of( g.m_width ) } ) {
                    const auto at{ moved.m_a == 1 ? v - moved.m_constant : moved.m_constant - v };

                    out.push_back( at & width_mask( g.m_width ) );

                    if ( moved.m_a != 1 )
                        out.push_back( ( at + 1 ) & width_mask( g.m_width ) );
                }

                return true;
            }

            /// @brief @p runs of @p y, which goes up to @p most, as one comparison with a constant
            [[nodiscard]] std::optional< id_t > comparison_of(
                const id_t                     y,
                const std::uint8_t             width,
                const std::span< const run_t > runs,
                const std::uint64_t            most ) {
                using enum e_kind;

                const auto starts_set{ runs[ 0 ].m_is_set };
                const auto test{ [ & ]( const e_kind if_set, const e_kind if_not, const std::uint64_t number ) {
                    return m_arena.compare( starts_set ? if_set : if_not, y, m_arena.constant( number, width ) );
                } };

                if ( runs.size( ) == 1 )
                    return m_arena.constant( starts_set ? 1 : 0, 1 );

                const auto sign{ sign_of( width ) };
                const auto from{ runs[ 1 ].m_from };

                if ( runs.size( ) == 2 ) {
                    if ( from == 1 )
                        return test( cmp_eq, cmp_ne, 0 );
                    if ( from == most )
                        return test( cmp_ne, cmp_eq, most );
                    if ( from == sign )
                        return test( cmp_sge, cmp_slt, 0 );

                    return test( cmp_ult, cmp_uge, from );
                }

                if ( runs.size( ) != 3 )
                    return std::nullopt;

                const auto to{ runs[ 2 ].m_from };

                if ( to - from == 1 )
                    return test( cmp_ne, cmp_eq, from );
                if ( to == sign )
                    return test( cmp_slt, cmp_sge, from );
                if ( from == sign )
                    return test( cmp_sge, cmp_slt, to );

                // from <= y < to, or the opposite
                return m_arena.compare(
                    starts_set ? cmp_uge : cmp_ult, m_arena.binary( sub, y, m_arena.constant( from, width ) ),
                    m_arena.constant( to - from, width ) );
            }

            /// @brief x + c == d as x == d - c, and a - b == 0 as a == b. any other comparison stays
            [[nodiscard]] id_t without_constant( const id_t e, const sum_t& value, const std::uint8_t width ) {
                const node_t n{ m_arena.at( e ) };

                if ( n.m_kind != e_kind::cmp_eq && n.m_kind != e_kind::cmp_ne )
                    return e;

                const auto rest{ ( m_arena.at( n.m_b ).m_value - value.m_constant ) & width_mask( width ) };
                const auto of{ node_of( { .m_factors = value.m_factors }, width ).value_or( n.m_a ) };

                if ( const node_t difference{ m_arena.at( of ) }; difference.m_kind == e_kind::sub && rest == 0 )
                    return m_arena.compare( n.m_kind, difference.m_a, difference.m_b );

                return m_arena.compare( n.m_kind, of, m_arena.constant( rest, width ) );
            }

            /// @brief the answer as a comparison of the sums @p i and @p j of @p width bytes
            [[nodiscard]] std::optional< id_t > comparison_of(
                const std::size_t i, const std::size_t j, const std::uint8_t width ) {
                using enum e_kind;

                const auto sums{ in_terms_of( m_sums[ i ].m_sum, m_sums[ j ].m_sum ) };

                if ( !sums || !std::ranges::all_of( m_gates, [ & ]( const gate_t& g ) {
                         return is_same_in_case( g, *sums, width );
                     } ) )
                    return std::nullopt;

                const auto a{ m_arena.extract( m_sums[ i ].m_node, width ) };
                const auto b{ m_arena.extract( m_sums[ j ].m_node, width ) };
                const auto of_a{ m_known.of( a ) };
                const auto of_b{ m_known.of( b ) };
                const auto may_be{ [ sign = sign_of( width ) ]( const known_bits_t& known, const std::uint64_t v ) {
                    return ( ( v & sign ) != 0 ? known.m_zeros & sign : known.m_ones & sign ) == 0;
                } };

                // where the difference is b - a, b goes to the left
                const auto is_turned{ std::ranges::any_of( *sums, []( const linear_t& s ) {
                    return s.m_a == k_minus_one && s.m_b == 1;
                } ) };

                struct answered_t {
                    std::uint64_t m_left{ };
                    std::uint64_t m_right{ };
                    bool          m_is_set{ };
                };

                std::vector< answered_t > answered{ };

                for ( const auto& [ x, y ] : cases_of( width ) )
                    if ( may_be( of_a, x ) && may_be( of_b, y ) )
                        answered.push_back( { is_turned ? y : x, is_turned ? x : y, is_set( *sums, x, y ) } );

                for ( const auto kind :
                      { cmp_eq, cmp_ne, cmp_ult, cmp_ule, cmp_ugt, cmp_uge, cmp_slt, cmp_sle, cmp_sgt, cmp_sge } )
                    if ( std::ranges::all_of( answered, [ & ]( const answered_t& c ) {
                             return holds( kind, c.m_left, c.m_right, width ) == c.m_is_set;
                         } ) )
                        return m_arena.compare( kind, is_turned ? b : a, is_turned ? a : b );

                return std::nullopt;
            }

            /// @brief whether the gate @p g has one value for all numbers that belong to the same of cases_of
            [[nodiscard]] static bool is_same_in_case(
                const gate_t& g, const linears_t& sums, const std::uint8_t width ) {
                const auto sign{ sign_of( width ) };
                const auto mask{ width_mask( width ) };

                if ( g.m_kind == e_kind::extract ) {
                    const auto& s{ sums[ g.m_of[ 0 ] ] };

                    // c - y is ~( y - c - 1 )
                    const auto is_negative{ s.m_a == k_minus_one || ( s.m_a == 0 && s.m_b == k_minus_one ) };
                    const auto constant{ ( is_negative ? 0 - s.m_constant - 1 : s.m_constant ) & mask };

                    return s.is_constant( )
                        || constant == 0
                        || constant == sign
                        || ( s.has_both( ) && ( constant == mask || constant == sign - 1 ) );
                }

                if ( !is_comparison( g.m_kind ) )
                    return true;

                const auto& x{ sums[ g.m_of[ 0 ] ] };
                const auto& y{ sums[ g.m_of[ 1 ] ] };

                if ( ( x.m_constant & mask ) != 0 || ( y.m_constant & mask ) != 0 )
                    return false;

                const auto is_a{ []( const linear_t& s ) { return s.m_a == 1 && s.m_b == 0; } };
                const auto is_b{ []( const linear_t& s ) { return s.m_a == 0 && s.m_b == 1; } };

                if ( !x.is_constant( ) && !y.is_constant( ) )
                    return ( is_a( x ) && is_b( y ) ) || ( is_b( x ) && is_a( y ) );

                // comparisons with 0. of a value alone the cases have nothing but the sign
                return x.has_both( )
                    || y.has_both( )
                    || ( x.is_constant( ) && y.is_constant( ) )
                    || ( ( g.m_kind == e_kind::cmp_slt || g.m_kind == e_kind::cmp_sge ) && ( is_a( x ) || is_b( x ) ) );
            }

            c_arena&                       m_arena;
            c_known_bits&                  m_known;
            std::vector< part_t >          m_sums{ };
            std::vector< gate_t >          m_gates{ }; ///< each after those it is made of
            std::map< key_t, std::size_t > m_gate_of{ };
        };

    } // namespace

    std::optional< id_t > bit_test(
        c_arena& arena, c_known_bits& known, const id_t e, const std::uint64_t bits, const e_bits_asked asked ) {
        c_bit_network network{ arena, known };

        if ( !network.build( e, bits ) )
            return std::nullopt;

        return network.of_one( asked ).or_else( [ &network ] { return network.of_two( ); } );
    }

} // namespace devmp::symbolic
