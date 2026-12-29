#include "comparison.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <iterator>
#include <ranges>
#include <set>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/statistics.hpp"

namespace devmp::symbolic::solver {

    namespace {

        constexpr std::array k_comparisons{ e_kind::cmp_eq,  e_kind::cmp_ne,  e_kind::cmp_ult, e_kind::cmp_ule,
                                            e_kind::cmp_ugt, e_kind::cmp_uge, e_kind::cmp_slt, e_kind::cmp_sle,
                                            e_kind::cmp_sgt, e_kind::cmp_sge };

        [[nodiscard]] constexpr std::uint64_t sign_bit( const std::uint8_t width ) noexcept {
            return width_mask( width ) ^ width_mask( width ) >> 1;
        }

        /// @brief whether @p e names at most @p max_named symbols. false as well if it is too large to say
        [[nodiscard]] bool names_few( const c_arena& arena, const id_t e, const std::size_t max_named ) {
            constexpr std::size_t             k_max_nodes{ 50'000 };
            c_walk                            walk{ e };
            std::unordered_set< std::string > names{ };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::symbol )
                    names.insert( n.m_symbol );

                if ( names.size( ) > max_named || walk.seen( ) > k_max_nodes )
                    return false;

                walk.add_range( operands( n ) );
            }

            return true;
        }

        /// @brief numbers of @p width bytes that something in @p e is moved by, or moved back by. the smallest first
        [[nodiscard]] std::vector< std::uint64_t > steps_in(
            const c_arena& arena, const id_t e, const std::uint8_t width ) {
            constexpr std::size_t     k_max_steps{ 8 };
            const auto                mask{ width_mask( width ) };
            c_walk                    walk{ e };
            std::set< std::uint64_t > found{ };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::add || n.m_kind == e_kind::sub )
                    for ( const auto o : { n.m_a, n.m_b } )
                        if ( const auto step{ arena.constant_of( o ) } )
                            found.insert( { *step & mask, ( 0 - *step ) & mask } );

                walk.add_range( operands( n ) );
            }

            found.erase( 0 );

            auto out{ found | std::ranges::to< std::vector >( ) };

            std::ranges::stable_sort( out, { }, [ mask ]( const std::uint64_t v ) {
                return std::min( v, ( 0 - v ) & mask );
            } );

            out.resize( std::min( out.size( ), k_max_steps ) );

            return out;
        }

        class c_comparison_search {
        public:
            c_comparison_search( c_arena& arena, c_bit_blaster& blaster, const id_t condition )
                : m_arena{ arena },
                  m_blaster{ blaster },
                  m_condition{ condition } {
                for ( const auto& s : blaster.symbols( ) )
                    m_zeros.emplace( s.m_name, 0 );
            }

            [[nodiscard]] std::optional< id_t > with_number( const std::string& name, const std::uint32_t bits ) {
                const auto symbol{ symbol_of( name ) };
                const auto width{ width_for( bits, symbol.m_width ) };
                const auto x{ operand( symbol, width ) };

                if ( const auto whole{ with_number_below( name, x, width_mask( width ) ) } )
                    return whole;
                if ( const auto as_signed{ threshold( name, x, width_mask( width ), sign_bit( width ) ) } )
                    return as_signed;
                if ( bits == width * 8U )
                    return std::nullopt;

                // a few of its low bits
                const auto field{ low_bits( bits ) };
                const auto masked{ m_arena.binary( e_kind::bit_and, x, m_arena.constant( field, width ) ) };

                return with_number_below( name, masked, field );
            }

            [[nodiscard]] std::optional< id_t > of_two(
                const std::pair< std::string, std::uint32_t >& first,
                const std::pair< std::string, std::uint32_t >& second ) {
                const auto a{ symbol_of( first.first ) };
                const auto b{ symbol_of( second.first ) };
                const auto width{
                    std::max( width_for( first.second, a.m_width ), width_for( second.second, b.m_width ) ) };

                if ( width > std::min( a.m_width, b.m_width ) )
                    return std::nullopt;

                const auto x{ operand( a, width ) };
                const auto y{ operand( b, width ) };

                for ( const auto kind : k_comparisons )
                    if ( const auto out{ proven( m_arena.compare( kind, x, y ) ) } )
                        return out;

                if ( width == 8 )
                    if ( const auto out{ fit_32_bits( x, y ) } )
                        return out;

                // a loop compares its counter after the step
                for ( const auto step : steps_in( m_arena, m_condition, width ) ) {
                    if ( const auto out{ moved( { a.m_name, x }, { b.m_name, y }, step, width ) } )
                        return out;
                    if ( const auto out{ moved( { b.m_name, y }, { a.m_name, x }, step, width ) } )
                        return out;
                }

                return std::nullopt;
            }

        private:
            struct input_t {
                std::string m_name{ };
                id_t        m_id{ };
            };

            [[nodiscard]] symbol_t symbol_of( const std::string& name ) const {
                return *std::ranges::find( m_blaster.symbols( ), name, &symbol_t::m_name );
            }

            /// @brief the narrowest operand that has the low @p bits bits
            [[nodiscard]] static std::uint8_t width_for( const std::uint32_t bits, const std::uint8_t most ) {
                const auto bytes{ std::bit_ceil( ( bits + 7 ) / 8 ) };
                return bytes < most ? static_cast< std::uint8_t >( bytes ) : most;
            }

            [[nodiscard]] id_t operand( const symbol_t& symbol, const std::uint8_t width ) {
                return m_arena.extract( m_arena.symbol( symbol.m_name, symbol.m_width ), width );
            }

            [[nodiscard]] bool holds( const bindings_t& at ) const {
                return ( m_arena.evaluate( m_condition, at ).value_or( 0 ) & 1 ) != 0;
            }

            [[nodiscard]] std::optional< id_t > proven( const id_t candidate ) {
                const auto is_equal{ m_blaster.equivalent( m_condition, m_arena.extract( candidate, 1 ) ) };

                return is_equal.value_or( false ) && !m_blaster.bdd( ).overflow( ) ? std::optional{ candidate }
                                                                                   : std::nullopt;
            }

            /// @brief what a compiler asks before it divides 64 bits with the 32-bit instruction
            [[nodiscard]] std::optional< id_t > fit_32_bits( const id_t x, const id_t y ) {
                const auto any{ m_arena.binary( e_kind::bit_or, x, y ) };
                const auto limit{ m_arena.constant( std::uint64_t{ 1 } << 32, 8 ) };

                for ( const auto kind : { e_kind::cmp_ult, e_kind::cmp_uge } )
                    if ( const auto out{ proven( m_arena.compare( kind, any, limit ) ) } )
                        return out;

                return std::nullopt;
            }

            /// @brief a comparison of @p x + @p step with @p y
            [[nodiscard]] std::optional< id_t > moved(
                const input_t& x, const input_t& y, const std::uint64_t step, const std::uint8_t width ) {
                auto       kinds{ k_comparisons | std::ranges::to< std::vector >( ) };
                auto       at{ m_zeros };
                const auto top{ width_mask( width ) };
                const auto sign{ sign_bit( width ) };

                // comparisons differ where the two are nearly equal, and at the limits
                for ( const auto a : { std::uint64_t{ 0 }, std::uint64_t{ 5 }, sign - 1, sign, top } )
                    for ( const auto distance : { std::uint64_t{ 0 }, std::uint64_t{ 1 }, top } ) {
                        const auto b{ ( a + distance ) & top };

                        at[ x.m_name ] = ( a - step ) & top;
                        at[ y.m_name ] = b;

                        std::erase_if( kinds, [ &, is_true = holds( at ) ]( const e_kind kind ) {
                            return symbolic::holds( kind, a, b, width ) != is_true;
                        } );
                    }

                const auto sum{ m_arena.binary( e_kind::add, x.m_id, m_arena.constant( step, width ) ) };

                for ( const auto kind : kinds )
                    if ( const auto out{ proven( m_arena.compare( kind, sum, y.m_id ) ) } )
                        return out;

                return std::nullopt;
            }

            /// @brief @p x, which goes up to @p top, compared with a number without a sign
            [[nodiscard]] std::optional< id_t > with_number_below(
                const std::string& name, const id_t x, const std::uint64_t top ) {
                if ( const auto out{ one_value( name, x, top ) } )
                    return out;

                return threshold( name, x, top, 0 );
            }

            /// @brief whether @p x is one number, or is not
            [[nodiscard]] std::optional< id_t > one_value(
                const std::string& name, const id_t x, const std::uint64_t top ) {
                const auto width{ m_arena.at( x ).m_width };

                for ( const auto kind : { e_kind::cmp_eq, e_kind::cmp_ne } ) {
                    const auto where{ kind == e_kind::cmp_eq ? m_condition : negation( m_arena, m_condition ) };
                    const auto at{ m_blaster.satisfying( where, m_zeros ) };

                    if ( !at )
                        continue;

                    const auto number{ m_arena.constant( at->at( name ) & top, width ) };

                    if ( const auto out{ proven( m_arena.compare( kind, x, number ) ) } )
                        return out;
                }

                return std::nullopt;
            }

            /// @brief whether @p x is below some number, or is not
            /// @param sign 0, or the top bit: then the numbers are signed
            [[nodiscard]] std::optional< id_t > threshold(
                const std::string& name, const id_t x, const std::uint64_t top, const std::uint64_t sign ) {
                auto       at{ m_zeros };
                const auto holds_for{ [ & ]( const std::uint64_t place ) {
                    at[ name ] = place ^ sign; // places count from the smallest number
                    return holds( at );
                } };
                const auto holds_below{ holds_for( 0 ) };

                if ( holds_for( top ) == holds_below )
                    return std::nullopt;

                // a place where the answer changes. it is the only one if the guess is right
                std::uint64_t low{ };
                std::uint64_t high{ top };

                while ( high - low > 1 ) {
                    const auto middle{ low + ( high - low ) / 2 };

                    if ( holds_for( middle ) == holds_below )
                        low = middle;
                    else
                        high = middle;
                }

                const auto below{ sign != 0 ? e_kind::cmp_slt : e_kind::cmp_ult };
                const auto number{ m_arena.constant( high ^ sign, m_arena.at( x ).m_width ) };

                return proven( m_arena.compare( holds_below ? below : negated( below ), x, number ) );
            }

            c_arena&       m_arena;
            c_bit_blaster& m_blaster;
            id_t           m_condition{ }; ///< one byte
            bindings_t     m_zeros{ };     ///< for every symbol
        };

    } // namespace

    std::optional< id_t > comparison_or_constant(
        c_arena& arena, c_bit_blaster& blaster, const id_t c, const std::size_t max_named ) {
        const c_timed timed{ g_statistics.m_readable };

        // a diagram of a condition with many symbols takes long, and it is hardly ever a comparison of two of them
        if ( !names_few( arena, c, max_named ) )
            return std::nullopt;

        const auto bit{ arena.extract( c, 1 ) };
        const auto used{ blaster.bits_used( bit ) };

        if ( !used || used->size( ) > 2 )
            return std::nullopt;

        if ( used->empty( ) )
            return blaster.constant( bit ).transform(
                [ &arena ]( const auto v ) { return arena.constant( v & 1, 1 ); } );

        c_comparison_search search{ arena, blaster, bit };
        const auto          first{ used->begin( ) };

        return used->size( ) == 1 ? search.with_number( first->first, first->second )
                                  : search.of_two( *first, *std::next( first ) );
    }

    std::optional< id_t > simple_condition( c_arena& arena, c_bit_blaster& blaster, const id_t c ) {
        const auto out{ comparison_or_constant( arena, blaster, c, 2 ) };

        return out && is_comparison( arena.at( *out ).m_kind ) ? out : std::nullopt;
    }

    std::optional< id_t > simple_condition( c_arena& arena, const symbols_t& symbols, const id_t c ) {
        c_bit_blaster blaster{ arena, symbols };

        return simple_condition( arena, blaster, c );
    }

} // namespace devmp::symbolic::solver
