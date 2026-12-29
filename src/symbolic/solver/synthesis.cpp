#include "synthesis.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <iterator>
#include <map>
#include <ranges>
#include <set>
#include <span>
#include <tuple>
#include <utility>

#include "random.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic::solver {

    namespace {

        constexpr std::size_t k_samples{ 48 };

        /// @brief an expression with its values on the samples
        struct operand_t {
            id_t                         m_id{ };
            std::vector< std::uint64_t > m_values{ };
        };

        // a form is written once, as a function of one of these two: they make its value on a sample out of it, or the
        // expression

        struct on_sample_t {
            std::size_t  m_sample{ };
            std::uint8_t m_width{ };

            [[nodiscard]] std::uint64_t of( const operand_t& x ) const { return x.m_values[ m_sample ]; }

            [[nodiscard]] static std::uint64_t number( const std::uint64_t value ) { return value; }

            [[nodiscard]] std::uint64_t binary(
                const e_kind kind, const std::uint64_t a, const std::uint64_t b ) const {
                return operate( kind, m_width, a, b ).value_or( 0 );
            }
        };

        struct in_arena_t {
            c_arena&     m_arena;
            std::uint8_t m_width{ };

            [[nodiscard]] static id_t of( const operand_t& x ) { return x.m_id; }

            [[nodiscard]] id_t number( const std::uint64_t value ) const { return m_arena.constant( value, m_width ); }

            [[nodiscard]] id_t binary( const e_kind kind, const id_t a, const id_t b ) const {
                return m_arena.binary( kind, a, b );
            }
        };

        /// @brief @p x times it is 1 in 64 bits. @p x is odd
        [[nodiscard]] std::uint64_t inverse( const std::uint64_t x ) {
            auto out{ x };

            // three bits are right at first, and twice as many after every round
            for ( int i{ }; i < 5; ++i )
                out *= 2 - x * out;

            return out;
        }

        /// @brief looks through small forms for one with the wanted values. all operands are as wide as it is
        class c_search {
        public:
            using form_t = std::optional< id_t >;

            /// @param is_taken asked for a form that is right on every sample
            c_search(
                c_arena&                      arena,
                const std::uint8_t            width,
                std::vector< std::uint64_t >  wanted,
                std::function< bool( id_t ) > is_taken )
                : m_arena{ arena },
                  m_width{ width },
                  m_wanted{ std::move( wanted ) },
                  m_is_taken{ std::move( is_taken ) } {}

            /// @brief @p x and a number. where the number is 0 it is @p x alone
            [[nodiscard]] form_t of_one( const operand_t& x ) const {
                const auto wanted{ m_wanted.front( ) };
                const auto first{ x.m_values.front( ) };

                // a mask has all bits that are ever wanted, and none has to be set that is missing once
                const auto ever{ std::ranges::fold_left( m_wanted, std::uint64_t{ }, std::bit_or{ } ) };
                const auto always{ std::ranges::fold_left( m_wanted, ~std::uint64_t{ }, std::bit_and{ } ) };

                return with_number( e_kind::add, x, wanted - first )
                    .or_else( [ & ] { return with_number( e_kind::bit_xor, x, wanted ^ first ); } )
                    .or_else( [ & ] {
                        return attempt( [ & ]( const auto& make ) {
                            return make.binary( e_kind::sub, make.number( wanted + first ), make.of( x ) );
                        } );
                    } )
                    .or_else( [ & ] { return with_number( e_kind::bit_and, x, ever ); } )
                    .or_else( [ & ] { return with_number( e_kind::bit_or, x, always ); } )
                    .or_else( [ & ] { return multiplied( x ); } )
                    .or_else( [ & ] { return shifted( x ); } );
            }

            /// @brief some of @p inputs, at most three, with one operation less than there are of them and a number
            [[nodiscard]] form_t of_inputs( const std::span< const operand_t > inputs ) const {
                for ( const auto& x : inputs )
                    if ( const auto out{ of_one( x ) } )
                        return out;

                for ( std::size_t i{ }; i < inputs.size( ); ++i )
                    for ( std::size_t j{ i + 1 }; j < inputs.size( ); ++j )
                        if ( const auto out{ of_two( inputs[ i ], inputs[ j ] ) } )
                            return out;

                std::array< std::size_t, 3 > order{ 0, 1, 2 };

                if ( inputs.size( ) == order.size( ) )
                    do {
                        const auto& [ x, y, z ]{ order };

                        if ( const auto out{ of_three( inputs[ x ], inputs[ y ], inputs[ z ] ) } )
                            return out;
                    } while ( std::ranges::next_permutation( order ).found );

                return std::nullopt;
            }

        private:
            /// @brief one operation on @p x and @p y, with a number after it or the second one inverted before
            [[nodiscard]] form_t of_two( const operand_t& x, const operand_t& y ) const {
                for ( const auto kind :
                      { e_kind::add, e_kind::sub, e_kind::bit_xor, e_kind::bit_and, e_kind::bit_or, e_kind::mul } )
                    if ( const auto out{ and_number( kind, x, y ) } )
                        return out;

                return with_inverted( x, y )
                    .or_else( [ & ] { return and_number( e_kind::sub, y, x ); } )
                    .or_else( [ & ] { return with_inverted( y, x ); } );
            }

            /// @brief ( @p x ? @p y ) ? @p z
            [[nodiscard]] form_t of_three( const operand_t& x, const operand_t& y, const operand_t& z ) const {
                static constexpr std::array k_kinds{ e_kind::add, e_kind::sub, e_kind::bit_xor, e_kind::bit_and,
                                                     e_kind::bit_or };

                for ( const auto& [ first, second ] : std::views::cartesian_product( k_kinds, k_kinds ) )
                    if ( const auto out{ attempt( [ & ]( const auto& make ) {
                             return make.binary(
                                 second, make.binary( first, make.of( x ), make.of( y ) ), make.of( z ) );
                         } ) } )
                        return out;

                return std::nullopt;
            }

            [[nodiscard]] form_t attempt( const auto& form ) const {
                for ( std::size_t s{ }; s < m_wanted.size( ); ++s )
                    if ( form( on_sample_t{ s, m_width } ) != m_wanted[ s ] )
                        return std::nullopt;

                const auto made{ form( in_arena_t{ m_arena, m_width } ) };

                return m_is_taken( made ) ? form_t{ made } : std::nullopt;
            }

            [[nodiscard]] form_t with_number(
                const e_kind kind, const operand_t& x, const std::uint64_t number ) const {
                return attempt(
                    [ & ]( const auto& make ) { return make.binary( kind, make.of( x ), make.number( number ) ); } );
            }

            [[nodiscard]] form_t multiplied( const operand_t& x ) const {
                const auto odd{ std::ranges::find_if( x.m_values, []( const auto v ) { return ( v & 1 ) != 0; } ) };

                // only an odd value tells the factor
                return odd != x.m_values.end( )
                         ? with_number( e_kind::mul, x, m_wanted[ odd - x.m_values.begin( ) ] * inverse( *odd ) )
                         : std::nullopt;
            }

            [[nodiscard]] form_t shifted( const operand_t& x ) const {
                for ( std::uint64_t count{ 1 }; count < std::uint64_t{ 8 } * m_width; ++count )
                    for ( const auto kind : { e_kind::shl, e_kind::shr } )
                        if ( const auto out{ with_number( kind, x, count ) } )
                            return out;

                return std::nullopt;
            }

            /// @brief ( @p x @p kind @p y ) + number, or ^ number
            [[nodiscard]] form_t and_number( const e_kind kind, const operand_t& x, const operand_t& y ) const {
                const auto both{
                    [ & ]( const auto& make ) { return make.binary( kind, make.of( x ), make.of( y ) ); } };
                const auto first{ both( on_sample_t{ 0, m_width } ) };
                const auto wanted{ m_wanted.front( ) };

                for ( const auto& [ last, number ] :
                      { std::pair{ e_kind::add, wanted - first }, std::pair{ e_kind::bit_xor, wanted ^ first } } )
                    if ( const auto out{ attempt( [ & ]( const auto& make ) {
                             return make.binary( last, both( make ), make.number( number ) );
                         } ) } )
                        return out;

                return std::nullopt;
            }

            /// @brief @p x & ~@p y, or | ~@p y
            [[nodiscard]] form_t with_inverted( const operand_t& x, const operand_t& y ) const {
                for ( const auto kind : { e_kind::bit_and, e_kind::bit_or } )
                    if ( const auto out{ attempt( [ & ]( const auto& make ) {
                             return make.binary(
                                 kind, make.of( x ),
                                 make.binary( e_kind::bit_xor, make.of( y ), make.number( width_mask( m_width ) ) ) );
                         } ) } )
                        return out;

                return std::nullopt;
            }

            c_arena&                      m_arena;
            std::uint8_t                  m_width{ };
            std::vector< std::uint64_t >  m_wanted{ };
            std::function< bool( id_t ) > m_is_taken{ };
        };

        /// @brief a value of a symbol with the bits @p mask on sample @p s: the limits, then small ones, then any
        [[nodiscard]] std::uint64_t sample(
            const std::size_t s, const std::uint64_t mask, const std::uint64_t random ) {
            constexpr std::size_t k_first_large{ 16 };

            const auto       sign{ mask ^ mask >> 1 };
            const std::array limits{ std::uint64_t{ }, std::uint64_t{ 1 }, mask, sign, sign - 1 };

            if ( s < limits.size( ) )
                return limits[ s ];

            return random & ( s < k_first_large ? 0xFF : mask );
        }

    } // namespace

    c_synthesizer::c_synthesizer( c_arena& arena, symbols_t symbols, const std::uint64_t budget )
        : m_arena{ arena },
          m_symbols{ std::move( symbols ) },
          m_samples( k_samples ),
          m_memos( k_samples ),
          m_budget{ budget } {
        c_random random{ 0x5E'ED0F'D3B1'7A11 };

        for ( std::size_t s{ }; s < k_samples; ++s )
            for ( const auto& [ name, width ] : m_symbols )
                m_samples[ s ].emplace( name, sample( s, width_mask( width ), random( ) ) );

        restart( );
    }

    void c_synthesizer::restart( ) {
        constexpr std::size_t k_max_nodes{ 400'000 };

        if ( m_blaster )
            m_dropped_work = work( );

        m_blaster = std::make_unique< c_bit_blaster >( m_arena, m_symbols, k_max_nodes );
    }

    bool c_synthesizer::has_no_work_left( ) {
        m_out_of_work = m_out_of_work || work( ) > m_budget;
        return m_out_of_work;
    }

    const std::vector< std::string >& c_synthesizer::names_in( const id_t id ) {
        post_order(
            id, [ this ]( const id_t x ) { return m_names.contains( x ); },
            [ this ]( const id_t x ) { return operands( m_arena.at( x ) ); },
            [ this ]( const id_t x ) {
                const auto&                n{ m_arena.at( x ) };
                std::vector< std::string > out{ };

                if ( n.m_kind == e_kind::symbol )
                    out.push_back( n.m_symbol );

                for ( const auto o : operands( n ) )
                    if ( o != k_none )
                        out.append_range( m_names.at( o ) );

                std::ranges::sort( out );

                out.erase( std::ranges::unique( out ).begin( ), out.end( ) );
                out.resize( std::min( out.size( ), k_max_inputs + 1 ) );

                m_names.emplace( x, std::move( out ) );
            } );

        return m_names.at( id );
    }

    std::size_t c_synthesizer::length( const id_t id ) {
        // written out in full some expressions would be longer than any number
        static constexpr std::size_t k_max_length{ std::size_t{ 1 } << 30 };

        post_order(
            id, [ this ]( const id_t x ) { return m_lengths.contains( x ); },
            [ this ]( const id_t x ) { return operands( m_arena.at( x ) ); },
            [ this ]( const id_t x ) {
                std::size_t out{ 1 };

                for ( const auto o : operands( m_arena.at( x ) ) )
                    if ( o != k_none )
                        out = std::min( out + m_lengths.at( o ), k_max_length );

                m_lengths.emplace( x, out );
            } );

        return m_lengths.at( id );
    }

    std::optional< std::vector< std::uint64_t > > c_synthesizer::values( const id_t id ) {
        std::vector< std::uint64_t > out{ };

        for ( auto&& [ sample, memo ] : std::views::zip( m_samples, m_memos ) ) {
            const auto value{ m_arena.evaluate( id, sample, memo ) };

            if ( !value )
                return std::nullopt;

            out.push_back( *value );
        }

        return out;
    }

    bool c_synthesizer::is_proven_equal( const id_t id, const id_t candidate ) {
        ++m_proofs;

        if ( !m_too_large.contains( id ) ) {
            const auto was_empty{ m_blaster->bdd( ).empty( ) };

            std::ignore = m_blaster->blast( id );

            if ( was_empty && m_blaster->bdd( ).overflow( ) )
                m_too_large.insert( id );

            const auto is_equal{ m_blaster->equivalent( id, candidate ) };

            if ( !m_blaster->bdd( ).overflow( ) )
                return is_equal.value_or( false );
        }

        restart( );

        return false;
    }

    bool c_synthesizer::is_short_form( const id_t candidate, const id_t id ) {
        if ( length( candidate ) >= length( id ) )
            return false;

        if ( is_proven_equal( id, candidate ) )
            return true;

        ++m_unproven;

        return false;
    }

    std::vector< id_t > c_synthesizer::parts_of( const id_t id ) {
        constexpr int         k_levels{ 3 };
        constexpr std::size_t k_max_parts{ 16 };

        std::vector< id_t > level{ id };
        std::vector< id_t > out{ };

        for ( int i{ }; i < k_levels; ++i ) {
            std::vector< id_t > below{ };

            for ( const auto x : level )
                for ( const auto o : operands( m_arena.at( x ) ) ) {
                    const auto kind{ m_arena.at( o ).m_kind };

                    if ( o == k_none
                         || kind == e_kind::constant
                         || kind == e_kind::unknown
                         || out.size( ) == k_max_parts
                         || std::ranges::contains( out, o ) )
                        continue;

                    out.push_back( o );
                    below.push_back( o );
                }

            level = std::move( below );
        }

        std::ranges::stable_sort( out, { }, [ this ]( const id_t x ) { return length( x ); } );

        return out;
    }

    std::optional< id_t > c_synthesizer::synthesize( const id_t id ) {
        const auto kind{ m_arena.at( id ).m_kind };
        const auto width{ m_arena.at( id ).m_width };

        if ( is_leaf( kind ) || is_comparison( kind ) || has_no_work_left( ) || length( id ) <= 2 )
            return std::nullopt;

        auto wanted{ values( id ) };

        if ( !wanted )
            return std::nullopt;

        const auto& names{ names_in( id ) };

        if ( std::ranges::adjacent_find( *wanted, std::ranges::not_equal_to{ } ) == wanted->end( ) ) {
            const auto number{ m_arena.constant( wanted->front( ), width ) };
            return names.empty( ) || is_short_form( number, id ) ? std::optional{ number } : std::nullopt;
        }

        const auto operand{ [ & ]( const id_t x ) -> std::optional< operand_t > {
            auto of_it{ values( x ) };

            if ( !of_it )
                return std::nullopt;

            for ( auto& v : *of_it )
                v &= width_mask( width );

            return operand_t{ m_arena.extract( x, width ), *std::move( of_it ) };
        } };

        std::vector< operand_t > inputs{ };

        if ( names.size( ) <= k_max_inputs )
            for ( const auto& name : names ) {
                const auto symbol{ std::ranges::find( m_symbols, name, &symbol_t::m_name ) };
                auto       input{ symbol != m_symbols.end( ) ? operand( m_arena.symbol( name, symbol->m_width ) )
                                                             : std::nullopt };

                if ( !input )
                    return std::nullopt;

                inputs.push_back( *std::move( input ) );
            }

        const c_search search{ m_arena, width, *std::move( wanted ),
                               [ this, id ]( const id_t form ) { return is_short_form( form, id ); } };

        if ( const auto out{ search.of_inputs( inputs ) } )
            return out;

        // a value inside may do as an operand too: ~( ~( t & k ) & ( t | k ) ) is t ^ k, whatever t is made of
        for ( const auto part : parts_of( id ) )
            if ( const auto x{ operand( part ) } )
                if ( const auto out{ search.of_one( *x ) } )
                    return out;

        return std::nullopt;
    }

    std::optional< id_t > c_synthesizer::by_condition( const id_t id ) {
        constexpr std::size_t k_max_splits{ 2 }; // each one inside another doubles the work

        if ( m_splits == k_max_splits || has_no_work_left( ) )
            return std::nullopt;

        std::map< id_t, std::set< id_t > > selects{ }; // by condition
        c_walk                             walk{ id };

        while ( const auto x{ walk.next( ) } ) {
            const auto& n{ m_arena.at( *x ) };

            if ( n.m_kind == e_kind::select )
                selects[ n.m_a ].insert( *x );

            walk.add_range( operands( n ) );
        }

        const auto most{
            std::ranges::max_element( selects, { }, []( const auto& by_one ) { return by_one.second.size( ); } ) };

        if ( most == selects.end( ) || most->second.size( ) < 2 )
            return std::nullopt;

        const auto& [ condition, same ]{ *most };

        const auto arm{ [ & ]( const bool holds ) {
            std::unordered_map< id_t, id_t > made{ };

            // the lowest id first: an arm with another select in it was built after that one
            for ( const auto x : same ) {
                const auto taken{ holds ? m_arena.at( x ).m_b : m_arena.at( x ).m_c };

                made.emplace( x, m_arena.substitute( taken, { }, made ) );
            }

            return simplify( m_arena.substitute( id, { }, made ) );
        } };

        ++m_splits;

        const auto yes{ arm( true ) };
        const auto no{ arm( false ) };

        --m_splits;

        const auto out{ m_arena.select( condition, yes, no ) };

        return is_short_form( out, id ) ? std::optional{ out } : std::nullopt;
    }

    id_t c_synthesizer::simplify( const id_t id ) {
        constexpr std::size_t k_max_depth{ 512 }; // for the stack

        if ( const auto known{ m_simplified.find( id ) }; known != m_simplified.end( ) )
            return known->second;

        // what stays as it is is right too
        if ( is_leaf( m_arena.at( id ).m_kind ) || has_no_work_left( ) || m_depth == k_max_depth )
            return id;

        ++m_depth;

        const auto out{ shortened( id ) };

        --m_depth;

        m_simplified.emplace( id, out );

        return out;
    }

    id_t c_synthesizer::shortened( const id_t id ) {
        // it gets shorter every time, so this ends
        if ( const auto form{ synthesize( id ) } ) {
            ++m_rewrites;
            return simplify( *form );
        }

        auto parts{ operands( m_arena.at( id ) ) };

        for ( auto& x : parts )
            if ( x != k_none )
                x = simplify( x );

        auto out{ m_arena.with_operands( id, parts ) };

        // its parts are short now, so all of it may have become short enough
        if ( const auto form{ out != id ? synthesize( out ) : std::nullopt } ) {
            ++m_rewrites;

            out = *form;
        }

        if ( const auto form{ by_condition( out ) } ) {
            ++m_rewrites;

            out = *form;
        }

        return out;
    }

} // namespace devmp::symbolic::solver
