#include "expr.hpp"

#include <algorithm>

#include "symbolic/expr/statistics.hpp"
#include "symbolic/expr/value.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    namespace {

        /// @brief fnv-1a over the fields
        [[nodiscard]] std::uint64_t hash_of( const node_t& n ) noexcept {
            constexpr std::uint64_t k_basis{ 0xCBF2'9CE4'8422'2325 };
            constexpr std::uint64_t k_prime{ 0x100'0000'01B3 };

            auto       out{ k_basis };
            const auto mix{ [ &out ]( const std::uint64_t v ) { out = ( out ^ v ) * k_prime; } };

            mix( std::to_underlying( n.m_kind ) );
            mix( n.m_width );
            mix( n.m_a );
            mix( n.m_b );
            mix( n.m_c );
            mix( n.m_value );

            for ( const char c : n.m_symbol )
                mix( static_cast< std::uint8_t >( c ) );

            return out;
        }

    } // namespace

    constinit thread_local statistics_t g_statistics{ };

    c_arena::c_arena( ) : m_nodes( 1 ), m_partial( 1 ) {} // k_none

    id_t c_arena::intern( node_t node ) {
        ++g_statistics.m_intern_calls;

        auto& alike{ m_index[ hash_of( node ) ] };

        if ( const auto known{ std::ranges::find(
                 alike, node, [ this ]( const id_t id ) -> const node_t& { return m_nodes[ id ]; } ) };
             known != alike.end( ) ) {
            ++g_statistics.m_intern_hits;
            return *known;
        }

        ++g_statistics.m_nodes_created;

        const auto id{ static_cast< id_t >( m_nodes.size( ) ) };

        m_partial.push_back(
            is_division( node.m_kind )
            || node.m_kind == e_kind::load
            || node.m_kind == e_kind::unknown
            || m_partial[ node.m_a ]
            || m_partial[ node.m_b ]
            || m_partial[ node.m_c ] );
        m_nodes.push_back( std::move( node ) );
        alike.push_back( id );

        return id;
    }

    std::uint8_t c_arena::wider_of( const id_t a, const id_t b ) const noexcept {
        return std::max( m_nodes[ a ].m_width, m_nodes[ b ].m_width );
    }

    std::optional< std::uint64_t > c_arena::constant_of( const id_t id ) const noexcept {
        const auto& n{ m_nodes[ id ] };
        return id != k_none && n.m_kind == e_kind::constant ? std::optional{ n.m_value } : std::nullopt;
    }

    bool c_arena::is_address( const node_t& n, const std::uint64_t bits ) const {
        constexpr std::uint8_t  k_whole{ 8 };
        constexpr std::uint8_t  k_half{ 4 };
        constexpr std::uint64_t k_user_space{ low_bits( 47 ) }; // the bits above are 0 in every address of a program

        if ( n.m_kind != e_kind::constant || ( n.m_width != k_whole && n.m_width != k_half ) )
            return false;

        const auto below_sign{ width_mask( n.m_width ) >> 1U };

        return std::ranges::any_of( m_addresses, [ & ]( const addresses_t& a ) {
            const auto is_there{
                [ & ]( const std::uint64_t value ) { return ( ( value - a.m_begin ) & below_sign ) < a.m_size; } };

            return ( a.m_halves || n.m_width == k_whole )
                && ( bits & k_user_space & ~( a.m_step - 1 ) ) != 0
                && ( is_there( n.m_value ) || is_there( 0 - n.m_value ) );
        } );
    }

    id_t c_arena::constant( const std::uint64_t value, const std::uint8_t width ) {
        return intern( { .m_kind = e_kind::constant, .m_width = width, .m_value = value & width_mask( width ) } );
    }

    id_t c_arena::symbol( std::string name, const std::uint8_t width ) {
        return intern( { .m_kind = e_kind::symbol, .m_width = width, .m_symbol = std::move( name ) } );
    }

    id_t c_arena::unknown( const std::uint8_t width ) {
        return intern( { .m_kind = e_kind::unknown, .m_width = width, .m_value = ++m_unknowns } );
    }

    id_t c_arena::extract( const id_t id, const std::uint8_t width ) {
        if ( id == k_none )
            return k_none;

        const auto& n{ m_nodes[ id ] };

        if ( n.m_width == width )
            return id;
        if ( n.m_kind == e_kind::constant )
            return constant( n.m_value, width );

        // the lower bytes of the lower bytes. not the other way: what was cut off does not come back
        if ( n.m_kind == e_kind::extract && n.m_width >= width )
            return extract( n.m_a, width );

        return intern( { .m_kind = e_kind::extract, .m_width = width, .m_a = id, .m_b = constant( width, 1 ) } );
    }

    id_t c_arena::load( const id_t address, const std::uint8_t width ) {
        return intern( { .m_kind = e_kind::load, .m_width = width, .m_a = address, .m_b = constant( width, 1 ) } );
    }

    id_t c_arena::compare( const e_kind kind, const id_t a, const id_t b ) {
        const auto width{ wider_of( a, b ) };

        if ( const auto value{ operate( kind, width, constant_of( a ), constant_of( b ) ) } )
            return constant( *value, 1 );

        return intern( { .m_kind = kind, .m_width = width, .m_a = a, .m_b = b } );
    }

    id_t c_arena::select( const id_t condition, const id_t yes, const id_t no ) {
        const auto width{ wider_of( yes, no ) };

        if ( const auto chosen{ constant_of( condition ) } )
            return extract( *chosen != 0 ? yes : no, width );
        if ( yes == no )
            return yes;

        // the same number in different widths
        if ( const auto x{ constant_of( yes ) }; x && x == constant_of( no ) )
            return constant( *x, width );
        if ( const auto wide{ wide_division( condition, yes, no ) } )
            return extract( *wide, width );

        return intern( { .m_kind = e_kind::select, .m_width = width, .m_a = condition, .m_b = yes, .m_c = no } );
    }

    std::optional< id_t > c_arena::wide_division( const id_t condition, const id_t yes, const id_t no ) const {
        constexpr std::uint8_t k_short{ 4 };
        constexpr std::uint8_t k_long{ 8 };

        const auto unwrapped{ [ this ]( const id_t x ) -> const node_t& {
            const auto& n{ m_nodes[ x ] };
            return n.m_kind == e_kind::extract ? m_nodes[ n.m_a ] : n;
        } };

        // ( x | y ) < 2^32
        const auto& test{ unwrapped( condition ) };

        if ( ( test.m_kind != e_kind::cmp_ult && test.m_kind != e_kind::cmp_uge )
             || constant_of( test.m_b ) != std::uint64_t{ 1 } << 32U )
            return std::nullopt;

        const auto& joined{ m_nodes[ test.m_a ] };

        if ( joined.m_kind != e_kind::bit_or )
            return std::nullopt;

        const auto  short_arm{ test.m_kind == e_kind::cmp_ult ? yes : no };
        const auto  long_arm{ test.m_kind == e_kind::cmp_ult ? no : yes };
        const auto& of_low{ unwrapped( short_arm ) };
        const auto& of_all{ unwrapped( long_arm ) };
        const auto  divides{ of_low.m_kind == e_kind::udiv
                             && ( of_all.m_kind == e_kind::udiv || of_all.m_kind == e_kind::sdiv ) };
        const auto  leaves{ of_low.m_kind == e_kind::umod
                            && ( of_all.m_kind == e_kind::umod || of_all.m_kind == e_kind::smod ) };

        if ( ( !divides && !leaves )
             || of_low.m_width != k_short
             || of_all.m_width != k_long
             || m_nodes[ short_arm ].m_width < k_short
             || m_nodes[ long_arm ].m_width < k_short )
            return std::nullopt;

        const auto is_low_of{ [ this ]( const id_t x, const id_t of ) {
            const auto& n{ m_nodes[ x ] };
            return n.m_kind == e_kind::extract && n.m_width == k_short && n.m_a == of;
        } };
        const auto tests_both{ ( joined.m_a == of_all.m_a && joined.m_b == of_all.m_b )
                               || ( joined.m_a == of_all.m_b && joined.m_b == of_all.m_a ) };

        return tests_both && is_low_of( of_low.m_a, of_all.m_a ) && is_low_of( of_low.m_b, of_all.m_b )
                 ? std::optional{ long_arm }
                 : std::nullopt;
    }

    id_t c_arena::with_operands( const id_t id, const operands_t& to ) {
        const auto& n{ m_nodes[ id ] };
        return to == operands( n ) ? id : with_operands( n, to );
    }

    id_t c_arena::with_operands( const node_t& n, operands_t to ) {
        // n may be one of the arena's own nodes, which building moves
        const auto kind{ n.m_kind };
        const auto width{ n.m_width };
        auto& [ a, b, c ]{ to };

        if ( kind == e_kind::extract )
            return extract( a, width );
        if ( kind == e_kind::load )
            return load( a, width );

        // the two that give the width
        const auto is_select{ kind == e_kind::select };
        auto&      first{ is_select ? b : a };
        auto&      second{ is_select ? c : b };

        for ( auto* const x : { &first, &second } )
            if ( m_nodes[ *x ].m_width > width )
                *x = extract( *x, width );

        if ( m_nodes[ second ].m_width < width )
            first = extract( first, width );

        if ( is_select )
            return select( a, b, c );

        return is_comparison( kind ) ? compare( kind, a, b ) : binary( kind, a, b );
    }

    id_t c_arena::substitute(
        const id_t id, const replacements_t& replacement, std::unordered_map< id_t, id_t >& memo ) {
        if ( id == k_none )
            return k_none;

        const auto rebuilt{ [ &memo ]( const id_t x ) { return x == k_none ? k_none : memo.at( x ); } };

        post_order(
            id, [ &memo ]( const id_t x ) { return memo.contains( x ); },
            [ this ]( const id_t x ) { return operands( m_nodes[ x ] ); },
            [ & ]( const id_t x ) {
                const auto& n{ m_nodes[ x ] };
                auto        out{ x };

                if ( n.m_kind == e_kind::symbol ) {
                    if ( const auto by{ replacement.find( n.m_symbol ) }; by != replacement.end( ) )
                        out = extract( by->second, n.m_width );
                }
                else if ( !is_leaf( n.m_kind ) ) {
                    const auto [ a, b, c ]{ operands( n ) };

                    out = with_operands( n, { rebuilt( a ), rebuilt( b ), rebuilt( c ) } );
                }

                memo.emplace( x, out );
            } );

        return memo.at( id );
    }

    void c_arena::collect_symbols( const id_t id, std::set< std::string >& out ) const {
        c_walk walk{ id };

        while ( const auto x{ walk.next( ) } ) {
            const auto& n{ m_nodes[ *x ] };

            if ( n.m_kind == e_kind::symbol )
                out.insert( n.m_symbol );

            walk.add_range( operands( n ) );
        }
    }

    id_t both( c_arena& arena, const id_t x, const id_t y ) {
        const auto a{ arena.extract( x, 1 ) };
        const auto b{ arena.extract( y, 1 ) };

        if ( !arena.may_lack_value( a ) && !arena.may_lack_value( b ) )
            return arena.binary( e_kind::bit_and, a, b );

        const auto no{ arena.constant( 0, 1 ) };

        return arena.may_lack_value( b ) ? arena.select( a, b, no ) : arena.select( b, a, no );
    }

    id_t either( c_arena& arena, const id_t x, const id_t y ) {
        const auto b{ arena.extract( y, 1 ) };

        return arena.binary( e_kind::bit_or, arena.extract( x, 1 ), b );
    }

    id_t conjunction( c_arena& arena, const std::span< const id_t > path ) {
        auto all{ arena.constant( 1, 1 ) };

        for ( const auto c : path )
            all = both( arena, all, c );

        return all;
    }

    id_t negation( c_arena& arena, const id_t x ) {
        return ( c_value{ arena, x }.as( 1 ) ^ 1 ).id( );
    }

    std::optional< fact_t > fact_of( const c_arena& arena, const id_t c ) {
        const auto& n{ arena.at( c ) };

        if ( n.m_kind != e_kind::cmp_eq )
            return std::nullopt;

        if ( const auto value{ arena.constant_of( n.m_b ) } )
            return fact_t{ .m_id = n.m_a, .m_value = *value };
        if ( const auto value{ arena.constant_of( n.m_a ) } )
            return fact_t{ .m_id = n.m_b, .m_value = *value };

        return std::nullopt;
    }

    std::optional< std::pair< id_t, id_t > > both_of( const c_arena& arena, const id_t c ) {
        const auto& n{ arena.at( c ) };

        if ( n.m_width != 1 )
            return std::nullopt;
        if ( n.m_kind == e_kind::bit_and )
            return std::pair{ n.m_a, n.m_b };

        // one chosen by something wider than a condition is no conjunction: that is asked as a whole
        const auto is_guard{ n.m_kind == e_kind::select
                             && arena.at( n.m_a ).m_width == 1
                             && arena.may_lack_value( n.m_b )
                             && arena.constant_of( n.m_c ) == 0U };

        return is_guard ? std::optional{ std::pair{ n.m_a, n.m_b } } : std::nullopt;
    }

    std::vector< id_t > conjuncts( const c_arena& arena, const id_t c ) {
        std::vector< id_t > out{ };
        std::vector< id_t > left{ c };

        while ( !left.empty( ) ) {
            const auto x{ left.back( ) };

            left.pop_back( );

            if ( const auto two{ both_of( arena, x ) } )
                left.append_range( std::array{ two->second, two->first } );
            else
                out.push_back( x );
        }

        return out;
    }

    id_t at_a_cell(
        c_arena&            arena,
        const id_t          pointer,
        const std::uint64_t first,
        const std::uint64_t last,
        const std::uint8_t  size ) {
        const auto offset{ c_value{ arena, pointer } - first };
        const auto is_inside{ offset.compare( e_kind::cmp_ule, last - first ) };
        const auto is_aligned{ ( offset & ( size - 1 ) ).compare( e_kind::cmp_eq, 0 ) };

        return ( is_inside & is_aligned ).id( );
    }

    std::size_t size_of( const c_arena& arena, const id_t root, const std::size_t most ) {
        c_walk walk{ root };

        while ( walk.seen( ) < most ) {
            const auto x{ walk.next( ) };

            if ( !x )
                break;

            // with the constant that keeps the width of a load or an extract
            if ( const auto& n{ arena.at( *x ) }; !is_leaf( n.m_kind ) )
                walk.add_range( std::array{ n.m_a, n.m_b, n.m_c } );
        }

        return walk.seen( );
    }

} // namespace devmp::symbolic
