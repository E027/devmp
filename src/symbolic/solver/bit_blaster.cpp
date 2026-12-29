#include "bit_blaster.hpp"

#include <algorithm>
#include <array>
#include <ranges>
#include <utility>

#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/statistics.hpp"

namespace devmp::symbolic::solver {

    namespace {

        [[nodiscard]] std::size_t bits_in( const std::uint8_t bytes ) {
            return std::size_t{ 8 } * bytes;
        }

        [[nodiscard]] c_bdd::ref_t compared( c_bdd& bdd, const e_kind kind, const bits_t& a, const bits_t& b ) {
            switch ( kind ) {
                case e_kind::cmp_eq:  return is_equal( bdd, a, b );
                case e_kind::cmp_ne:  return bdd.lnot( is_equal( bdd, a, b ) );
                case e_kind::cmp_ult: return is_below( bdd, a, b );
                case e_kind::cmp_ugt: return is_below( bdd, b, a );
                case e_kind::cmp_ule: return bdd.lnot( is_below( bdd, b, a ) );
                case e_kind::cmp_uge: return bdd.lnot( is_below( bdd, a, b ) );
                case e_kind::cmp_slt: return is_below_signed( bdd, a, b );
                case e_kind::cmp_sgt: return is_below_signed( bdd, b, a );
                case e_kind::cmp_sle: return bdd.lnot( is_below_signed( bdd, b, a ) );
                default:              return bdd.lnot( is_below_signed( bdd, a, b ) );
            }
        }

        [[nodiscard]] bits_t bitwise( c_bdd& bdd, const e_kind kind, const bits_t& a, const bits_t& b ) {
            bits_t out{ };

            for ( const auto& [ x, y ] : std::views::zip( a, b ) )
                switch ( kind ) {
                    case e_kind::bit_and: out.push_back( bdd.land( x, y ) ); break;
                    case e_kind::bit_or:  out.push_back( bdd.lor( x, y ) ); break;
                    case e_kind::bit_xor: out.push_back( bdd.lxor( x, y ) ); break;
                    case e_kind::nand:    out.push_back( bdd.lnot( bdd.land( x, y ) ) ); break;
                    default:              out.push_back( bdd.lnot( bdd.lor( x, y ) ) ); break;
                }

            return out;
        }

    } // namespace

    c_bit_blaster::c_bit_blaster( const c_arena& arena, symbols_t symbols, const std::size_t max_nodes )
        : m_arena{ arena },
          m_symbols{ std::move( symbols ) },
          m_bdd{ max_nodes },
          m_tables{ arena, m_bdd, variable( 0, 64 ) } {}

    std::optional< bits_t > c_bit_blaster::blast( const id_t id ) {
        if ( id == k_none )
            return std::nullopt;

        const auto& bits{ blasted( id ) };

        if ( bits && m_tables.has_read_outside( ) && m_tables.is_from_outside( m_bdd.support( *bits ) ) )
            return std::nullopt;

        return bits;
    }

    const std::optional< bits_t >& c_bit_blaster::blasted( const id_t id ) {
        if ( const auto known{ m_done.find( id ) }; known != m_done.end( ) )
            return known->second;

        const c_timed timed{ g_statistics.m_blasts };

        post_order(
            id, [ this ]( const id_t x ) { return m_done.contains( x ); },
            [ this ]( const id_t x ) { return needed_for( x ); },
            [ this ]( const id_t x ) {
                if ( m_done.contains( x ) ) // by_table( ) did it
                    return;

                auto bits{ from_operands( x ) };

                if ( m_bdd.overflow( ) )
                    bits.reset( );

                m_done.emplace( x, std::move( bits ) );
            } );

        return m_done.at( id );
    }

    operands_t c_bit_blaster::needed_for( const id_t id ) {
        const auto& n{ m_arena.at( id ) };

        // from the top, so that as much as possible is computed entry by entry
        if ( const auto load{ only_load( id ) }; load != k_none && load != id ) {
            const auto address{ m_arena.at( load ).m_a };

            if ( !m_done.contains( address ) )
                return { address };
            if ( by_table( id, load ) )
                return { };
        }

        return is_division( n.m_kind ) ? operands_t{ } : operands( n );
    }

    id_t c_bit_blaster::only_load( const id_t id ) {
        if ( m_arena.constant_ranges( ).empty( ) )
            return k_none;

        post_order(
            id, [ this ]( const id_t x ) { return m_only_load.contains( x ); },
            [ this ]( const id_t x ) {
                const auto& n{ m_arena.at( x ) };
                return n.m_kind == e_kind::load ? operands_t{ } : operands( n );
            },
            [ this ]( const id_t x ) {
                const auto& n{ m_arena.at( x ) };
                auto        out{ k_none };

                if ( n.m_kind == e_kind::load )
                    out = x;
                else if ( is_leaf( n.m_kind ) )
                    out = n.m_kind == e_kind::constant ? k_none : k_many;
                else
                    for ( const auto o : operands( n ) )
                        if ( const auto of_it{ o != k_none ? m_only_load.at( o ) : k_none };
                             of_it != k_none && of_it != out )
                            out = out == k_none ? of_it : k_many;

                m_only_load.emplace( x, out );
            } );

        const auto load{ m_only_load.at( id ) };

        return load != k_many ? load : k_none;
    }

    bool c_bit_blaster::by_table( const id_t id, const id_t load ) {
        const auto [ found, is_new ]{ m_entries.try_emplace( load ) };
        auto& entries{ found->second };

        if ( const auto& address{ m_done.at( m_arena.at( load ).m_a ) }; is_new && address )
            entries = m_tables.entries( *address );

        if ( !entries || entries->empty( ) )
            return false;

        const auto       size{ m_arena.at( load ).m_width };
        const c_compiled code{ m_arena, std::array{ id }, std::array{ load } };
        values_t         read( 1 );
        values_t         values{ };
        values_t         results{ };

        for ( const auto& e : *entries ) {
            read.front( ) = m_arena.read_constant( e.m_address, size );
            code.run( read, { }, values );
            results.push_back( code.root( 0, values ) );
        }

        auto bits{ m_tables.by_entry( *entries, results, bits_in( m_arena.at( id ).m_width ) ) };

        return bits && m_done.emplace( id, std::move( bits ) ).second;
    }

    std::optional< bits_t > c_bit_blaster::symbol( const node_t& n ) {
        const auto known{ std::ranges::find( m_symbols, n.m_symbol, &symbol_t::m_name ) };

        if ( known == m_symbols.end( ) )
            return std::nullopt;

        const auto which{ static_cast< std::size_t >( known - m_symbols.begin( ) ) };
        bits_t     out( bits_in( n.m_width ), c_bdd::k_false );

        for ( std::size_t i{ }; i < std::min( out.size( ), bits_in( known->m_width ) ); ++i ) {
            const auto v{ variable( which, i ) };
            const auto fixed{ m_fixed.find( v ) };

            out[ i ] = fixed != m_fixed.end( ) ? fixed->second : m_bdd.var( v );
        }

        return out;
    }

    std::optional< bits_t > c_bit_blaster::from_operands( const id_t id ) {
        const auto& n{ m_arena.at( id ) };
        const auto  width{ bits_in( n.m_width ) };

        if ( n.m_kind == e_kind::unknown || is_division( n.m_kind ) )
            return std::nullopt;
        if ( n.m_kind == e_kind::constant )
            return number( n.m_value, width );
        if ( n.m_kind == e_kind::symbol )
            return symbol( n );

        std::array< bits_t, 3 > of{ };

        for ( auto&& [ bits, o ] : std::views::zip( of, operands( n ) ) ) {
            if ( o == k_none )
                continue;

            const auto& made{ m_done.at( o ) };

            if ( !made )
                return std::nullopt;

            bits = *made;
        }

        auto& [ a, b, c ]{ of };

        if ( n.m_kind == e_kind::load )
            return m_tables.read( a, n.m_width );

        const auto condition{ n.m_kind == e_kind::select ? is_not_zero( m_bdd, a ) : c_bdd::k_false };

        // truncated, or zero-extended
        for ( auto& bits : of )
            bits.resize( width, c_bdd::k_false );

        if ( n.m_kind == e_kind::select )
            return choice( m_bdd, condition, b, c );
        if ( is_bitwise( n.m_kind ) )
            return bitwise( m_bdd, n.m_kind, a, b );

        switch ( n.m_kind ) {
            case e_kind::extract: return a;
            case e_kind::add:     return sum( m_bdd, a, b );
            case e_kind::sub:     return difference( m_bdd, a, b );
            case e_kind::mul:     return product( m_bdd, a, b );
            case e_kind::shl:     return shifted( m_bdd, a, b, e_direction::left );
            case e_kind::shr:     return shifted( m_bdd, a, b, e_direction::right );
            default:              break;
        }

        bits_t out( width, c_bdd::k_false );

        out.front( ) = compared( m_bdd, n.m_kind, a, b );

        return out;
    }

    std::optional< bool > c_bit_blaster::equivalent( const id_t a, const id_t b ) {
        const c_timed timed{ g_statistics.m_proofs };
        auto          x{ blast( a ) };
        auto          y{ blast( b ) };

        if ( !x || !y )
            return std::nullopt;

        const auto width{ std::max( x->size( ), y->size( ) ) };

        x->resize( width, c_bdd::k_false );
        y->resize( width, c_bdd::k_false );

        return *x == *y;
    }

    std::optional< std::unordered_map< std::string, std::uint32_t > > c_bit_blaster::bits_used( const id_t id ) {
        const auto bits{ blast( id ) };

        if ( !bits )
            return std::nullopt;

        std::unordered_map< std::string, std::uint32_t > out{ };

        // ascending, so the highest bit of a symbol comes last
        for ( const auto v : m_bdd.support( *bits ) )
            out[ name_of( v ) ] = bit_of( v ) + 1;

        return out;
    }

    std::optional< bindings_t > c_bit_blaster::satisfying( const id_t id, const bindings_t& defaults ) {
        const auto bits{ blast( id ) };

        if ( !bits )
            return std::nullopt;

        const auto holds{ m_bdd.land( is_not_zero( m_bdd, *bits ), m_care ) };

        if ( m_bdd.overflow( ) )
            return std::nullopt;

        const auto needed{ m_bdd.any_sat( holds ) };

        if ( !needed )
            return std::nullopt;

        bindings_t out{ };

        for ( const auto& s : m_symbols ) {
            const auto wanted{ defaults.find( s.m_name ) };

            out.emplace( s.m_name, wanted != defaults.end( ) ? wanted->second : 0 );
        }

        for ( const auto& [ variable, is_set ] : *needed ) {
            const auto bit{ std::uint64_t{ 1 } << bit_of( variable ) };
            auto&      value{ out.at( name_of( variable ) ) };

            value = is_set ? value | bit : value & ~bit;
        }

        return out;
    }

    std::optional< std::uint64_t > c_bit_blaster::constant( const id_t id ) {
        const auto bits{ blast( id ) };

        if ( !bits || !std::ranges::all_of( *bits, c_bdd::is_constant ) )
            return std::nullopt;

        std::uint64_t out{ };

        for ( const auto x : *bits | std::views::reverse )
            out = out << 1 | x;

        return out;
    }

    void c_bit_blaster::restrict_to( const c_bdd::ref_t care ) {
        m_care = care;

        m_tables.restrict_to( care );

        m_done.clear( );
        m_entries.clear( );
        m_fixed.clear( );

        // no diagram has to branch on a bit that has only one value left, like the high ones of an index
        for ( const auto v : m_bdd.support( std::array{ care } ) ) {
            const auto bit{ m_bdd.var( v ) };

            if ( m_bdd.land( care, bit ) == c_bdd::k_false )
                m_fixed.emplace( v, c_bdd::k_false );
            else if ( m_bdd.land( care, m_bdd.lnot( bit ) ) == c_bdd::k_false )
                m_fixed.emplace( v, c_bdd::k_true );
        }
    }

} // namespace devmp::symbolic::solver
