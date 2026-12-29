#include "compiled.hpp"

#include <algorithm>
#include <ranges>
#include <string>
#include <unordered_map>

#include "symbolic/expr/statistics.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    c_compiled::c_compiled(
        const c_arena& arena, const std::span< const id_t > roots, const std::span< const id_t > given ) {
        std::unordered_map< id_t, std::uint32_t >        places{ };
        std::unordered_map< std::string, std::uint32_t > symbols{ };
        std::vector< id_t >                              inputs{ };

        const auto place_of{ [ &places ]( const id_t x ) { return x != k_none ? places.at( x ) : k_nowhere; } };

        // of a chain neither the comparisons nor the selects inside are needed
        const auto inputs_of{ [ & ]( const id_t x ) -> std::span< const id_t > {
            if ( const auto* const chain{ arena.select_chain( x ) } ) {
                inputs.assign_range( chain->m_arms | std::views::values | std::views::reverse );
                inputs.append_range( std::array{ chain->m_default, chain->m_key } );
            }
            else {
                inputs.assign_range( operands( arena.at( x ) ) | std::views::reverse );
            }

            return inputs;
        } };

        const auto add{ [ & ]( const id_t x ) {
            const auto& n{ arena.at( x ) };
            operation_t out{ .m_value = n.m_value, .m_kind = n.m_kind, .m_width = n.m_width };

            if ( const auto* const chain{ arena.select_chain( x ) } ) {
                out.m_value    = m_chains.size( );
                out.m_is_chain = true;

                auto& table{ m_chains.emplace_back( *chain ) };

                table.m_key     = places.at( table.m_key );
                table.m_default = places.at( table.m_default );

                for ( auto& arm : table.m_arms | std::views::values )
                    arm = places.at( arm );
            }
            else {
                std::ranges::transform( operands( n ), out.m_operands.begin( ), place_of );
            }

            if ( n.m_kind == e_kind::symbol ) {
                const auto which{ symbols.try_emplace( n.m_symbol, static_cast< std::uint32_t >( m_symbols.size( ) ) )
                                      .first->second };

                if ( which == m_symbols.size( ) )
                    m_symbols.push_back( { .m_name = n.m_symbol } );

                m_symbols[ which ].m_width = std::max( m_symbols[ which ].m_width, n.m_width );
                out.m_value                = which;
            }

            places.emplace( x, static_cast< std::uint32_t >( m_nodes.size( ) ) );
            m_nodes.push_back( out );
        } };

        for ( const auto x : given ) {
            const auto width{ arena.at( x ).m_width };

            places.emplace( x, static_cast< std::uint32_t >( m_nodes.size( ) ) );
            m_nodes.push_back( { .m_value = m_symbols.size( ), .m_kind = e_kind::symbol, .m_width = width } );
            m_symbols.push_back( { .m_width = width } );
        }

        for ( const auto root : roots )
            post_order( root, [ &places ]( const id_t x ) { return places.contains( x ); }, inputs_of, add );

        m_roots.assign_range( roots | std::views::transform( place_of ) );
    }

    std::optional< std::uint64_t > c_compiled::compute(
        const operation_t&                                      n,
        const std::span< const std::optional< std::uint64_t > > symbols,
        const c_arena::constant_memory_t&                       memory,
        const values_t&                                         values ) const {
        const auto cut{ [ mask = width_mask( n.m_width ) ]( const std::uint64_t v ) { return v & mask; } };
        const auto operand{ [ & ]( const std::size_t i ) { return value_at( n.m_operands[ i ], values ); } };

        if ( n.m_is_chain ) {
            const auto& chain{ m_chains[ n.m_value ] };
            const auto& key{ values[ chain.m_key ] };

            return key ? values[ chain.arm( *key ) ] : std::nullopt;
        }

        switch ( n.m_kind ) {
            case e_kind::constant: return cut( n.m_value );
            case e_kind::symbol:   return symbols[ n.m_value ].transform( cut );
            case e_kind::unknown:  return std::nullopt;
            case e_kind::load:     {
                const auto address{ operand( 0 ) };
                return address && memory ? memory( *address, n.m_width ).transform( cut ) : std::nullopt;
            }
            case e_kind::extract: return operand( 0 ).transform( cut );
            case e_kind::select:  {
                const auto condition{ operand( 0 ) };
                return condition ? operand( *condition != 0 ? 1 : 2 ) : std::nullopt;
            }
            default: return operate( n.m_kind, n.m_width, operand( 0 ), operand( 1 ) );
        }
    }

    bool c_compiled::takes_refused(
        const operation_t& n, const values_t& values, const std::span< const std::uint8_t > refused ) const {
        if ( n.m_is_chain ) {
            const auto& chain{ m_chains[ n.m_value ] };
            const auto& key{ values[ chain.m_key ] };

            return is_marked( chain.m_key, refused ) || ( key && is_marked( chain.arm( *key ), refused ) );
        }

        const auto& [ a, b, c ]{ n.m_operands };

        if ( n.m_kind != e_kind::select )
            return is_marked( a, refused ) || is_marked( b, refused );

        const auto condition{ value_at( a, values ) };

        return is_marked( a, refused ) || ( condition && is_marked( *condition != 0 ? b : c, refused ) );
    }

    void c_compiled::run(
        const std::span< const std::optional< std::uint64_t > > symbols,
        const c_arena::constant_memory_t&                       memory,
        values_t&                                               values,
        std::vector< std::uint8_t >* const                      refused ) const {
        g_statistics.m_eval_nodes += m_nodes.size( );

        values.resize( m_nodes.size( ) );

        if ( refused != nullptr )
            refused->assign( m_nodes.size( ), 0 );

        for ( std::size_t i{ }; i < m_nodes.size( ); ++i ) {
            const auto& n{ m_nodes[ i ] };

            values[ i ] = compute( n, symbols, memory, values );

            if ( refused == nullptr )
                continue;

            // the address is known and there is still no value
            const auto is_own{ n.m_kind == e_kind::load && !values[ i ] && value_at( n.m_operands[ 0 ], values ) };

            ( *refused )[ i ] = is_own || takes_refused( n, values, *refused ) ? 1 : 0;
        }
    }

    void c_compiled::run_nodes(
        const std::span< const std::uint32_t >                  nodes,
        const std::span< const std::optional< std::uint64_t > > symbols,
        const c_arena::constant_memory_t&                       memory,
        values_t&                                               values ) const {
        g_statistics.m_eval_nodes += nodes.size( );

        for ( const auto i : nodes )
            values[ i ] = compute( m_nodes[ i ], symbols, memory, values );
    }

    std::vector< std::uint32_t > c_compiled::dependents( const std::span< const std::uint8_t > changing ) const {
        std::vector< std::uint8_t >  changes( m_nodes.size( ) );
        std::vector< std::uint32_t > out{ };

        const auto may_change{ [ &changes ]( const std::uint32_t place ) { return is_marked( place, changes ); } };
        const auto hangs_on_one{ [ & ]( const operation_t& n ) {
            if ( n.m_kind == e_kind::symbol )
                return changing[ n.m_value ] != 0;
            if ( !n.m_is_chain )
                return std::ranges::any_of( n.m_operands, may_change );

            const auto& chain{ m_chains[ n.m_value ] };

            return may_change( chain.m_key )
                || may_change( chain.m_default )
                || std::ranges::any_of( chain.m_arms | std::views::values, may_change );
        } };

        for ( std::uint32_t i{ }; i < m_nodes.size( ); ++i )
            if ( hangs_on_one( m_nodes[ i ] ) ) {
                changes[ i ] = 1;

                out.push_back( i );
            }

        return out;
    }

} // namespace devmp::symbolic
