#include "cases.hpp"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <ranges>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "symbolic/expr/walk.hpp"
#include "symbolic/solver/values.hpp"

namespace devmp::symbolic::solver {

    namespace {

        constexpr std::size_t k_max_nodes{ 1'000'000 }; ///< of the diagram the values of an index are read from
        constexpr std::size_t k_max_depth{ 64 };        ///< selects in each other's arms

        [[nodiscard]] std::vector< id_t > loads_in( const c_arena& arena, const id_t e ) {
            std::vector< id_t > out{ };
            c_walk              walk{ e };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::load )
                    out.push_back( *x );

                walk.add_range( operands( n ) );
            }

            return out;
        }

        /// @brief what tables are read with: an input, or a few bits of one
        struct index_t {
            id_t          m_id{ };
            std::string   m_input{ };
            std::uint64_t m_shift{ }; ///< its lowest bit in the input
        };

        [[nodiscard]] std::optional< index_t > as_index( const c_arena& arena, const id_t x ) {
            const auto& n{ arena.at( x ) };

            if ( n.m_kind == e_kind::symbol )
                return index_t{ .m_id = x, .m_input = n.m_symbol };
            if ( n.m_kind != e_kind::extract )
                return std::nullopt;

            const auto& whole{ arena.at( n.m_a ) };

            if ( whole.m_kind == e_kind::symbol )
                return index_t{ .m_id = x, .m_input = whole.m_symbol };
            if ( whole.m_kind != e_kind::shr )
                return std::nullopt;

            const auto& shifted{ arena.at( whole.m_a ) };
            const auto  is_extended{ shifted.m_kind == e_kind::extract
                                     && shifted.m_width >= arena.at( shifted.m_a ).m_width };
            const auto& input{ is_extended ? arena.at( shifted.m_a ) : shifted };
            const auto  shift{ arena.constant_of( whole.m_b ) };

            // all of its bits have to be in the input, or not every value could be chosen
            if ( input.m_kind != e_kind::symbol
                 || !shift
                 || *shift + std::uint64_t{ 8 } * n.m_width > std::uint64_t{ 8 } * input.m_width )
                return std::nullopt;

            return index_t{ .m_id = x, .m_input = input.m_symbol, .m_shift = *shift };
        }

        /// @brief the index, if all of @p loads have the same one
        [[nodiscard]] std::optional< index_t > shared_index( const c_arena& arena, const std::vector< id_t >& loads ) {
            std::optional< index_t > out{ };
            c_walk                   walk{ };

            for ( const auto load : loads )
                walk.add( arena.at( load ).m_a );

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::unknown )
                    return std::nullopt;

                if ( auto index{ as_index( arena, *x ) } ) {
                    if ( out )
                        return std::nullopt;

                    out = std::move( index );
                }
                else {
                    walk.add_range( operands( n ) );
                }
            }

            return out;
        }

        /// @brief @p e where the index is one of @p values. where it is none of them, @p e has the value of the last
        ///        one
        [[nodiscard]] id_t split(
            c_arena&                            arena,
            const id_t                          e,
            const std::vector< id_t >&          loads,
            const index_t&                      index,
            const std::vector< std::uint64_t >& values ) {
            const auto width{ arena.at( index.m_id ).m_width };
            auto       out{ k_none };

            for ( const auto value : values | std::views::reverse ) {
                const auto                       number{ arena.constant( value, width ) };
                const bindings_t                 input{ { index.m_input, value << index.m_shift } };
                std::unordered_map< id_t, id_t > known{ { index.m_id, number } };

                for ( const auto load : loads )
                    if ( const auto read{ arena.evaluate( load, input ) } )
                        known.emplace( load, arena.constant( *read, arena.at( load ).m_width ) );

                const auto here{ arena.substitute( e, { }, known ) };

                out = out == k_none ? here
                                    : arena.select( arena.compare( e_kind::cmp_eq, index.m_id, number ), here, out );
            }

            return out;
        }

        /// @brief @p e by the cases of its index. none if that is not smaller
        [[nodiscard]] std::optional< id_t > split_if_smaller(
            c_arena& arena, const id_t e, const std::vector< fact_t >& facts ) {
            const auto loads{ loads_in( arena, e ) };
            const auto index{ shared_index( arena, loads ) };

            if ( !index )
                return std::nullopt;

            const auto values{ values_of( arena, index->m_id, facts, k_max_cases, k_max_nodes ) };

            if ( !values || values->empty( ) )
                return std::nullopt;

            const auto out{ split( arena, e, loads, *index, *values ) };

            return size_of( arena, out ) < size_of( arena, e ) ? std::optional{ out } : std::nullopt;
        }

        /// @brief a select on the way down. its arms are done one after the other
        struct open_t {
            enum class e_next : std::uint8_t {
                itself,
                second_arm,
                close
            };

            id_t        m_id{ };
            e_next      m_next{ };
            std::size_t m_facts{ };     ///< how many hold around it
            id_t        m_first_arm{ }; ///< when it is done
        };

    } // namespace

    id_t by_cases( c_arena& arena, const id_t e, const id_t given ) {
        std::vector< fact_t > facts{ };
        std::vector< open_t > open{ { .m_id = e } };
        auto                  done{ e }; // what was finished last

        const auto assume{ [ & ]( const id_t condition ) {
            for ( const auto c : conjuncts( arena, condition ) )
                facts.push_back( { .m_id = c, .m_value = 1 } );
        } };

        assume( given );

        const auto enter{ [ & ]( const node_t& select, const e_kind when, const id_t arm ) {
            assume( arena.compare( when, select.m_a, arena.constant( 0, arena.at( select.m_a ).m_width ) ) );

            open.push_back( { .m_id = arm } );
        } };

        while ( !open.empty( ) ) {
            auto&      top{ open.back( ) };
            const auto n{ arena.at( top.m_id ) };

            switch ( top.m_next ) {
                case open_t::e_next::itself: {
                    const auto may_read{ arena.may_lack_value( top.m_id ) };
                    const auto smaller{ may_read ? split_if_smaller( arena, top.m_id, facts ) : std::nullopt };

                    if ( smaller || !may_read || n.m_kind != e_kind::select || open.size( ) > k_max_depth ) {
                        done = smaller.value_or( top.m_id );

                        open.pop_back( );
                        break;
                    }

                    top.m_facts = facts.size( );
                    top.m_next  = open_t::e_next::second_arm;

                    enter( n, e_kind::cmp_ne, n.m_b );
                    break;
                }

                case open_t::e_next::second_arm:
                    top.m_first_arm = done;
                    top.m_next      = open_t::e_next::close;
                    facts.resize( top.m_facts );

                    enter( n, e_kind::cmp_eq, n.m_c );
                    break;

                case open_t::e_next::close:
                    done = arena.select( n.m_a, top.m_first_arm, done );

                    facts.resize( top.m_facts );
                    open.pop_back( );
                    break;
            }
        }

        return done;
    }

} // namespace devmp::symbolic::solver
