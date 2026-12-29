#include "tree.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <ranges>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using model::c_effect_tree;
        using symbolic::id_t;
        using symbolic::k_none;

        using out_t   = c_effect_tree::node_t;
        using index_t = c_effect_tree::index_t;

        class c_tree_builder {
        public:
            c_tree_builder(
                symbolic::c_arena& arena,
                c_static_machine&  machine,
                c_parts&           parts,
                const blocks_t&    blocks,
                const results_t    results )
                : m_arena{ arena },
                  m_machine{ machine },
                  m_parts{ parts },
                  m_blocks{ blocks },
                  m_results{ results } {}

            [[nodiscard]] std::expected< c_effect_tree, std::string > build( ) {
                const auto& first{ m_blocks.m_all.front( ) };

                // the code comes back to its beginning
                if ( first.m_meeting )
                    append( jump( 0, m_machine.entered( first.m_place.m_rip ) ), { } );
                else
                    m_left.push_back( { 0, 0, { } } );

                while ( !m_left.empty( ) || !m_ahead.empty( ) ) {
                    if ( m_left.empty( ) ) {
                        const auto b{ m_ahead.back( ) };

                        m_ahead.pop_back( );

                        m_heads[ m_head_of.at( b ) ].m_first = static_cast< index_t >( m_out.size( ) );
                        m_left.push_back( { b, 0, { } } );
                    }

                    const auto next{ m_left.back( ) };

                    m_left.pop_back( );

                    if ( const auto& why{ m_blocks[ next.m_block ].m_nodes[ next.m_node ].m_why }; !why.empty( ) )
                        return std::unexpected( why );

                    write( next );
                }

                c_effect_tree out{ std::move( m_out ), std::move( m_heads ) };

                settle_argument( out );
                replace_chosen( out );

                return out;
            }

        private:
            /// @brief the node before, and the side of it that something is written on
            struct after_t {
                index_t m_parent{ c_effect_tree::k_nowhere };
                bool    m_other{ };
            };

            /// @brief a node of a block that is still to be written
            struct next_t {
                block_index_t m_block{ };
                std::size_t   m_node{ };
                after_t       m_after{ };
            };

            void write( const next_t& next ) {
                using kind_t = out_t::e_kind;

                const auto& node{ m_blocks[ next.m_block ].m_nodes[ next.m_node ] };
                auto        after{ next.m_after };

                for ( std::size_t k{ }; k < node.m_effects.size( ); ++k ) {
                    after = append( { .m_kind = kind_t::effect, .m_effect = node.m_effects[ k ] }, after );

                    for ( const auto& c : node.m_caught )
                        if ( c.m_effect == k )
                            catch_after( after.m_parent, jump( m_blocks.m_at.at( c.m_place ), c.m_state ) );
                }

                switch ( node.m_end ) {
                    case node_t::e_end::decision: {
                        const auto at{
                            append( { .m_kind = kind_t::decision, .m_condition = node.m_condition }, after ) };

                        m_left.push_back( { next.m_block, node.m_no, { at.m_parent, true } } );
                        m_left.push_back( { next.m_block, node.m_yes, at } );
                        break;
                    }
                    case node_t::e_end::arrival: {
                        const auto q{ m_blocks.m_at.at( node.m_place ) };

                        if ( m_blocks[ q ].m_meeting )
                            append( jump( q, node.m_state ), after );
                        else
                            m_left.push_back( { q, 0, after } );

                        break;
                    }
                    case node_t::e_end::returned:
                        append(
                            { .m_kind   = kind_t::end,
                              .m_rax    = in_register( node.m_state, arch::k_win64.result( ) ),
                              .m_second = m_results.m_second
                                            ? in_register( node.m_state, arch::k_win64.second_result( ) )
                                            : k_none,
                              .m_xmm0   = m_results.m_xmm0 ? xmm0_of( node.m_state ) : model::k_no_vector,
                              .m_kept   = kept_in( node.m_state ) },
                            after );
                        break;
                    case node_t::e_end::ended:
                        append( { .m_kind = kind_t::end, .m_rax = reason_of( node ), .m_trap = node.m_trap }, after );
                        break;
                    case node_t::e_end::failed: break;
                }
            }

            [[nodiscard]] id_t in_register( const state_t& state, const std::size_t r ) {
                return m_parts.value_at( state, { location_t::e_where::gpr, r, k_word } );
            }

            /// @brief see c_effect_tree::node_t::m_kept. only for registers that arguments come in, the others have no
            ///        symbol to compare with
            [[nodiscard]] arch::c_register_set kept_in( const state_t& state ) {
                auto       out{ arch::k_win64.volatiles( ) };
                const auto is_there{ [ & ]( const location_t& l, const std::string& name ) {
                    return m_parts.value_at( state, l ) == m_arena.symbol( name, k_word );
                } };

                for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k ) {
                    const auto r{ arch::k_win64.register_of( k ) };

                    if ( !is_there( { location_t::e_where::gpr, r, k_word }, arch::k_win64.name_of( k ) ) )
                        out = out - arch::c_register_set::gpr( r );

                    for ( std::size_t half{ }; half < 2; ++half )
                        if ( !is_there(
                                 { location_t::e_where::xmm, ( 2 * k ) + half, k_word }, model::xmm_name( k, half ) ) )
                            out = out - arch::c_register_set::xmm( k );
                }

                return out;
            }

            /// @brief the reason that the program gives for its end. k_none if there is none
            [[nodiscard]] id_t reason_of( const node_t& n ) {
                const auto given{ n.m_trap == arch::e_trap::fail_fast ? in_register( n.m_state, arch::k_rcx )
                                                                      : k_none };

                return given != k_none ? m_arena.extract( given, sizeof( std::uint32_t ) ) : k_none;
            }

            /// @brief writes @p n after @p after. gives the place behind it
            after_t append( out_t n, const after_t after ) {
                const auto at{ static_cast< index_t >( m_out.size( ) ) };

                n.m_parent = after.m_parent;

                if ( after.m_parent != c_effect_tree::k_nowhere ) {
                    auto& parent{ m_out[ after.m_parent ] };

                    ( after.m_other ? parent.m_other : parent.m_next ) = at;
                }

                m_out.push_back( std::move( n ) );

                return { at };
            }

            /// @brief writes @p jump to a handler of what @p call throws
            void catch_after( const index_t call, out_t jump ) {
                const auto at{ static_cast< index_t >( m_out.size( ) ) };

                jump.m_parent = call;

                m_out.push_back( std::move( jump ) );
                m_out[ call ].m_caught.push_back( at );
            }

            /// @brief a jump to the join of block @p to, with @p state
            [[nodiscard]] out_t jump( const block_index_t to, const state_t& state ) {
                out_t out{ .m_kind = out_t::e_kind::jump, .m_head = head( to ) };

                for ( const auto& p : m_blocks[ to ].m_parts )
                    out.m_state.push_back(
                        p.is_variable( ) ? given( m_parts.held_or_garbage( state, p.m_location ) ) : k_none );

                return out;
            }

            /// @brief @p v, but k_none if it is the upper half of a register for arguments: the caller has put nothing
            ///        there
            [[nodiscard]] id_t given( const id_t v ) const {
                for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
                    if ( v == m_arena.symbol( model::xmm_name( k, 1 ), k_word ) )
                        return k_none;

                return v;
            }

            /// @brief the index of the join that block @p b is. has it written too
            [[nodiscard]] std::size_t head( const block_index_t b ) {
                const auto [ at, is_new ]{ m_head_of.emplace( b, m_heads.size( ) ) };

                if ( is_new ) {
                    auto& h{ m_heads.emplace_back( ) };

                    for ( const auto& p : m_blocks[ b ].m_parts )
                        h.m_sizes.push_back( p.is_variable( ) ? p.m_location.m_size : std::uint8_t{ } );

                    m_ahead.push_back( b );
                }

                return at->second;
            }

            /// @brief what the function leaves in xmm0 when it returns with @p state
            [[nodiscard]] model::vector_t xmm0_of( const state_t& state ) {
                auto out{ model::k_no_vector };

                for ( std::size_t half{ }; half < out.size( ); ++half )
                    out[ half ] = given( m_parts.value_at( state, { location_t::e_where::xmm, half, k_word } ) );

                return out;
            }

            /// @brief finishes the ends of @p tree that the function comes to with its first argument in xmm0. it is
            ///        still there if nothing was called, otherwise it was put back and is a result like any other
            void settle_argument( c_effect_tree& tree ) const {
                const auto argument{ m_arena.symbol( model::xmm_name( 0, 0 ), k_word ) };

                for ( auto&& [ node, is_behind_call ] : std::views::zip( tree.nodes( ), nodes_behind_calls( tree ) ) )
                    if ( node.m_xmm0.front( ) == argument ) {
                        // the new code puts only the lower half back
                        if ( is_behind_call )
                            node.m_kept = node.m_kept - arch::c_register_set::xmm( 0 );
                        else
                            node.m_xmm0.front( ) = k_none;
                    }
            }

            /// @brief for every node of @p tree whether some way there has a call
            [[nodiscard]] static std::vector< bool > nodes_behind_calls( const c_effect_tree& tree ) {
                const auto&         nodes{ tree.nodes( ) };
                std::vector< bool > out( nodes.size( ) );

                const auto is_call{ []( const out_t& n ) {
                    return n.m_kind == out_t::e_kind::effect && n.m_effect.m_kind == model::effect_t::e_kind::call;
                } };

                // parents come first, but a jump may go back
                for ( auto is_new{ true }; is_new; ) {
                    is_new = false;

                    for ( std::size_t n{ }; n < nodes.size( ); ++n ) {
                        const auto& at{ nodes[ n ] };

                        if ( at.m_parent != c_effect_tree::k_nowhere )
                            out[ n ] = out[ at.m_parent ] || is_call( nodes[ at.m_parent ] );

                        if ( at.m_kind != out_t::e_kind::jump || !out[ n ] )
                            continue;

                        if ( const auto to{ tree.heads( )[ at.m_head ].m_first }; !out[ to ] )
                            out[ to ] = is_new = true;
                    }
                }

                return out;
            }

            /// @brief puts the numbers of the next places in the bytecode into @p tree, instead of the symbols that
            ///        stood for them
            void replace_chosen( c_effect_tree& tree ) {
                std::unordered_map< id_t, id_t > memo{ };
                const auto                       in{ [ & ]( id_t& e ) {
                    if ( e != k_none )
                        e = m_arena.substitute( e, m_machine.chosen_places( ), memo );
                } };

                model::for_each_expression( tree, in );

                for ( auto& n : tree.nodes( ) )
                    std::ranges::for_each( n.m_state, in );
            }

            symbolic::c_arena& m_arena;
            c_static_machine&  m_machine;
            c_parts&           m_parts;
            const blocks_t&    m_blocks;
            results_t          m_results{ };

            std::vector< out_t >                   m_out{ };
            std::vector< c_effect_tree::head_t >   m_heads{ };
            std::map< block_index_t, std::size_t > m_head_of{ };
            std::vector< block_index_t >           m_ahead{ }; ///< joins that are not written yet
            std::vector< next_t >                  m_left{ };  ///< nodes of the current join that are not written yet
        };

    } // namespace

    std::expected< c_effect_tree, std::string > tree_of(
        symbolic::c_arena& arena,
        c_static_machine&  machine,
        c_parts&           parts,
        const blocks_t&    blocks,
        const results_t    results ) {
        return c_tree_builder{ arena, machine, parts, blocks, results }.build( );
    }

} // namespace devmp::devirt::recovery::blocks
