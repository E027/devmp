#include "left_over.hpp"

#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "symbolic/expr/demanded.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using model::effect_t;
        using node_t = model::c_effect_tree::node_t;

        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        class c_left_over {
        public:
            /// @param show see with_left_over
            c_left_over( symbolic::c_arena& arena, const std::uint64_t value, const bool show )
                : m_arena{ arena },
                  m_demanded{ arena },
                  m_held{ arena.constant( value, k_word ) },
                  m_show{ show } {}

            /// @brief finds everything in @p e that nobody gave a value to
            void learn( const id_t e ) {
                if ( e == k_none )
                    return;

                learn_unknown( e );

                std::set< std::string > names{ };

                m_arena.collect_symbols( e, names );

                for ( const auto& name : names ) {
                    if ( is_garbage( name ) )
                        m_garbage.emplace( name, m_held );

                    const auto symbol{ m_arena.symbol( name, k_word ) };

                    // the return address is known to the code
                    if ( is_garbage( name )
                         || ( is_callers( m_arena, symbol ) && !is_own_return_address( m_arena, symbol ) ) )
                        m_all.emplace( name, m_held );
                }
            }

            /// @brief puts the value into all the expressions of @p n. they have to be learnt before
            void settle( node_t& n ) {
                auto&      effect{ n.m_effect };
                const auto is_end{ n.m_kind == node_t::e_kind::end };
                const auto is_effect{ n.m_kind == node_t::e_kind::effect };

                for ( auto* const e : { &n.m_condition, &effect.m_address, &effect.m_target } )
                    settle_deciding( *e );

                for ( auto* const e : { &n.m_rax, &n.m_second, &effect.m_value } )
                    settle( *e );

                settle_all( n.m_xmm0, is_end );
                settle_all( n.m_state, true );
                settle_all( effect.m_arguments, true );
                settle_all( effect.m_xmms, is_effect && effect.m_kind == effect_t::e_kind::call );

                for ( auto& r : effect.m_reads )
                    settle_all( r.m_value, false );

                if ( is_effect && effect.m_kind == effect_t::e_kind::store )
                    fill( effect.m_value );
            }

        private:
            void settle( id_t& e ) {
                if ( e != k_none )
                    e = settled( e, m_arena.substitute( e, m_all, m_memo ) );
            }

            /// @brief the same for an expression that decides something. registers of the caller stay in there
            void settle_deciding( id_t& e ) {
                if ( e != k_none )
                    e = settled( e, m_arena.substitute( e, m_garbage, m_memo_of_decisions ) );
            }

            /// @brief puts the value into @p e if that is empty and garbage is to be shown
            void fill( id_t& e ) const {
                if ( e == k_none && m_show )
                    e = m_held;
            }

            /// @param is_seen others can see the empty ones as well
            void settle_all( const std::span< id_t > all, const bool is_seen ) {
                for ( auto& e : all ) {
                    settle( e );

                    if ( is_seen )
                        fill( e );
                }
            }

            /// @brief finds values that no instruction defines, nobody has written these either
            void learn_unknown( const id_t root ) {
                m_looked_at.add( root );

                while ( const auto e{ m_looked_at.next( ) } ) {
                    const auto n{ m_arena.at( *e ) };

                    if ( n.m_kind == e_kind::unknown )
                        m_memo.emplace( *e, m_arena.extract( m_held, n.m_width ) );

                    m_looked_at.add_range( symbolic::operands( n ) );
                }
            }

            /// @brief @p made, which was made from @p e, in the width of @p e
            [[nodiscard]] id_t settled( const id_t e, const id_t made ) {
                return m_demanded.whole( m_arena.extract( made, m_arena.at( e ).m_width ) );
            }

            symbolic::c_arena&               m_arena;
            symbolic::c_demanded             m_demanded;
            id_t                             m_held{ };
            bool                             m_show{ };
            std::unordered_map< id_t, id_t > m_memo{ };
            std::unordered_map< id_t, id_t > m_memo_of_decisions{ };
            symbolic::c_walk                 m_looked_at{ };

            std::unordered_map< std::string, id_t > m_garbage{ };
            std::unordered_map< std::string, id_t > m_all{ }; ///< and the registers of the caller
        };

    } // namespace

    model::c_effect_tree with_left_over( lifted_function_t& f, const std::uint64_t value, const bool show ) {
        auto        tree{ f.m_tree };
        c_left_over left{ f.m_arena, value, show };

        if ( !show )
            model::drop_passed_on_vectors( f.m_arena, tree, is_garbage );

        model::for_each_expression( tree, [ &left ]( const id_t e ) { left.learn( e ); } );

        for ( const auto& n : tree.nodes( ) )
            for ( const auto e : n.m_state )
                left.learn( e );

        for ( auto& n : tree.nodes( ) )
            left.settle( n );

        return tree;
    }

    bool gives_back( lifted_function_t& f ) {
        const auto is_left{ [ &f ]( const std::string& name ) {
            return is_garbage( name ) || is_callers( f.m_arena, f.m_arena.symbol( name, k_word ) );
        } };

        return std::ranges::any_of( f.m_tree.nodes( ), [ & ]( const model::c_effect_tree::node_t& n ) {
            if ( n.m_kind != model::c_effect_tree::node_t::e_kind::end
                 || n.m_trap != arch::e_trap::none
                 || n.m_rax == k_none )
                return false;

            std::set< std::string > names{ };

            f.m_arena.collect_symbols( n.m_rax, names );

            return names.empty( ) || !std::ranges::all_of( names, is_left );
        } );
    }

} // namespace devmp::devirt::recovery::blocks
