#include "liveness.hpp"

#include <ranges>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "diagnostics/profile.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    namespace {

        /// @brief finds out what the conditions and the results of a model depend on
        class c_dependencies {
        public:
            explicit c_dependencies( const symbolic::c_arena& arena ) : m_arena{ arena } {}

            void read( const symbolic::id_t e ) { m_walk.add( e ); }

            void read( const model::exit_t& x ) {
                m_walk.add( x.m_condition );
                m_walk.add( x.m_result );
                m_walk.add_range( x.m_memory );
            }

            /// @brief the parts of @p state get the values @p next
            void set( const std::vector< model::state_var_t >& state, const std::vector< symbolic::id_t >& next ) {
                for ( const auto& [ s, value ] : std::views::zip( state, next ) )
                    if ( !s.m_constant )
                        m_values[ s.m_name ].push_back( value );
            }

            void mark( std::vector< model::state_var_t >& state ) {
                follow( );

                for ( auto& s : state )
                    s.m_live = !s.m_constant && m_found.contains( s.m_name );
            }

        private:
            void follow( ) {
                while ( const auto id{ m_walk.next( ) } ) {
                    const auto& n{ m_arena.at( *id ) };

                    m_walk.add_range( symbolic::operands( n ) );

                    if ( n.m_kind == symbolic::e_kind::symbol && m_found.insert( n.m_symbol ).second )
                        if ( const auto values{ m_values.find( n.m_symbol ) }; values != m_values.end( ) )
                            m_walk.add_range( values->second );
                }
            }

            const symbolic::c_arena&               m_arena;
            symbolic::c_walk                       m_walk{ };
            std::unordered_set< std::string_view > m_found{ }; ///< symbols

            /// what a part may get in the next round, by its name
            std::unordered_map< std::string_view, std::vector< symbolic::id_t > > m_values{ };
        };

    } // namespace

    void mark_live( const symbolic::c_arena& arena, model::loop_model_t& loop ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::liveness };

        c_dependencies found{ arena };

        for ( const auto& x : loop.m_exits )
            found.read( x );

        for ( const auto& p : loop.m_paths ) {
            found.read( p.m_continue );
            found.set( loop.m_vars, p.m_next );
        }

        found.mark( loop.m_vars );
    }

    void mark_live( const symbolic::c_arena& arena, model::machine_model_t& machine ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::liveness };

        c_dependencies found{ arena };

        for ( const auto& x : machine.m_exits )
            found.read( x );

        for ( const auto& t : machine.m_transitions ) {
            found.read( t.m_condition );
            found.set( machine.m_cuts[ t.m_to ].m_vars, t.m_next );
        }

        for ( auto& cut : machine.m_cuts )
            found.mark( cut.m_vars );
    }

} // namespace devmp::devirt::recovery
