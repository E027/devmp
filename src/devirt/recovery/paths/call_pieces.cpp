#include "call_pieces.hpp"

#include <algorithm>
#include <cstddef>
#include <format>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace devmp::devirt::recovery {

    namespace {

        using model::effect_t;

        class c_cutter {
        public:
            c_cutter( symbolic::c_arena& arena, recorded_run_t& recorded ) : m_arena{ arena }, m_last{ recorded } {
                recorded.m_pieces.assign( 1, { } );
            }

            /// @brief whether every piece uses only what it has
            [[nodiscard]] bool operator( )( model::effect_run_t& run ) {
                for ( auto& e : run.m_effects ) {
                    decide_to( run, e.m_path_before );
                    rename( e.m_address );
                    rename( e.m_target );

                    for ( auto& a : e.m_arguments )
                        rename( a );

                    for ( auto& x : e.m_xmms )
                        rename( x );

                    if ( e.m_kind == effect_t::e_kind::arrive ) {
                        arrive( e );
                        continue;
                    }

                    if ( e.m_kind == effect_t::e_kind::load )
                        own( e.m_value, std::format( "m{}_{}", m_loads++ - piece( ).m_loads, e.m_size ) );

                    if ( e.m_kind == effect_t::e_kind::call ) {
                        own( e.m_value, std::format( "call{}", m_calls - piece( ).m_calls ) );

                        if ( e.m_second != symbolic::k_none )
                            own( e.m_second, model::second_name( m_calls - piece( ).m_calls ) );

                        for ( std::size_t half{ }; half < e.m_xmm0.size( ); ++half )
                            own( e.m_xmm0[ half ], model::answer_name( m_calls - piece( ).m_calls, half ) );

                        ++m_calls;
                    }

                    rename( e.m_value );
                    rename( e.m_second );

                    for ( auto& half : e.m_xmm0 )
                        rename( half );
                }

                decide_to( run, run.m_path.size( ) );
                rename( run.m_rax );
                rename( run.m_second );

                for ( auto& half : run.m_xmm0 )
                    rename( half );

                return m_within;
            }

        private:
            [[nodiscard]] recorded_run_t::piece_t& piece( ) { return m_last.m_pieces.back( ); }

            /// @brief whether it is as the function is entered: there the names are the run's already
            [[nodiscard]] bool first( ) const { return m_last.m_pieces.size( ) == 1; }

            void rename( symbolic::id_t& e ) {
                if ( e == symbolic::k_none || first( ) )
                    return;

                if ( m_checked.insert( e ).second ) {
                    std::set< std::string > used{ };

                    m_arena.collect_symbols( e, used );

                    m_within = m_within && std::ranges::all_of( used, [ this ]( const std::string& name ) {
                                   return m_names.contains( name )
                                       || argument_of( name )
                                       || xmm_argument_of( name )
                                       || model::is_lost( name );
                               } );
                }

                e = m_arena.substitute( e, m_names, m_memo );
            }

            /// @brief @p symbol of the run is @p name in this piece
            void own( const symbolic::id_t symbol, std::string name ) {
                if ( !first( ) )
                    m_names[ m_arena.at( symbol ).m_symbol ] =
                        m_arena.symbol( std::move( name ), m_arena.at( symbol ).m_width );
            }

            void decide_to( model::effect_run_t& run, const std::size_t end ) {
                for ( ; m_decided < end; ++m_decided )
                    rename( run.m_path[ m_decided ] );
            }

            void arrive( effect_t& e ) {
                for ( auto& s : e.m_state )
                    if ( s.m_symbol != symbolic::k_none )
                        rename( s.m_value );

                m_last.m_pieces.push_back( { .m_calls = m_calls, .m_loads = m_loads } );
                m_names.clear( );
                m_memo.clear( );
                m_checked.clear( );

                piece( ).m_state.resize( e.m_state.size( ) );

                for ( std::size_t p{ }; p < e.m_state.size( ); ++p )
                    if ( const auto s{ e.m_state[ p ].m_symbol }; s != symbolic::k_none ) {
                        piece( ).m_state[ p ] = m_arena.at( s ).m_symbol;
                        own( s, model::state_symbol( p, m_arena.at( s ).m_width ) );
                    }
            }

            symbolic::c_arena& m_arena;
            recorded_run_t&    m_last;

            std::unordered_map< std::string, symbolic::id_t >    m_names{ };
            std::unordered_map< symbolic::id_t, symbolic::id_t > m_memo{ };
            std::unordered_set< symbolic::id_t >                 m_checked{ };
            std::size_t                                          m_calls{ };
            std::size_t                                          m_loads{ };
            std::size_t                                          m_decided{ };
            bool                                                 m_within{ true };
        };

    } // namespace

    std::expected< model::effect_run_t, std::string > in_pieces(
        symbolic::c_arena& arena, model::effect_run_t run, recorded_run_t& recorded ) {
        if ( !c_cutter{ arena, recorded }( run ) )
            return std::unexpected( "a loop uses a value the analysis did not carry into it" );

        return run;
    }

} // namespace devmp::devirt::recovery
