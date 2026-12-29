#include "run.hpp"

#include <algorithm>
#include <format>
#include <functional>
#include <optional>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

#include "diagnostics/profile.hpp"
#include "symbolic/expr/compiled.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::model {

    namespace {

        using symbolic::values_t;
        using inputs_t = symbolic::bindings_t;
        using status_t = loop_eval_t::e_status;

        /// @brief expressions over the inputs of a function, compiled once
        class c_input_program {
        public:
            c_input_program( const symbolic::c_arena& arena, const std::span< const symbolic::id_t > roots )
                : m_arena{ arena },
                  m_code{ arena, roots } {}

            void run( const inputs_t& inputs ) {
                m_symbols.clear( );

                for ( const auto& symbol : m_code.symbols( ) ) {
                    const auto input{ inputs.find( symbol.m_name ) };

                    m_symbols.push_back( input != inputs.end( ) ? std::optional{ input->second } : std::nullopt );
                }

                m_code.run( m_symbols, m_arena.constant_memory( ), m_values );
            }

            [[nodiscard]] std::optional< std::uint64_t > operator[]( const std::size_t root ) const {
                return m_code.root( root, m_values );
            }

        private:
            const symbolic::c_arena& m_arena;
            symbolic::c_compiled     m_code;
            values_t                 m_symbols{ };
            values_t                 m_values{ };
        };

        /// @brief the components of a loop's state as its programs see them
        struct components_t {
            std::unordered_map< std::string, std::size_t > m_by_name{ }; ///< the live ones

            /// per component, whether some path changes it. any other holds its first value for the whole run
            std::vector< std::uint8_t > m_changing{ };
        };

        /// @brief expressions over the state of a loop, compiled once. the first run after restart( ) computes every
        ///        node, the next ones only those that depend on a component the loop changes
        class c_state_program {
        public:
            c_state_program(
                const symbolic::c_arena&                arena,
                const components_t&                     components,
                const std::span< const symbolic::id_t > roots )
                : m_arena{ arena },
                  m_code{ arena, roots } {
                const auto                  symbols{ m_code.symbols( ) };
                std::vector< std::uint8_t > changing( symbols.size( ) );

                m_components.resize( symbols.size( ) );

                for ( std::size_t i{ }; i < symbols.size( ); ++i ) {
                    const auto component{ components.m_by_name.find( symbols[ i ].m_name ) };

                    if ( component == components.m_by_name.end( ) )
                        continue;

                    m_components[ i ] = component->second;
                    changing[ i ]     = components.m_changing[ component->second ];

                    if ( changing[ i ] != 0 )
                        m_changing.push_back( i );
                }

                m_nodes = m_code.dependents( changing );
            }

            void restart( ) noexcept { m_started = false; }

            void run( const values_t& state ) {
                if ( m_started ) {
                    for ( const auto i : m_changing )
                        m_symbols[ i ] = state[ *m_components[ i ] ];

                    m_code.run_nodes( m_nodes, m_symbols, m_arena.constant_memory( ), m_values );

                    return;
                }

                m_symbols.clear( );

                for ( const auto& component : m_components )
                    m_symbols.push_back( component ? state[ *component ] : std::nullopt );

                m_code.run( m_symbols, m_arena.constant_memory( ), m_values );

                m_started = true;
            }

            [[nodiscard]] std::optional< std::uint64_t > operator[]( const std::size_t root ) const {
                return m_code.root( root, m_values );
            }

            [[nodiscard]] std::size_t roots( ) const noexcept { return m_code.roots( ); }

        private:
            const symbolic::c_arena&                    m_arena;
            symbolic::c_compiled                        m_code;
            std::vector< std::optional< std::size_t > > m_components{ }; ///< per symbol, none if it has no value
            std::vector< std::size_t >                  m_changing{ };   ///< the symbols of components that change
            std::vector< std::uint32_t >                m_nodes{ };      ///< what depends on these
            values_t                                    m_symbols{ };
            values_t                                    m_values{ };
            bool                                        m_started{ };
        };

        /// @brief how a loop is entered
        class c_entry {
        public:
            /// @param path 0/1 over the inputs, whether they lead here
            /// @param vars the state at the head
            c_entry(
                const symbolic::c_arena& arena, const symbolic::id_t path, const std::span< const state_var_t > vars )
                : m_path{ arena, std::span{ &path, 1 } },
                  m_initial{ arena, initial_values( vars ) },
                  m_components{ vars.size( ) } {}

            /// @brief puts the state the loop begins with into @p state
            /// @return ok, or why the loop is not entered
            /// @note a value may be missing there: that only matters once something needs it
            [[nodiscard]] status_t enter( const inputs_t& inputs, values_t& state ) {
                m_path.run( inputs );

                const auto leads_here{ m_path[ 0 ] };

                if ( !leads_here )
                    return status_t::unmodeled;

                if ( ( *leads_here & 1U ) == 0 )
                    return status_t::off_path;

                m_initial.run( inputs );
                state.clear( );

                for ( std::size_t v{ }; v < m_components; ++v )
                    state.push_back( m_initial[ v ] );

                return status_t::ok;
            }

        private:
            [[nodiscard]] static std::vector< symbolic::id_t > initial_values(
                const std::span< const state_var_t > vars ) {
                return vars
                     | std::views::transform(
                           []( const state_var_t& v ) { return v.m_live ? v.m_initial : symbolic::k_none; } )
                     | std::ranges::to< std::vector >( );
            }

            c_input_program m_path;
            c_input_program m_initial;
            std::size_t     m_components{ };
        };

        /// @brief puts the numbers of the @p conditions that hold in @p state into @p holding. false: one has no value
        [[nodiscard]] bool find_holding(
            c_state_program& conditions, const values_t& state, std::vector< std::size_t >& holding ) {
            conditions.run( state );
            holding.clear( );

            for ( std::size_t i{ }; i < conditions.roots( ); ++i ) {
                const auto holds{ conditions[ i ] };

                if ( !holds )
                    return false;

                if ( ( *holds & 1U ) != 0 )
                    holding.push_back( i );
            }

            return true;
        }

        [[nodiscard]] std::optional< std::uint64_t > cut(
            const std::optional< std::uint64_t > value, const std::uint8_t size ) {
            return value.transform( [ size ]( const std::uint64_t v ) { return v & symbolic::width_mask( size ); } );
        }

        /// @brief what a function gives back, as far as that is known
        struct answer_t {
            std::optional< std::uint64_t > m_result{ };
            values_t                       m_memory{ };

            [[nodiscard]] bool operator==( const answer_t& ) const = default;
        };

        /// @brief a run that has come to @p answer after @p iterations
        [[nodiscard]] loop_eval_t ended( const answer_t& answer, const std::uint64_t iterations ) {
            loop_eval_t out{ .m_status = status_t::unmodeled, .m_iterations = iterations };

            if ( !answer.m_result || !std::ranges::all_of( answer.m_memory, &values_t::value_type::has_value ) )
                return out;

            out.m_status = status_t::ok;
            out.m_value  = *answer.m_result;

            for ( const auto& cell : answer.m_memory )
                out.m_memory.push_back( cell.value_or( 0 ) );

            return out;
        }

        class c_exits {
        public:
            c_exits(
                const symbolic::c_arena& arena, const components_t& components, const std::span< const exit_t > exits )
                : m_program{ arena, components, roots_of( exits ) },
                  m_cells{ exits
                           | std::views::transform( []( const exit_t& x ) { return x.m_memory.size( ); } )
                           | std::ranges::to< std::vector >( ) } {}

            void restart( ) noexcept { m_program.restart( ); }

            /// @brief the answers of those that hold in @p state. none: a condition has no value there
            [[nodiscard]] std::optional< std::vector< answer_t > > answers( const values_t& state ) {
                std::vector< answer_t > out{ };

                m_program.run( state );

                for ( std::size_t root{ }; const auto cells : m_cells ) {
                    const auto holds{ m_program[ root++ ] };
                    const auto result{ root++ };
                    const auto memory{ std::views::iota( root, root + cells ) };

                    root += cells;

                    if ( !holds )
                        return std::nullopt;

                    if ( ( *holds & 1U ) == 0 )
                        continue;

                    auto& answer{ out.emplace_back( m_program[ result ] ) };

                    for ( const auto cell : memory )
                        answer.m_memory.push_back( m_program[ cell ] );
                }

                return out;
            }

        private:
            /// @brief of each exit its condition, its result and its memory
            [[nodiscard]] static std::vector< symbolic::id_t > roots_of( const std::span< const exit_t > exits ) {
                std::vector< symbolic::id_t > out{ };

                for ( const auto& x : exits ) {
                    out.push_back( x.m_condition );
                    out.push_back( x.m_result );
                    out.append_range( x.m_memory );
                }

                return out;
            }

            c_state_program            m_program;
            std::vector< std::size_t > m_cells{ }; ///< per exit, how much memory it has
        };

        /// @brief what the transitions of a loop do with its state
        struct changes_t {
            components_t m_components{ };

            std::vector< std::vector< std::uint8_t > > m_kept{ };     ///< per path, the components it leaves alone
            std::vector< std::size_t >                 m_changing{ }; ///< the live components that change, in order
        };

        /// @brief whether carried over a value for @p var stays what it is: a wider one is cut
        [[nodiscard]] bool fits( const symbolic::c_arena& arena, const symbolic::id_t value, const state_var_t& var ) {
            return value == symbolic::k_none || arena.at( value ).m_width <= var.m_size;
        }

        /// @brief whether @p loop_path leaves component @p v of @p model alone: what it holds next is its own symbol
        [[nodiscard]] bool keeps_component(
            const symbolic::c_arena& arena,
            const loop_model_t&      model,
            const loop_path_t&       loop_path,
            const std::size_t        v ) {
            if ( v >= loop_path.m_next.size( ) || loop_path.m_next[ v ] == symbolic::k_none )
                return false;

            const auto& next{ arena.at( loop_path.m_next[ v ] ) };
            const auto& var{ model.m_vars[ v ] };

            return next.m_kind == symbolic::e_kind::symbol && next.m_symbol == var.m_name && next.m_width == var.m_size;
        }

        [[nodiscard]] changes_t changes_of( const symbolic::c_arena& arena, const loop_model_t& model ) {
            const auto components{ model.m_vars.size( ) };
            changes_t  out{ };

            out.m_components.m_changing.resize( components );
            out.m_kept.assign( model.m_paths.size( ), std::vector< std::uint8_t >( components ) );

            for ( std::size_t v{ }; v < components; ++v ) {
                const auto& var{ model.m_vars[ v ] };

                if ( !var.m_live )
                    continue;

                auto changes{ !fits( arena, var.m_initial, var ) };

                for ( const auto& [ loop_path, kept ] : std::views::zip( model.m_paths, out.m_kept ) ) {
                    const auto keeps{ keeps_component( arena, model, loop_path, v ) };

                    kept[ v ] = keeps ? 1 : 0;
                    changes   = changes || !keeps;
                }

                out.m_components.m_by_name.emplace( var.m_name, v );

                if ( changes ) {
                    out.m_components.m_changing[ v ] = 1;
                    out.m_changing.push_back( v );
                }
            }

            return out;
        }

        class c_loop_runner {
        public:
            c_loop_runner( const symbolic::c_arena& arena, const loop_model_t& model )
                : m_arena{ arena },
                  m_model{ model },
                  m_changes{ changes_of( arena, model ) },
                  m_entry{ arena, model.m_entry_path, model.m_vars },
                  m_conditions{ arena, m_changes.m_components, conditions( model ) },
                  m_exits{ arena, m_changes.m_components, model.m_exits } {
                for ( std::size_t p{ }; p < model.m_paths.size( ); ++p )
                    m_next.push_back( next_of( p ) );
            }

            [[nodiscard]] loop_eval_t run( const inputs_t& inputs, const std::uint64_t max_iterations ) {
                const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::model_run };

                if ( const auto entered{ m_entry.enter( inputs, m_now ) }; entered != status_t::ok )
                    return { entered };

                restart( );

                for ( std::uint64_t iterations{ };; ++iterations ) {
                    if ( !find_holding( m_conditions, m_now, m_taken ) )
                        return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                    if ( m_taken.empty( ) )
                        return leave( iterations );

                    if ( iterations >= max_iterations )
                        return { .m_status = status_t::limit, .m_iterations = iterations };

                    if ( !step( m_taken.front( ), m_next_state ) || !further_paths_agree( ) )
                        return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                    m_now.swap( m_next_state );
                }
            }

        private:
            /// @brief what the components hold after one path through the body
            struct next_t {
                c_state_program            m_program;
                std::vector< std::size_t > m_root_of{ };     ///< per component its root, unused for one the path keeps
                std::vector< std::size_t > m_past_buffer{ }; ///< the components that may_read_past_buffer
            };

            [[nodiscard]] static std::vector< symbolic::id_t > conditions( const loop_model_t& model ) {
                return model.m_paths
                     | std::views::transform( &loop_path_t::m_continue )
                     | std::ranges::to< std::vector >( );
            }

            [[nodiscard]] next_t next_of( const std::size_t p ) const {
                const auto&                   next{ m_model.m_paths[ p ].m_next };
                std::vector< symbolic::id_t > roots{ };
                std::vector< std::size_t >    root_of( m_model.m_vars.size( ) );
                std::vector< std::size_t >    past_buffer{ };

                for ( const auto v : m_changes.m_changing ) {
                    if ( m_changes.m_kept[ p ][ v ] != 0 )
                        continue;

                    root_of[ v ] = roots.size( );

                    roots.push_back( next[ v ] );

                    if ( may_read_past_buffer( m_arena, next[ v ] ) )
                        past_buffer.push_back( v );
                }

                return { c_state_program{ m_arena, m_changes.m_components, roots }, std::move( root_of ),
                         std::move( past_buffer ) };
            }

            void restart( ) {
                m_next_state = m_now;
                m_other      = m_now;

                m_conditions.restart( );
                m_exits.restart( );

                for ( auto& next : m_next )
                    next.m_program.restart( );
            }

            /// @brief no path goes on, so the exit that holds has the answer
            [[nodiscard]] loop_eval_t leave( const std::uint64_t iterations ) {
                const auto answers{ m_exits.answers( m_now ) };

                // every exit is exact where it holds, a trace has shown that. two at once have to give the same, or
                // they contradict each other
                if ( !answers || std::ranges::adjacent_find( *answers, std::not_equal_to{ } ) != answers->end( ) )
                    return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                if ( answers->empty( ) )
                    return { .m_status = status_t::off_path, .m_iterations = iterations };

                return ended( answers->front( ), iterations );
            }

            /// @brief takes path @p p from the state now, into @p into. false: see may_read_past_buffer
            [[nodiscard]] bool step( const std::size_t p, values_t& into ) {
                auto&       next{ m_next[ p ] };
                const auto& kept{ m_changes.m_kept[ p ] };

                next.m_program.run( m_now );

                for ( const auto v : m_changes.m_changing )
                    if ( kept[ v ] == 0 )
                        into[ v ] = next.m_program[ next.m_root_of[ v ] ];
                    else
                        into[ v ] = cut( m_now[ v ], m_model.m_vars[ v ].m_size );

                return std::ranges::all_of( next.m_past_buffer, [ &into ]( const std::size_t v ) {
                    return into[ v ].has_value( );
                } );
            }

            /// @brief whether the other transitions that hold lead to the same state. every path is exact where it
            ///        holds, so they contradict each other if not
            [[nodiscard]] bool further_paths_agree( ) {
                return std::ranges::all_of( m_taken | std::views::drop( 1 ), [ this ]( const std::size_t p ) {
                    return step( p, m_other )
                        && std::ranges::all_of( m_changes.m_changing, [ this ]( const std::size_t v ) {
                               return m_next_state[ v ] == m_other[ v ];
                           } );
                } );
            }

            const symbolic::c_arena& m_arena;
            const loop_model_t&      m_model;
            changes_t                m_changes{ };

            c_entry               m_entry;
            c_state_program       m_conditions; ///< of the transitions
            c_exits               m_exits;
            std::vector< next_t > m_next{ }; ///< per path

            values_t                   m_now{ };
            values_t                   m_next_state{ };
            values_t                   m_other{ }; ///< where another path leads, if two hold
            std::vector< std::size_t > m_taken{ };
        };

        class c_machine_runner {
        public:
            c_machine_runner( const symbolic::c_arena& arena, const machine_model_t& model )
                : m_arena{ arena },
                  m_model{ model },
                  m_entry{ arena, model.m_entry_path, model.m_cuts[ model.m_entry ].m_vars } {
                const auto components{ find_components( ) };

                for ( std::size_t c{ }; c < model.m_cuts.size( ); ++c )
                    m_cuts.push_back( cut_of( c, components[ c ] ) );

                for ( const auto& t : model.m_transitions )
                    m_steps.push_back( step_of( t, components[ t.m_from ] ) );
            }

            [[nodiscard]] loop_eval_t run( const inputs_t& inputs, const std::uint64_t max_steps ) {
                const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::model_run };

                if ( const auto entered{ m_entry.enter( inputs, m_now ) }; entered != status_t::ok )
                    return { entered };

                restart( );

                auto cut{ m_model.m_entry };

                for ( std::uint64_t iterations{ };; ++iterations ) {
                    auto& at{ m_cuts[ cut ] };

                    // two transitions at once are no decision
                    if ( !find_holding( at.m_conditions, m_now, m_taken ) || m_taken.size( ) > 1 )
                        return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                    if ( m_taken.empty( ) )
                        return leave( at.m_exits, iterations );

                    if ( iterations >= max_steps )
                        return { .m_status = status_t::limit, .m_iterations = iterations };

                    const auto transition{ at.m_transitions[ m_taken.front( ) ] };

                    if ( !step( transition ) )
                        return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                    cut = m_model.m_transitions[ transition ].m_to;
                }
            }

        private:
            struct cut_t {
                std::vector< std::size_t > m_transitions{ }; ///< the transitions from it
                c_state_program            m_conditions;     ///< of these
                c_exits                    m_exits;
            };

            /// @brief what the components hold after a transition
            struct step_t {
                c_state_program            m_next;
                std::vector< std::size_t > m_past_buffer{ }; ///< the components that may_read_past_buffer
            };

            /// @brief a component of a cut point: the point, and its number there
            using origin_t = std::pair< std::size_t, std::size_t >;

            /// @brief the live components of each cut point. one does not change if every transition there brings the
            ///        same component of the entry, through any number of other points: a buffer that an inner loop
            ///        reads
            [[nodiscard]] std::vector< components_t > find_components( ) const {
                const auto                  cuts{ m_model.m_cuts.size( ) };
                std::vector< components_t > out( cuts );

                // per component, which one of the entry it holds, as far as the transitions looked at tell
                std::vector< std::vector< std::optional< origin_t > > > origins( cuts );

                for ( std::size_t c{ }; c < cuts; ++c ) {
                    const auto& vars{ m_model.m_cuts[ c ].m_vars };

                    origins[ c ].resize( vars.size( ) );
                    out[ c ].m_changing.resize( vars.size( ) );

                    for ( std::size_t v{ }; v < vars.size( ); ++v )
                        if ( vars[ v ].m_live )
                            out[ c ].m_by_name.emplace( vars[ v ].m_name, v );
                }

                const auto  entry{ m_model.m_entry };
                const auto& first{ m_model.m_cuts[ entry ].m_vars };

                for ( std::size_t v{ }; v < first.size( ); ++v ) {
                    origins[ entry ][ v ] = origin_t{ entry, v };

                    if ( !fits( m_arena, first[ v ].m_initial, first[ v ] ) )
                        out[ entry ].m_changing[ v ] = 1;
                }

                for ( bool more{ true }; more; ) {
                    more = false;

                    for ( const auto& t : m_model.m_transitions )
                        for ( std::size_t v{ }; v < origins[ t.m_to ].size( ); ++v )
                            more = hand_on( t, v, out, origins ) || more;
                }

                return out;
            }

            /// @brief notes what @p t brings to component @p v of the point it leads to. false: nothing new
            [[nodiscard]] bool hand_on(
                const transition_t&                                      t,
                const std::size_t                                        v,
                std::vector< components_t >&                             components,
                std::vector< std::vector< std::optional< origin_t > > >& origins ) const {
                auto&       changing{ components[ t.m_to ].m_changing[ v ] };
                auto&       origin{ origins[ t.m_to ][ v ] };
                const auto& from{ components[ t.m_from ] };

                if ( changing != 0 )
                    return false;

                if ( const auto source{ carried( t, v, from ) }; source && from.m_changing[ *source ] == 0 ) {
                    const auto& given{ origins[ t.m_from ][ *source ] };

                    if ( !given || given == origin )
                        return false; // not reached yet, or known

                    if ( !origin ) {
                        origin = given;
                        return true;
                    }
                }

                changing = 1;

                return true;
            }

            /// @brief the component where @p t begins that component @p v takes over as it is
            [[nodiscard]] std::optional< std::size_t > carried(
                const transition_t& t, const std::size_t v, const components_t& from ) const {
                if ( t.m_next[ v ] == symbolic::k_none )
                    return std::nullopt;

                const auto& next{ m_arena.at( t.m_next[ v ] ) };

                if ( next.m_kind != symbolic::e_kind::symbol )
                    return std::nullopt;

                const auto source{ from.m_by_name.find( next.m_symbol ) };

                if ( source == from.m_by_name.end( )
                     || next.m_width != m_model.m_cuts[ t.m_from ].m_vars[ source->second ].m_size
                     || next.m_width != m_model.m_cuts[ t.m_to ].m_vars[ v ].m_size )
                    return std::nullopt;

                return source->second;
            }

            [[nodiscard]] cut_t cut_of( const std::size_t c, const components_t& components ) const {
                std::vector< std::size_t >    transitions{ };
                std::vector< symbolic::id_t > conditions{ };
                std::vector< exit_t >         exits{ };

                for ( std::size_t t{ }; t < m_model.m_transitions.size( ); ++t )
                    if ( m_model.m_transitions[ t ].m_from == c ) {
                        transitions.push_back( t );
                        conditions.push_back( m_model.m_transitions[ t ].m_condition );
                    }

                for ( const auto& x : m_model.m_exits )
                    if ( x.m_from == c )
                        exits.push_back( x );

                return { std::move( transitions ), c_state_program{ m_arena, components, conditions },
                         c_exits{ m_arena, components, exits } };
            }

            [[nodiscard]] step_t step_of( const transition_t& t, const components_t& components ) const {
                const auto&                   to{ m_model.m_cuts[ t.m_to ].m_vars };
                std::vector< symbolic::id_t > next{ };
                std::vector< std::size_t >    past_buffer{ };

                for ( std::size_t v{ }; v < to.size( ); ++v ) {
                    next.push_back( to[ v ].m_live ? t.m_next[ v ] : symbolic::k_none );

                    if ( may_read_past_buffer( m_arena, next.back( ) ) )
                        past_buffer.push_back( v );
                }

                return { c_state_program{ m_arena, components, next }, std::move( past_buffer ) };
            }

            void restart( ) {
                for ( auto& cut : m_cuts ) {
                    cut.m_conditions.restart( );
                    cut.m_exits.restart( );
                }

                for ( auto& step : m_steps )
                    step.m_next.restart( );
            }

            /// @brief no transition holds, so the one of @p exits that does has the answer
            [[nodiscard]] loop_eval_t leave( c_exits& exits, const std::uint64_t iterations ) const {
                const auto answers{ exits.answers( m_now ) };

                if ( !answers || answers->size( ) > 1 )
                    return { .m_status = status_t::unmodeled, .m_iterations = iterations };

                if ( answers->empty( ) )
                    return { .m_status = status_t::off_path, .m_iterations = iterations };

                return ended( answers->front( ), iterations );
            }

            /// @brief takes transition @p t. false: see may_read_past_buffer
            [[nodiscard]] bool step( const std::size_t t ) {
                auto&       s{ m_steps[ t ] };
                const auto& to{ m_model.m_cuts[ m_model.m_transitions[ t ].m_to ].m_vars };

                s.m_next.run( m_now );
                m_now.clear( );

                for ( std::size_t v{ }; v < to.size( ); ++v )
                    m_now.push_back( cut( s.m_next[ v ], to[ v ].m_size ) );

                return std::ranges::all_of( s.m_past_buffer, [ this ]( const std::size_t v ) {
                    return m_now[ v ].has_value( );
                } );
            }

            const symbolic::c_arena& m_arena;
            const machine_model_t&   m_model;
            c_entry                  m_entry;
            std::vector< cut_t >     m_cuts{ };
            std::vector< step_t >    m_steps{ }; ///< per transition

            values_t                   m_now{ };
            std::vector< std::size_t > m_taken{ }; ///< of the transitions from the cut point
        };

    } // namespace

    bool may_read_past_buffer( const symbolic::c_arena& arena, const symbolic::id_t next ) {
        symbolic::c_walk nodes{ next };

        while ( const auto e{ nodes.next( ) } ) {
            const auto& n{ arena.at( *e ) };

            if ( n.m_kind == symbolic::e_kind::symbol && n.m_symbol == symbolic::k_past_buffer )
                return true;

            nodes.add_range( symbolic::operands( n ) );
        }

        return false;
    }

    loop_eval_t run_loop_model(
        const symbolic::c_arena&                                arena,
        const loop_model_t&                                     model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        const std::uint64_t                                     max_iterations ) {
        return c_loop_runner{ arena, model }.run( inputs, max_iterations );
    }

    loop_eval_t run_machine_model(
        const symbolic::c_arena&                                arena,
        const machine_model_t&                                  model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        const std::uint64_t                                     max_steps ) {
        return c_machine_runner{ arena, model }.run( inputs, max_steps );
    }

    struct c_function_runner::state_t {
        state_t( const symbolic::c_arena& arena, const function_model_t& model )
            : m_model{ model },
              m_paths{ arena, model.m_alts
                                  | std::views::transform( &path_alt_t::m_path )
                                  | std::ranges::to< std::vector >( ) } {
            for ( const auto& alt : model.m_alts ) {
                std::vector< symbolic::id_t > roots{ };

                if ( alt.is_straight( ) ) {
                    roots.push_back( alt.m_result );
                    roots.append_range( alt.m_memory );
                }

                m_results.emplace_back( arena, roots );
            }

            for ( const auto& loop : model.m_loops )
                m_loops.emplace_back( arena, loop );

            for ( const auto& machine : model.m_machines )
                m_machines.emplace_back( arena, machine );
        }

        /// @brief runs alternative @p a, whose condition holds
        [[nodiscard]] loop_eval_t run(
            const std::size_t a, const inputs_t& inputs, const std::uint64_t max_iterations ) {
            const auto& alt{ m_model.m_alts[ a ] };

            if ( alt.m_machine )
                return m_machines[ *alt.m_machine ].run( inputs, max_iterations );

            if ( alt.m_loop )
                return m_loops[ *alt.m_loop ].run( inputs, max_iterations );

            auto& results{ m_results[ a ] };

            results.run( inputs );

            answer_t answer{ results[ 0 ] };

            for ( std::size_t cell{ }; cell < alt.m_memory.size( ); ++cell )
                answer.m_memory.push_back( results[ 1 + cell ] );

            return ended( answer, 0 );
        }

        const function_model_t&         m_model;
        c_input_program                 m_paths;      ///< the condition of every alternative
        std::vector< c_input_program >  m_results{ }; ///< per alternative its result and memory, if it has no loop
        std::vector< c_loop_runner >    m_loops{ };
        std::vector< c_machine_runner > m_machines{ };
    };

    c_function_runner::c_function_runner( const symbolic::c_arena& arena, const function_model_t& model )
        : m_state{ std::make_unique< state_t >( arena, model ) } {}

    c_function_runner::~c_function_runner( ) = default;

    loop_eval_t c_function_runner::run(
        const std::unordered_map< std::string, std::uint64_t >& inputs, const std::uint64_t max_iterations ) {
        std::optional< loop_eval_t > off_path{ };
        bool                         is_unknown{ };

        m_state->m_paths.run( inputs );

        for ( std::size_t a{ }; a < m_state->m_model.m_alts.size( ); ++a ) {
            const auto holds{ m_state->m_paths[ a ] };

            // it reads outside of the constant data here, as a jump table does past its end on some other path. all
            // alternatives are of one program, so one that holds and has an answer is still the transition these inputs
            // go
            if ( !holds ) {
                is_unknown = true;
                continue;
            }

            if ( ( *holds & 1U ) == 0 )
                continue;

            const auto out{ m_state->run( a, inputs, max_iterations ) };

            if ( out.m_status != status_t::off_path )
                return out;

            // alternatives overlap: the transition into a loop may hold for inputs its body never took, and the next
            // one has them
            if ( !off_path )
                off_path = out;
        }

        if ( is_unknown )
            return { status_t::unmodeled };

        return off_path.value_or( loop_eval_t{ status_t::off_path } );
    }

    loop_eval_t run_function_model(
        const symbolic::c_arena&                                arena,
        const function_model_t&                                 model,
        const std::unordered_map< std::string, std::uint64_t >& inputs,
        const std::uint64_t                                     max_iterations ) {
        return c_function_runner{ arena, model }.run( inputs, max_iterations );
    }

    std::string differences(
        const loop_eval_t&                      model,
        const std::uint64_t                     rax,
        const std::span< const std::uint64_t >  memory,
        const std::span< const memory_input_t > outputs ) {
        std::string out{ };

        if ( model.m_value != rax )
            out += std::format( " rax model {:#x} call {:#x};", model.m_value, rax );

        if ( model.m_memory.size( ) != memory.size( ) )
            return out + std::format( " {} output cell(s), the call {};", model.m_memory.size( ), memory.size( ) );

        for ( std::size_t o{ }; o < memory.size( ); ++o )
            if ( model.m_memory[ o ] != memory[ o ] )
                out +=
                    std::format( " {} model {:#x} call {:#x};", outputs[ o ].m_name, model.m_memory[ o ], memory[ o ] );

        return out;
    }

} // namespace devmp::devirt::model
