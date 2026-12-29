#include "unify.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <ranges>
#include <span>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "devirt/recovery/loops/liveness.hpp"
#include "devirt/recovery/loops/trace_state.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::cut_point_t;
        using model::exit_t;
        using model::loop_model_t;
        using model::machine_model_t;
        using model::path_alt_t;
        using model::position_t;
        using model::state_var_t;
        using model::transition_t;
        using symbolic::k_none;

        constexpr std::size_t k_entry{ };                       ///< the cut point
        constexpr position_t  k_entry_position{ ~0ULL, ~0ULL }; ///< there is no code

        /// @brief what a part is: a register, or some memory
        using identity_t = std::tuple< bool, std::uint8_t, cell_t >;

        [[nodiscard]] identity_t identity_of( const state_var_t& s ) noexcept {
            if ( s.m_is_register )
                return { true, s.m_register, { .m_size = s.m_size } };

            return { false, { }, s.cell( ) };
        }

        /// @brief a loop as a machine with a single cut point
        [[nodiscard]] machine_model_t as_machine( const loop_model_t& loop ) {
            machine_model_t out{ .m_cuts       = { { .m_position = loop.m_position, .m_vars = loop.m_vars } },
                                 .m_entry_path = loop.m_entry_path,
                                 .m_exits      = loop.m_exits };

            for ( const auto& p : loop.m_paths )
                out.m_transitions.push_back( { .m_condition = p.m_continue, .m_next = p.m_next } );

            return out;
        }

        /// @brief new names for the symbols of an expression
        struct renaming_t {
            symbolic::replacements_t                             m_names{ };
            std::unordered_map< symbolic::id_t, symbolic::id_t > m_done{ };
        };

        /// @brief answers questions about conditions over the state of one cut point
        class c_conditions {
        public:
            c_conditions( symbolic::c_arena& arena, const cut_point_t& cut ) : m_arena{ arena } {
                for ( const auto& s : cut.m_vars )
                    m_symbols.emplace_back( s.m_name, s.m_size );
            }

            [[nodiscard]] symbolic::id_t both( const symbolic::id_t x, const symbolic::id_t y ) {
                return symbolic::both( m_arena, x, y );
            }

            /// @brief @p x holds, but not @p y
            [[nodiscard]] symbolic::id_t without( const symbolic::id_t x, const symbolic::id_t y ) {
                return both( x, symbolic::negation( m_arena, y ) );
            }

            /// @brief whether it is proven that @p x never holds
            [[nodiscard]] bool never( symbolic::id_t x );

        private:
            symbolic::c_arena&                               m_arena;
            symbolic::symbols_t                              m_symbols{ };
            std::optional< symbolic::solver::c_bit_blaster > m_blaster{ };
            int                                              m_overflows{ };
        };

        bool c_conditions::never( const symbolic::id_t x ) {
            constexpr int k_max_overflows{ 3 };

            if ( const auto value{ m_arena.constant_of( x ) } )
                return ( *value & 1U ) == 0;

            if ( m_overflows == k_max_overflows )
                return false;

            if ( !m_blaster )
                m_blaster.emplace( m_arena, m_symbols );

            const auto bits{ m_blaster->blast( x ) };

            // all diagrams are useless after an overflow, the next question needs new ones
            if ( m_blaster->bdd( ).overflow( ) ) {
                ++m_overflows;
                m_blaster.reset( );

                return false;
            }

            return bits && bits->front( ) == symbolic::solver::c_bdd::k_false;
        }

        class c_unifier {
        public:
            /// @param memory those of @p inputs that are in memory
            c_unifier(
                symbolic::c_arena&                       arena,
                const symbolic::symbols_t&               inputs,
                std::span< const model::memory_input_t > memory );

            void add( const path_alt_t& alt );

            /// @brief adds an alternative that leads into @p machine
            void add( const path_alt_t& alt, const machine_model_t& machine );

            [[nodiscard]] machine_model_t finish( );

        private:
            /// @brief what an alternative knows of a part
            struct known_t {
                std::size_t                    m_alternative{ };
                std::optional< std::uint64_t > m_constant{ }; ///< its value, if it is a constant there
            };

            /// @brief what is needed of a cut point beside its model
            struct cut_t {
                std::map< identity_t, std::size_t >   m_parts{ }; ///< index in cut_point_t::m_vars
                std::vector< std::vector< known_t > > m_known{ }; ///< for each part, by all alternatives that have it
            };

            /// @brief the cut point at @p position. a new one if there is none yet
            [[nodiscard]] std::size_t cut_at( const position_t& position, binary::c_address rsp );

            /// @brief the part of cut point @p c that @p s is. a new one if there is none yet
            /// @param names gets the name of @p s
            [[nodiscard]] std::size_t part_of( std::size_t c, const state_var_t& s, renaming_t& names );

            [[nodiscard]] symbolic::id_t renamed( const symbolic::id_t e, renaming_t& names ) {
                return m_arena.substitute( e, names.m_names, names.m_done );
            }

            void add_exit( std::size_t from, const exit_t& x, renaming_t& names );

            /// @brief limits what an alternative has found with a constant to this value, if another one has others
            void add_guards( );

            /// @brief joins what several alternatives have in common
            void join_alike( );

            /// @brief lets at most one exit or transition of cut point @p c hold at a time
            /// @note where two hold, both are right. so it is enough to take one, and an exit is the whole answer
            void make_exclusive( std::size_t c );

            /// @brief adds @p t to the transitions @p out from the same cut point, of which at most one holds
            void add_exclusive( c_conditions& conditions, std::vector< transition_t >& out, transition_t t ) const;

            /// @brief whether @p t has a value for something live that @p other does not know
            [[nodiscard]] bool knows_more( const transition_t& t, const transition_t& other ) const;

            symbolic::c_arena&                  m_arena;
            machine_model_t                     m_out{ };
            std::map< position_t, std::size_t > m_cut_at{ };
            std::vector< cut_t >                m_cuts{ };   ///< for each of m_out
            renaming_t                          m_inputs{ }; ///< to the state of the entry

            std::size_t                m_alternative{ };
            std::vector< std::size_t > m_transition_of{ }; ///< the alternative that each transition is from
            std::vector< std::size_t > m_exit_of{ };
        };

        c_unifier::c_unifier(
            symbolic::c_arena&                             arena,
            const symbolic::symbols_t&                     inputs,
            const std::span< const model::memory_input_t > memory )
            : m_arena{ arena } {
            auto& entry{ m_out.m_cuts[ cut_at( k_entry_position, { } ) ] };

            for ( const auto& [ name, size ] : inputs ) {
                const auto part{ "c0." + name };
                const auto in_memory{ std::ranges::find( memory, name, &model::memory_input_t::m_name ) };

                entry.m_vars.push_back(
                    { .m_address = in_memory != memory.end( ) ? in_memory->m_address : binary::c_address{ },
                      .m_size    = size,
                      .m_name    = part,
                      .m_initial = arena.symbol( name, size ) } );
                m_cuts.front( ).m_known.emplace_back( );
                m_inputs.m_names.emplace( name, arena.symbol( part, size ) );
            }
        }

        std::size_t c_unifier::cut_at( const position_t& position, const binary::c_address rsp ) {
            const auto [ at, is_new ]{ m_cut_at.try_emplace( position, m_cuts.size( ) ) };

            if ( is_new ) {
                m_out.m_cuts.push_back( { .m_position = position, .m_rsp = rsp } );
                m_cuts.emplace_back( );
            }

            return at->second;
        }

        std::size_t c_unifier::part_of( const std::size_t c, const state_var_t& s, renaming_t& names ) {
            auto& cut{ m_cuts[ c ] };
            auto& vars{ m_out.m_cuts[ c ].m_vars };

            const auto [ at, is_new ]{ cut.m_parts.try_emplace( identity_of( s ), vars.size( ) ) };
            const auto v{ at->second };

            if ( is_new ) {
                vars.push_back(
                    { .m_is_register = s.m_is_register,
                      .m_register    = s.m_register,
                      .m_address     = s.m_address,
                      .m_size        = s.m_size,
                      .m_name        = std::format( "c{}.{}", c, component_label( s, m_out.m_cuts[ c ].m_rsp ) ) } );
                cut.m_known.emplace_back( );
            }

            cut.m_known[ v ].push_back( { m_alternative, s.m_constant ? std::optional{ s.m_value } : std::nullopt } );
            names.m_names[ s.m_name ] = m_arena.symbol( vars[ v ].m_name, s.m_size );

            return v;
        }

        void c_unifier::add( const path_alt_t& alt ) {
            ++m_alternative;

            add_exit(
                k_entry,
                { .m_condition = m_arena.extract( alt.m_path, 1 ), .m_result = alt.m_result, .m_memory = alt.m_memory },
                m_inputs );
        }

        void c_unifier::add_exit( const std::size_t from, const exit_t& x, renaming_t& names ) {
            exit_t out{ .m_from = from };

            out.m_condition = renamed( x.m_condition, names );
            out.m_result    = renamed( x.m_result, names );

            for ( const auto e : x.m_memory )
                out.m_memory.push_back( renamed( e, names ) );

            m_out.m_exits.push_back( std::move( out ) );
            m_exit_of.push_back( m_alternative );
        }

        void c_unifier::add( const path_alt_t& alt, const machine_model_t& machine ) {
            ++m_alternative;

            // of each cut point of the machine: which one it is here, and which parts its state has
            std::vector< std::size_t >                cuts{ };
            std::vector< std::vector< std::size_t > > parts{ };
            renaming_t                                names{ };

            for ( const auto& cut : machine.m_cuts ) {
                cuts.push_back( cut_at( cut.m_position, cut.m_rsp ) );
                parts.emplace_back( );

                for ( const auto& s : cut.m_vars )
                    parts.back( ).push_back( part_of( cuts.back( ), s, names ) );
            }

            const auto add_transition{ [ & ](
                                           const std::size_t from, const std::size_t to, const symbolic::id_t condition,
                                           const auto& value_of ) {
                const auto&  vars{ machine.m_cuts[ to ].m_vars };
                transition_t t{ .m_from = from, .m_to = cuts[ to ], .m_condition = condition, .m_observed = 1 };

                t.m_next.assign( m_out.m_cuts[ cuts[ to ] ].m_vars.size( ), k_none );

                for ( std::size_t v{ }; v < vars.size( ); ++v ) {
                    const auto value{ vars[ v ].m_constant ? m_arena.constant( vars[ v ].m_value, vars[ v ].m_size )
                                                           : value_of( v ) };

                    if ( !model::is_undefined_initial( m_arena, value ) )
                        t.m_next[ parts[ to ][ v ] ] = value;
                }

                m_out.m_transitions.push_back( std::move( t ) );
                m_transition_of.push_back( m_alternative );
            } };

            add_transition(
                k_entry, machine.m_entry,
                renamed( symbolic::both( m_arena, alt.m_path, machine.m_entry_path ), m_inputs ),
                [ & ]( const std::size_t v ) {
                    return renamed( machine.m_cuts[ machine.m_entry ].m_vars[ v ].m_initial, m_inputs );
                } );

            for ( const auto& t : machine.m_transitions )
                add_transition(
                    cuts[ t.m_from ], t.m_to, renamed( t.m_condition, names ),
                    [ & ]( const std::size_t v ) { return renamed( t.m_next[ v ], names ); } );

            for ( const auto& x : machine.m_exits )
                add_exit( cuts[ x.m_from ], x, names );
        }

        machine_model_t c_unifier::finish( ) {
            m_out.m_entry      = k_entry;
            m_out.m_entry_path = m_arena.constant( 1, 1 );

            // later alternatives may have added parts
            for ( auto& t : m_out.m_transitions )
                t.m_next.resize( m_out.m_cuts[ t.m_to ].m_vars.size( ), k_none );

            mark_live( m_arena, m_out );

            add_guards( );
            join_alike( );

            for ( std::size_t c{ }; c < m_out.m_cuts.size( ); ++c )
                make_exclusive( c );

            mark_live( m_arena, m_out );

            return std::move( m_out );
        }

        void c_unifier::add_guards( ) {
            /// by alternative and cut point
            std::map< std::pair< std::size_t, std::size_t >, symbolic::id_t > guards{ };

            for ( std::size_t c{ }; c < m_cuts.size( ); ++c )
                for ( const auto& [ s, known ] : std::views::zip( m_out.m_cuts[ c ].m_vars, m_cuts[ c ].m_known ) ) {
                    const auto differs{
                        [ & ]( const known_t& k ) { return k.m_constant != known.front( ).m_constant; } };

                    if ( !s.m_live || std::ranges::none_of( known, differs ) )
                        continue;

                    for ( const auto& [ alternative, constant ] : known ) {
                        if ( !constant )
                            continue;

                        const auto value{ m_arena.constant( *constant, s.m_size ) };
                        const auto is_it{
                            m_arena.compare( symbolic::e_kind::cmp_eq, m_arena.symbol( s.m_name, s.m_size ), value ) };

                        if ( const auto [ guard, is_first ]{ guards.try_emplace( { alternative, c }, is_it ) };
                             !is_first && guard->second != is_it )
                            guard->second = symbolic::both( m_arena, guard->second, is_it );
                    }
                }

            const auto limit{
                [ & ]( const std::size_t alternative, const std::size_t from, symbolic::id_t& condition ) {
                    if ( const auto guard{ guards.find( { alternative, from } ) }; guard != guards.end( ) )
                        condition = symbolic::both( m_arena, condition, guard->second );
                } };

            for ( const auto [ t, alternative ] : std::views::zip( m_out.m_transitions, m_transition_of ) )
                limit( alternative, t.m_from, t.m_condition );

            for ( const auto [ x, alternative ] : std::views::zip( m_out.m_exits, m_exit_of ) )
                limit( alternative, x.m_from, x.m_condition );
        }

        void c_unifier::join_alike( ) {
            const auto join{ [ this ]( auto& all, const auto& are_alike ) {
                std::remove_cvref_t< decltype( all ) > out{ };

                for ( auto& one : all ) {
                    const auto same{
                        std::ranges::find_if( out, [ & ]( const auto& other ) { return are_alike( one, other ); } ) };

                    if ( same == out.end( ) )
                        out.push_back( std::move( one ) );
                    else if ( same->m_condition != one.m_condition )
                        same->m_condition = symbolic::either( m_arena, same->m_condition, one.m_condition );
                }

                all = std::move( out );
            } };

            join( m_out.m_transitions, []( const transition_t& a, const transition_t& b ) {
                return a.m_from == b.m_from && a.m_to == b.m_to && a.m_next == b.m_next;
            } );
            join( m_out.m_exits, []( const exit_t& a, const exit_t& b ) {
                return a.m_from == b.m_from && a.m_result == b.m_result && a.m_memory == b.m_memory;
            } );
        }

        void c_unifier::make_exclusive( const std::size_t c ) {
            c_conditions          conditions{ m_arena, m_out.m_cuts[ c ] };
            std::vector< exit_t > exits{ };

            for ( auto& x : m_out.m_exits ) {
                if ( x.m_from != c ) {
                    exits.push_back( std::move( x ) );
                    continue;
                }

                for ( const auto& earlier : exits )
                    if ( earlier.m_from == c
                         && !conditions.never( conditions.both( earlier.m_condition, x.m_condition ) ) )
                        x.m_condition = conditions.without( x.m_condition, earlier.m_condition );

                if ( !conditions.never( x.m_condition ) )
                    exits.push_back( std::move( x ) );
            }

            m_out.m_exits = std::move( exits );

            std::vector< transition_t > others{ };
            std::vector< transition_t > from_here{ };

            for ( auto& t : m_out.m_transitions )
                if ( t.m_from == c )
                    add_exclusive( conditions, from_here, std::move( t ) );
                else
                    others.push_back( std::move( t ) );

            others.append_range( std::move( from_here ) );
            m_out.m_transitions = std::move( others );
        }

        void c_unifier::add_exclusive(
            c_conditions& conditions, std::vector< transition_t >& out, transition_t t ) const {
            for ( const auto& x : m_out.m_exits )
                if ( x.m_from == t.m_from && !conditions.never( conditions.both( t.m_condition, x.m_condition ) ) )
                    t.m_condition = conditions.without( t.m_condition, x.m_condition );

            std::vector< transition_t > split{ };

            for ( auto& earlier : out ) {
                const auto shared{ conditions.both( earlier.m_condition, t.m_condition ) };

                if ( conditions.never( shared ) )
                    continue;

                const auto rest_of_t{ [ & ] { return conditions.without( t.m_condition, earlier.m_condition ); } };

                if ( earlier.m_to != t.m_to || !knows_more( t, earlier ) ) {
                    t.m_condition = rest_of_t( );
                    continue;
                }

                // where both hold, each may know a part that the other one does not
                auto       fuller{ earlier };
                const auto rest{ conditions.without( earlier.m_condition, t.m_condition ) };

                for ( const auto [ value, other ] : std::views::zip( fuller.m_next, t.m_next ) )
                    if ( value == k_none )
                        value = other;

                if ( !conditions.never( rest ) ) {
                    split.push_back( earlier );
                    split.back( ).m_condition = rest;
                    fuller.m_condition        = shared;
                }

                t.m_condition = rest_of_t( );

                earlier = std::move( fuller );
            }

            out.append_range( std::move( split ) );

            if ( !conditions.never( t.m_condition ) )
                out.push_back( std::move( t ) );
        }

        bool c_unifier::knows_more( const transition_t& t, const transition_t& other ) const {
            return std::ranges::any_of(
                std::views::zip( m_out.m_cuts[ t.m_to ].m_vars, t.m_next, other.m_next ), []( const auto& part ) {
                    const auto& [ s, value, known ]{ part };

                    return s.m_live && known == k_none && value != k_none;
                } );
        }

    } // namespace

    std::optional< machine_model_t > unify_alternatives(
        symbolic::c_arena& arena, const model::function_model_t& fm, const symbolic::symbols_t& inputs ) {
        if ( fm.m_loops.size( ) + fm.m_machines.size( ) < 2 )
            return std::nullopt;

        // the fewer cut points, the earlier: such an alternative has gone through an inner loop in one piece and knows
        // all of it. the others know only what their runs did inside of it
        std::vector< const path_alt_t* > order{ };

        order.reserve( fm.m_alts.size( ) );

        for ( const auto& alt : fm.m_alts )
            order.push_back( &alt );

        std::ranges::stable_sort( order, { }, [ & ]( const path_alt_t* const alt ) {
            return alt->m_machine ? fm.m_machines[ *alt->m_machine ].m_cuts.size( ) : 0;
        } );

        c_unifier unifier{ arena, inputs, fm.m_outputs };

        for ( const auto* const alt : order )
            if ( alt->m_loop )
                unifier.add( *alt, as_machine( fm.m_loops[ *alt->m_loop ] ) );
            else if ( alt->m_machine )
                unifier.add( *alt, fm.m_machines[ *alt->m_machine ] );
            else
                unifier.add( *alt );

        return unifier.finish( );
    }

} // namespace devmp::devirt::recovery
