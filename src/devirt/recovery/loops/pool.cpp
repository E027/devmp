#include "pool.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

#include "diagnostics/profile.hpp"
#include "symbolic/solver/bit_blaster.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::loop_model_t;
        using model::loop_path_t;
        using model::state_var_t;

        using names_t = std::set< std::string, std::less<> >;

        /// @brief puts two models of a loop together, see merge_loops
        class c_loop_merge {
        public:
            /// @param live parts that count as live even if nothing seems to depend on them
            c_loop_merge( symbolic::c_arena& arena, const loop_model_t& into, const loop_model_t& from, names_t live )
                : m_arena{ arena },
                  m_into{ into },
                  m_from{ from },
                  m_live{ std::move( live ) } {}

            [[nodiscard]] std::expected< loop_model_t, std::string > run( );

            /// @brief whether one condition had two effects
            [[nodiscard]] bool clash( ) const noexcept { return m_clash; }

        private:
            /// @brief one of the two loops
            struct side_t {
                explicit side_t( const loop_model_t& loop ) : m_loop{ loop } {
                    for ( std::size_t v{ }; v < loop.m_vars.size( ); ++v )
                        m_index.emplace( loop.m_vars[ v ].m_name, v );
                }

                const loop_model_t&                                 m_loop;
                std::unordered_map< std::string_view, std::size_t > m_index{ }; ///< of its parts, by name

                /// constants that are not the same in the other loop. whatever this one has was found with their
                /// values, so it holds only for them
                symbolic::replacements_t      m_fixed{ };
                std::vector< symbolic::id_t > m_guard{ }; ///< the parts have these values

                std::unordered_map< symbolic::id_t, symbolic::id_t > m_with_fixed{ }; ///< memo of substitute
            };

            /// @brief finds what is live, and which constants differ
            [[nodiscard]] std::expected< void, std::string > match_parts( );

            void fix( side_t& side, const state_var_t& s );

            /// @brief @p mine, which belongs to @p side, without what the other loop does as well
            template < typename Way >
            [[nodiscard]] std::vector< Way > without_covered(
                side_t& side, std::vector< Way > mine, const side_t& other, const std::vector< Way >& theirs );

            /// @brief whether @p theirs is the same as @p mine if the parts have the values of @p side
            [[nodiscard]] bool covers(
                const side_t& other, const loop_path_t& theirs, side_t& side, const loop_path_t& mine );

            [[nodiscard]] bool covers(
                const side_t& other, const model::exit_t& theirs, side_t& side, const model::exit_t& mine );

            [[nodiscard]] bool same( side_t& side, symbolic::id_t theirs, symbolic::id_t mine );

            /// @brief what a part holds after @p path
            [[nodiscard]] symbolic::id_t next_of(
                const side_t& side, const loop_path_t& path, std::string_view name ) const;

            /// @brief @p condition, where the parts have the values of @p side
            [[nodiscard]] symbolic::id_t guarded( const side_t& side, symbolic::id_t condition ) const;

            /// @brief a path of @p side for the parts of m_out
            [[nodiscard]] loop_path_t in_layout( const side_t& side, loop_path_t path ) const;

            [[nodiscard]] std::expected< void, std::string > add_paths( const std::vector< loop_path_t >& paths );

            void add_exits( const std::vector< model::exit_t >& exits );

            symbolic::c_arena& m_arena;
            side_t             m_into;
            side_t             m_from;
            names_t            m_live;
            loop_model_t       m_out{ };
            bool               m_clash{ };

            std::optional< symbolic::solver::c_bit_blaster > m_blaster{ };
        };

        std::expected< loop_model_t, std::string > c_loop_merge::run( ) {
            if ( auto matched{ match_parts( ) }; !matched )
                return std::unexpected( std::move( matched.error( ) ) );

            m_out = m_into.m_loop;

            for ( auto& s : m_out.m_vars ) {
                s.m_constant = s.m_constant && !m_into.m_fixed.contains( s.m_name );
                s.m_live     = s.m_live || m_live.contains( s.m_name );
            }

            const auto paths{ without_covered( m_into, m_into.m_loop.m_paths, m_from, m_from.m_loop.m_paths ) };

            m_out.m_paths.clear( );

            for ( const auto& p : paths )
                m_out.m_paths.push_back( in_layout( m_into, p ) );

            const auto exits{ without_covered( m_into, m_into.m_loop.m_exits, m_from, m_from.m_loop.m_exits ) };

            m_out.m_exits = exits;

            for ( auto& x : m_out.m_exits )
                x.m_condition = guarded( m_into, x.m_condition );

            if ( auto added{ add_paths( without_covered( m_from, m_from.m_loop.m_paths, m_into, paths ) ) }; !added )
                return std::unexpected( std::move( added.error( ) ) );

            add_exits( without_covered( m_from, m_from.m_loop.m_exits, m_into, exits ) );

            return std::move( m_out );
        }

        std::expected< void, std::string > c_loop_merge::match_parts( ) {
            for ( const auto* const side : { &m_into, &m_from } )
                for ( const auto& s : side->m_loop.m_vars )
                    if ( s.m_live )
                        m_live.insert( s.m_name );

            for ( const auto& name : m_live ) {
                const auto in_into{ m_into.m_index.find( name ) };
                const auto in_from{ m_from.m_index.find( name ) };

                // two runs do not touch the same memory. that matters only if something depends on it
                if ( in_into == m_into.m_index.end( ) || in_from == m_from.m_index.end( ) )
                    return std::unexpected( std::format( "only one of them has {}", name ) );

                const auto& a{ m_into.m_loop.m_vars[ in_into->second ] };
                const auto& b{ m_from.m_loop.m_vars[ in_from->second ] };

                if ( a.m_size != b.m_size )
                    return std::unexpected( std::format( "{} is {} and {} bytes long", name, a.m_size, b.m_size ) );

                if ( a.m_constant == b.m_constant && ( !a.m_constant || a.m_value == b.m_value ) )
                    continue;

                if ( a.m_constant )
                    fix( m_into, a );

                if ( b.m_constant )
                    fix( m_from, b );
            }

            return { };
        }

        void c_loop_merge::fix( side_t& side, const state_var_t& s ) {
            const auto symbol{ m_arena.symbol( s.m_name, s.m_size ) };
            const auto value{ m_arena.constant( s.m_value, s.m_size ) };

            side.m_fixed.emplace( s.m_name, value );
            side.m_guard.push_back( m_arena.compare( symbolic::e_kind::cmp_eq, symbol, value ) );
        }

        template < typename Way >
        std::vector< Way > c_loop_merge::without_covered(
            side_t& side, std::vector< Way > mine, const side_t& other, const std::vector< Way >& theirs ) {
            // what holds only for one value is not needed if the other loop does the same for every value. without
            // fixed values, add_paths and add_exits find what is the same
            if ( !side.m_fixed.empty( ) )
                std::erase_if( mine, [ & ]( const Way& m ) {
                    return std::ranges::any_of( theirs, [ & ]( const Way& t ) { return covers( other, t, side, m ); } );
                } );

            return mine;
        }

        bool c_loop_merge::covers(
            const side_t& other, const loop_path_t& theirs, side_t& side, const loop_path_t& mine ) {
            return same( side, theirs.m_continue, mine.m_continue )
                && std::ranges::all_of( m_live, [ & ]( const std::string& name ) {
                       const auto after_mine{ next_of( side, mine, name ) };

                       return same( side, next_of( other, theirs, name ), after_mine );
                   } );
        }

        bool c_loop_merge::covers(
            const side_t&, const model::exit_t& theirs, side_t& side, const model::exit_t& mine ) {
            return theirs.m_memory.size( ) == mine.m_memory.size( )
                && same( side, theirs.m_condition, mine.m_condition )
                && same( side, theirs.m_result, mine.m_result )
                && std::ranges::equal( theirs.m_memory, mine.m_memory, [ & ]( const auto t, const auto m ) {
                       return same( side, t, m );
                   } );
        }

        bool c_loop_merge::same( side_t& side, const symbolic::id_t theirs, const symbolic::id_t mine ) {
            const auto fixed{ m_arena.substitute( theirs, side.m_fixed, side.m_with_fixed ) };

            if ( fixed == mine )
                return true;

            if ( fixed == symbolic::k_none
                 || mine == symbolic::k_none
                 || m_arena.at( fixed ).m_width != m_arena.at( mine ).m_width )
                return false;

            if ( !m_blaster ) {
                symbolic::symbols_t symbols{ };

                for ( const auto& s : m_into.m_loop.m_vars )
                    symbols.emplace_back( s.m_name, s.m_size );

                for ( const auto& s : m_from.m_loop.m_vars )
                    if ( !m_into.m_index.contains( s.m_name ) )
                        symbols.emplace_back( s.m_name, s.m_size );

                m_blaster.emplace( m_arena, std::move( symbols ) );
            }

            return m_blaster->equivalent( fixed, mine ).value_or( false );
        }

        symbolic::id_t c_loop_merge::next_of(
            const side_t& side, const loop_path_t& path, const std::string_view name ) const {
            const auto  v{ side.m_index.at( name ) };
            const auto& s{ side.m_loop.m_vars[ v ] };

            // not m_initial: that is what the constant is for one run, over its inputs
            return s.m_constant ? m_arena.constant( s.m_value, s.m_size ) : path.m_next[ v ];
        }

        symbolic::id_t c_loop_merge::guarded( const side_t& side, const symbolic::id_t condition ) const {
            if ( side.m_guard.empty( ) )
                return condition;

            std::vector< symbolic::id_t > all{ condition };

            all.append_range( side.m_guard );

            return symbolic::conjunction( m_arena, all );
        }

        loop_path_t c_loop_merge::in_layout( const side_t& side, loop_path_t path ) const {
            std::vector< symbolic::id_t > next{ };

            for ( const auto& s : m_out.m_vars ) {
                const auto v{ side.m_index.find( s.m_name ) };

                if ( v == side.m_index.end( ) )
                    next.push_back( symbolic::k_none );
                else if ( s.m_constant )
                    next.push_back( path.m_next[ v->second ] );
                else
                    next.push_back( next_of( side, path, s.m_name ) );
            }

            path.m_next     = std::move( next );
            path.m_continue = guarded( side, path.m_continue );

            return path;
        }

        std::expected< void, std::string > c_loop_merge::add_paths( const std::vector< loop_path_t >& paths ) {
            const auto same_effect{ [ this ]( const loop_path_t& a, const loop_path_t& b ) {
                return std::ranges::all_of( m_live, [ & ]( const std::string& name ) {
                    const auto v{ m_into.m_index.at( name ) };

                    return a.m_next[ v ] == b.m_next[ v ];
                } );
            } };

            std::vector< loop_path_t > added{ };

            for ( const auto& p : paths ) {
                auto       path{ in_layout( m_from, p ) };
                const auto known{ std::ranges::find( m_out.m_paths, path.m_continue, &loop_path_t::m_continue ) };

                if ( known == m_out.m_paths.end( ) ) {
                    added.push_back( std::move( path ) );
                    continue;
                }

                if ( !same_effect( *known, path ) ) {
                    m_clash = true;
                    return std::unexpected( "the same condition leads to different states" );
                }

                // not the sum: a round that is seen once in each of two runs does not repeat
                known->m_observed = std::max( known->m_observed, path.m_observed );
            }

            m_out.m_paths.append_range( std::move( added ) );

            return { };
        }

        void c_loop_merge::add_exits( const std::vector< model::exit_t >& exits ) {
            for ( auto x : exits ) {
                x.m_condition = guarded( m_from, x.m_condition );

                if ( std::ranges::contains( m_out.m_exits, x ) )
                    continue;

                m_clash = m_clash || std::ranges::contains( m_out.m_exits, x.m_condition, &model::exit_t::m_condition );

                m_out.m_exits.push_back( std::move( x ) );
            }
        }

        /// @brief the parts that are a constant in both, but not the same one
        [[nodiscard]] names_t different_constants( const loop_model_t& a, const loop_model_t& b ) {
            names_t out{ };

            for ( const auto& x : a.m_vars )
                for ( const auto& y : b.m_vars )
                    if ( x.m_name == y.m_name
                         && x.m_size == y.m_size
                         && x.m_constant
                         && y.m_constant
                         && x.m_value != y.m_value )
                        out.insert( x.m_name );

            return out;
        }

        /// @brief whether @p other has nothing that @p loop does not have, however the two are entered
        [[nodiscard]] bool adds_nothing(
            symbolic::c_arena& arena, const loop_model_t& loop, const loop_model_t& other ) {
            auto both{ loop };

            return merge_loops( arena, both, other )
                && both.m_paths.size( ) == loop.m_paths.size( )
                && both.m_exits.size( ) == loop.m_exits.size( )
                && std::ranges::equal(
                       both.m_vars, loop.m_vars, { }, &state_var_t::m_constant, &state_var_t::m_constant );
        }

        /// @brief lets @p loop be entered where @p other is, too. its state then begins as it does there
        void enter_as_well( symbolic::c_arena& arena, loop_model_t& loop, const loop_model_t& other ) {
            const auto here{ arena.extract( loop.m_entry_path, 1 ) };

            for ( auto& s : loop.m_vars ) {
                const auto v{ other.index_of( s.m_name ) };

                if ( s.m_constant || !v || other.m_vars[ *v ].m_initial == s.m_initial )
                    continue;

                s.m_initial = arena.select( here, s.m_initial, other.m_vars[ *v ].m_initial );
            }

            loop.m_entry_path = symbolic::either( arena, here, other.m_entry_path );
        }

        void drop_unused_loops( model::function_model_t& fm ) {
            std::vector< std::optional< std::size_t > > number( fm.m_loops.size( ) );
            std::vector< loop_model_t >                 kept{ };

            for ( auto& alt : fm.m_alts ) {
                if ( !alt.m_loop )
                    continue;

                auto& to{ number[ *alt.m_loop ] };

                if ( !to ) {
                    to = kept.size( );

                    kept.push_back( std::move( fm.m_loops[ *alt.m_loop ] ) );
                }

                alt.m_loop = to;
            }

            fm.m_loops = std::move( kept );
        }

    } // namespace

    std::expected< void, std::string > merge_loops(
        symbolic::c_arena& arena, loop_model_t& into, const loop_model_t& from ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::pool_paths };

        if ( into.m_position != from.m_position )
            return std::unexpected( "they are not the same loop" );

        c_loop_merge merge{ arena, into, from, { } };
        auto         out{ merge.run( ) };

        // each has folded its own value of a constant into its expressions. so there is something that depends on it,
        // although its name is nowhere
        if ( merge.clash( ) )
            if ( auto apart{ different_constants( into, from ) }; !apart.empty( ) ) {
                c_loop_merge again{ arena, into, from, std::move( apart ) };

                if ( auto better{ again.run( ) }; better && !again.clash( ) )
                    out = std::move( better );
            }

        if ( !out )
            return std::unexpected( std::move( out.error( ) ) );

        into = std::move( *out );

        return { };
    }

    std::size_t pool_last_loop( symbolic::c_arena& arena, model::function_model_t& fm, diagnostics::c_journal& log ) {
        auto&                        last{ fm.m_loops.back( ) };
        auto                         pooled{ last };
        std::vector< loop_model_t* > group{ &last };

        for ( auto& loop : fm.m_loops | std::views::take( fm.m_loops.size( ) - 1 ) ) {
            if ( loop.m_position != last.m_position )
                continue;

            if ( const auto merged{ merge_loops( arena, pooled, loop ) } )
                group.push_back( &loop );
            else
                log.debug( "  not pooled with an earlier model of the same loop: {}", merged.error( ) );
        }

        if ( group.size( ) == 1 )
            return 1;

        for ( auto* const loop : group )
            std::ignore = merge_loops( arena, *loop, pooled );

        return group.size( );
    }

    std::size_t join_loop_alternatives( symbolic::c_arena& arena, model::function_model_t& fm ) {
        const auto before{ fm.m_alts.size( ) };

        for ( std::size_t i{ }; i < fm.m_alts.size( ); ++i )
            for ( auto j{ i + 1 }; j < fm.m_alts.size( ); ) {
                auto&       alt{ fm.m_alts[ i ] };
                const auto& other{ fm.m_alts[ j ] };

                if ( !alt.m_loop
                     || !other.m_loop
                     || alt.m_loop == other.m_loop
                     || !adds_nothing( arena, fm.m_loops[ *alt.m_loop ], fm.m_loops[ *other.m_loop ] ) ) {
                    ++j;
                    continue;
                }

                enter_as_well( arena, fm.m_loops[ *alt.m_loop ], fm.m_loops[ *other.m_loop ] );

                alt.m_path = symbolic::either( arena, alt.m_path, other.m_path );

                fm.m_alts.erase( fm.m_alts.begin( ) + static_cast< std::ptrdiff_t >( j ) );
            }

        drop_unused_loops( fm );

        return before - fm.m_alts.size( );
    }

} // namespace devmp::devirt::recovery
