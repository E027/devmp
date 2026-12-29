#include "simplify.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <format>
#include <optional>
#include <ranges>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "devirt/recovery/loops/equal_exits.hpp"
#include "devirt/recovery/loops/liveness.hpp"
#include "diagnostics/profile.hpp"
#include "symbolic/llvm/expressions.hpp"
#include "symbolic/solver/cases.hpp"
#include "symbolic/solver/conditions.hpp"
#include "symbolic/solver/replacement.hpp"
#include "symbolic/solver/synthesis.hpp"

namespace devmp::devirt::recovery {

    using model::function_model_t;
    using model::loop_model_t;
    using model::machine_model_t;
    using model::state_var_t;
    using symbolic::k_none;
    using symbolic::symbols_t;

    namespace {

        /// @brief where the expressions of a model are, to replace them there
        class c_places {
        public:
            void add( symbolic::id_t& e ) {
                if ( e != k_none )
                    m_places.push_back( &e );
            }

            void add( std::vector< symbolic::id_t >& ids ) {
                for ( auto& e : ids )
                    add( e );
            }

            void add( model::path_alt_t& alt ) {
                add( alt.m_result );
                add( alt.m_path );
                add( alt.m_memory );
            }

            /// @brief how a loop begins, over the inputs of the function
            void add_start( loop_model_t& loop ) {
                add( loop.m_entry_path );
                add_initial( loop.m_vars );
            }

            void add_start( machine_model_t& m ) {
                add( m.m_entry_path );

                for ( auto& cut : m.m_cuts )
                    add_initial( cut.m_vars );
            }

            /// @brief what it does, over its state
            void add_rounds( loop_model_t& loop, const bool conditions ) {
                for ( auto& p : loop.m_paths ) {
                    if ( conditions )
                        add( p.m_continue );

                    add( p.m_next );
                }

                for ( auto& x : loop.m_exits ) {
                    if ( conditions )
                        add( x.m_condition );

                    add( x.m_result );
                    add( x.m_memory );
                }
            }

            void add_rounds( machine_model_t& m ) {
                for ( auto& t : m.m_transitions ) {
                    add( t.m_condition );
                    add( t.m_next );
                }

                for ( auto& x : m.m_exits ) {
                    add( x.m_condition );
                    add( x.m_result );
                    add( x.m_memory );
                }
            }

            /// @brief the expressions without repetitions, in the order they were added
            [[nodiscard]] std::vector< symbolic::id_t > expressions( ) const {
                std::vector< symbolic::id_t >        out{ };
                std::unordered_set< symbolic::id_t > seen{ };

                for ( const auto* const e : m_places )
                    if ( seen.insert( *e ).second )
                        out.push_back( *e );

                return out;
            }

            template < typename By >
            void replace( const By& by ) const {
                for ( auto* const e : m_places )
                    *e = by( *e );
            }

        private:
            void add_initial( std::vector< state_var_t >& vars ) {
                for ( auto& s : vars )
                    add( s.m_initial );
            }

            std::vector< symbolic::id_t* > m_places{ };
        };

        /// @brief why an expression of llvm does not take the place of the one it was made from
        enum class e_rejection : std::uint8_t {
            not_read, ///< llvm wrote something that has no expression here
            not_smaller,
            differs,  ///< on the values that were tried
            unproven, ///< it does not, but that proves nothing
            count_
        };

        [[nodiscard]] std::optional< e_rejection > rejection(
            const symbolic::c_arena& arena, const symbolic::id_t e, const std::optional< symbolic::id_t >& by ) {
            if ( !by )
                return e_rejection::not_read;

            if ( size_of( arena, *by ) >= size_of( arena, e ) )
                return e_rejection::not_smaller;

            switch ( symbolic::solver::equality( arena, e, *by ) ) {
                using enum symbolic::solver::e_equality;

                case proven:  return std::nullopt;
                case sampled: return e_rejection::unproven;
                case refuted: break;
            }

            return e_rejection::differs;
        }

        /// @brief shortens expressions with a budget for the whole function, or one with many loops would take minutes.
        ///        what is left long is right all the same
        class c_shortener {
        public:
            c_shortener( symbolic::c_arena& arena, diagnostics::c_journal& log ) : m_arena{ arena }, m_log{ log } {}

            /// @param symbols all that occur there
            void shorten( const c_places& places, symbols_t symbols ) {
                using symbolic::solver::c_synthesizer;

                const auto    left{ k_function_work - std::min( m_spent, k_function_work ) };
                c_synthesizer synthesizer{ m_arena, std::move( symbols ),
                                           std::min( left, c_synthesizer::k_usual_work ) };

                places.replace( [ & ]( const symbolic::id_t e ) { return synthesizer.simplify( e ); } );

                m_rewrites += synthesizer.rewrites( );
                m_proofs += synthesizer.proofs( );
                m_spent += synthesizer.work( );

                if ( synthesizer.out_of_work( ) )
                    m_log.warning( "synthesis: the budget is spent, the other expressions stay as they are" );
            }

            [[nodiscard]] std::size_t rewrites( ) const noexcept { return m_rewrites; }

            [[nodiscard]] std::size_t proofs( ) const noexcept { return m_proofs; }

        private:
            static constexpr std::uint64_t k_function_work{ 96'000'000 };

            symbolic::c_arena&      m_arena;
            diagnostics::c_journal& m_log;
            std::uint64_t           m_spent{ };
            std::size_t             m_rewrites{ };
            std::size_t             m_proofs{ };
        };

        void add_symbols( symbols_t& symbols, const std::vector< state_var_t >& vars ) {
            for ( const auto& s : vars )
                if ( !std::ranges::contains( symbols, s.m_name, &symbolic::symbol_t::m_name ) )
                    symbols.emplace_back( s.m_name, s.m_size );
        }

        [[nodiscard]] symbols_t live_symbols( const std::vector< state_var_t >& vars ) {
            symbols_t out{ };

            for ( const auto& s : vars )
                if ( s.m_live )
                    out.emplace_back( s.m_name, s.m_size );

            return out;
        }

    } // namespace

    c_readable::c_readable( symbolic::c_arena& arena, symbolic::symbols_t symbols, std::uint64_t& work )
        : m_arena{ arena },
          m_symbols{ std::move( symbols ) },
          m_work{ work } {}

    symbolic::id_t c_readable::of( const symbolic::id_t c ) {
        auto parts{ symbolic::conjuncts( m_arena, c ) };

        for ( auto& e : parts )
            e = part_of( e );

        return symbolic::conjunction( m_arena, parts );
    }

    symbolic::id_t c_readable::part_of( const symbolic::id_t e ) {
        constexpr std::uint64_t k_max_work{ 50'000'000 };

        if ( const auto done{ m_done.find( e ) }; done != m_done.end( ) )
            return done->second;

        if ( m_work > k_max_work )
            return e;

        const auto readable{ symbolic::solver::readable_condition( m_arena, m_symbols, e, m_work ) };
        const auto out{ size_of( m_arena, readable ) <= size_of( m_arena, e ) ? readable : e };

        m_done.emplace( e, out );

        return out;
    }

    void make_readable( symbolic::c_arena& arena, function_model_t& fm, std::uint64_t& work ) {
        for ( auto& loop : fm.m_loops ) {
            c_readable readable{ arena, live_symbols( loop.m_vars ), work };

            for ( auto& p : loop.m_paths )
                p.m_continue = readable.of( p.m_continue );

            for ( auto& x : loop.m_exits )
                x.m_condition = readable.of( x.m_condition );

            mark_live( arena, loop );
            join_equal_exits( arena, loop );
        }

        for ( auto& m : fm.m_machines ) {
            std::vector< c_readable > readable{ };

            readable.reserve( m.m_cuts.size( ) );

            for ( const auto& cut : m.m_cuts )
                readable.emplace_back( arena, live_symbols( cut.m_vars ), work );

            for ( auto& t : m.m_transitions )
                t.m_condition = readable[ t.m_from ].of( t.m_condition );

            for ( auto& x : m.m_exits )
                x.m_condition = readable[ x.m_from ].of( x.m_condition );

            mark_live( arena, m );
            join_equal_exits( arena, m );
        }
    }

    void split_by_cases( symbolic::c_arena& arena, function_model_t& fm, diagnostics::c_journal& log ) {
        for ( auto& alt : fm.m_alts ) {
            if ( !alt.is_straight( ) )
                continue;

            const auto before{ size_of( arena, alt.m_result ) };

            alt.m_result = symbolic::solver::by_cases( arena, alt.m_result, alt.m_path );

            for ( auto& e : alt.m_memory )
                if ( e != k_none )
                    e = symbolic::solver::by_cases( arena, e, alt.m_path );

            if ( const auto after{ size_of( arena, alt.m_result ) }; after != before )
                log.debug( "the result by the cases of its index: {} -> {} nodes", before, after );
        }
    }

    std::string optimize( symbolic::c_arena& arena, function_model_t& fm, const bool loop_conditions ) {
        constexpr std::size_t k_min_nodes{ 8 }; // there is nothing to gain in smaller ones

        const auto t0{ std::chrono::steady_clock::now( ) };
        c_places   places{ };

        for ( auto& alt : fm.m_alts )
            places.add( alt );

        for ( auto& loop : fm.m_loops ) {
            places.add_start( loop );
            places.add_rounds( loop, loop_conditions );
        }

        for ( auto& m : fm.m_machines ) {
            places.add_start( m );
            places.add_rounds( m );
        }

        auto roots{ places.expressions( ) };

        std::erase_if( roots, [ & ]( const symbolic::id_t e ) {
            return size_of( arena, e ) < k_min_nodes || arena.may_lack_value( e );
        } );

        if ( roots.empty( ) )
            return { };

        const auto candidates{ symbolic::llvm::optimize_expressions( arena, roots, "O2" ) };

        if ( !candidates )
            return std::format( "llvm: {}. the expressions stay as they are", candidates.error( ) );

        std::unordered_map< symbolic::id_t, symbolic::id_t >                 replaced{ };
        std::array< std::size_t, std::to_underlying( e_rejection::count_ ) > rejected{ };
        std::size_t                                                          before{ };
        std::size_t                                                          after{ };

        for ( const auto& [ e, by ] : std::views::zip( roots, *candidates ) ) {
            if ( const auto why{ rejection( arena, e, by ) } ) {
                ++rejected[ std::to_underlying( *why ) ];
                continue;
            }

            before += size_of( arena, e );
            after += size_of( arena, *by );
            replaced.emplace( e, *by );
        }

        places.replace( [ & ]( const symbolic::id_t e ) {
            const auto by{ replaced.find( e ) };

            return by != replaced.end( ) ? by->second : e;
        } );

        const auto [ not_read, not_smaller, differs, unproven ]{ rejected };

        return std::format(
            "llvm: {} of {} expression(s) replaced, {} -> {} nodes. of the others {} were not read back, {} are not "
            "smaller, {} differ on some values, {} are not proven to be equal ({:.0f} ms)",
            replaced.size( ), roots.size( ), before, after, not_read, not_smaller, differs, unproven,
            diagnostics::profile::ms_since( t0 ) );
    }

    void shorten(
        symbolic::c_arena& arena, function_model_t& fm, const symbols_t& inputs, diagnostics::c_journal& log ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::synthesis };
        const auto                          t0{ std::chrono::steady_clock::now( ) };

        c_shortener shortener{ arena, log };
        c_places    starts{ };

        for ( auto& alt : fm.m_alts )
            starts.add( alt );

        for ( auto& loop : fm.m_loops )
            starts.add_start( loop );

        for ( auto& m : fm.m_machines )
            starts.add_start( m );

        shortener.shorten( starts, inputs );

        for ( auto& loop : fm.m_loops ) {
            auto     symbols{ inputs };
            c_places rounds{ };

            add_symbols( symbols, loop.m_vars );

            rounds.add_rounds( loop, false );
            shortener.shorten( rounds, std::move( symbols ) );
        }

        for ( auto& m : fm.m_machines ) {
            auto     symbols{ inputs };
            c_places rounds{ };

            for ( const auto& cut : m.m_cuts )
                add_symbols( symbols, cut.m_vars );

            rounds.add_rounds( m );
            shortener.shorten( rounds, std::move( symbols ) );
        }

        log.debug(
            "synthesis: {} expression(s) replaced by shorter ones ({} proofs, {:.0f} ms)", shortener.rewrites( ),
            shortener.proofs( ), diagnostics::profile::ms_since( t0 ) );
    }

} // namespace devmp::devirt::recovery
