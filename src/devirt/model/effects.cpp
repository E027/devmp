#include "effects.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "symbolic/expr/demanded.hpp"
#include "symbolic/expr/known_bits.hpp"
#include "symbolic/expr/wholes.hpp"

namespace devmp::devirt::model {

    namespace {

        [[nodiscard]] std::string text( const symbolic::c_arena& arena, const symbolic::id_t e ) {
            constexpr std::size_t k_longest{ 100 };

            return e != symbolic::k_none ? arena.print( e, k_longest ) : "nothing";
        }

        constexpr std::string_view k_lost{ "lost" };

        [[nodiscard]] std::string text( const symbolic::c_arena& arena, const effect_t& e ) {
            switch ( e.m_kind ) {
                case effect_t::e_kind::load: return std::format( "a read of [{}]", text( arena, e.m_address ) );
                case effect_t::e_kind::store:
                    return std::format( "[{}] = {}", text( arena, e.m_address ), text( arena, e.m_value ) );
                case effect_t::e_kind::compute: return "an instruction";
                case effect_t::e_kind::reserve:
                    return std::format( "{} byte(s) taken from the stack", text( arena, e.m_address ) );
                case effect_t::e_kind::arrive: return "a loop";
                case effect_t::e_kind::leave:  return "the end of a handler";
                case effect_t::e_kind::raise:  return "an exception";
                case effect_t::e_kind::call:   break;
            }

            auto out{ "a call of " + e.m_import + " with" };

            for ( const auto a : e.m_arguments )
                out += ' ' + text( arena, a );

            return out;
        }

        using node_t = c_effect_tree::node_t;

        [[nodiscard]] std::string text( const symbolic::c_arena& arena, const node_t& n ) {
            switch ( n.m_kind ) {
                case node_t::e_kind::decision: return "a decision on " + text( arena, n.m_condition );
                case node_t::e_kind::effect:   return text( arena, n.m_effect );
                case node_t::e_kind::jump:     return std::format( "loop {}", n.m_head );
                case node_t::e_kind::end:      break;
            }

            return "the end";
        }

        /// @brief what two runs bring to a loop as one part, @p a or @p b. a lost value wins, and there is none if they
        ///        differ
        [[nodiscard]] std::optional< symbolic::id_t > either(
            const symbolic::c_arena& arena, const symbolic::id_t a, const symbolic::id_t b ) {
            const auto lost{ [ & ]( const symbolic::id_t e ) {
                return e != symbolic::k_none && is_lost( arena.at( e ).m_symbol );
            } };

            if ( a == b || lost( a ) )
                return a;

            return lost( b ) ? std::optional{ b } : std::nullopt;
        }

        /// @brief all but the state of a jump
        void for_each_expression( node_t& n, const std::function< void( symbolic::id_t& ) >& f ) {
            for ( auto* const e : { &n.m_condition, &n.m_rax, &n.m_second, &n.m_effect.m_address, &n.m_effect.m_value,
                                    &n.m_effect.m_target } )
                if ( *e != symbolic::k_none )
                    f( *e );

            for ( auto& half : n.m_xmm0 )
                if ( half != symbolic::k_none )
                    f( half );

            for ( auto& a : n.m_effect.m_arguments )
                if ( a != symbolic::k_none )
                    f( a );

            for ( auto& x : n.m_effect.m_xmms )
                if ( x != symbolic::k_none )
                    f( x );

            for ( auto& r : n.m_effect.m_reads )
                for ( auto& half : r.m_value )
                    if ( half != symbolic::k_none )
                        f( half );
        }

        /// @brief a part of the state, with the root of the tree it belongs to
        using part_t = std::pair< c_effect_tree::index_t, std::size_t >;

        /// @brief which bits of each part some expression depends on
        class c_used_bits {
        public:
            explicit c_used_bits( const symbolic::c_arena& arena ) : m_arena{ arena }, m_known{ arena, k_max_known } {}

            /// @brief marks @p bits of @p e as used in the tree with root @p root
            void use( const c_effect_tree::index_t root, const symbolic::id_t e, const std::uint64_t bits ) {
                std::vector< std::pair< symbolic::id_t, std::uint64_t > > look{ { e, bits } };

                while ( !look.empty( ) ) {
                    const auto [ x, of_it ]{ look.back( ) };
                    const auto& n{ m_arena.at( x ) };

                    look.pop_back( );

                    auto&      had{ m_seen[ ( std::uint64_t{ root } << 32U ) | x ] };
                    const auto more{ of_it & symbolic::width_mask( n.m_width ) & ~had };

                    if ( more == 0 )
                        continue;

                    had |= more;

                    if ( n.m_kind == symbolic::e_kind::symbol )
                        use_symbol( root, n.m_symbol, more );
                    else if ( !symbolic::is_leaf( n.m_kind ) )
                        for ( const auto& [ operand, asked ] : std::views::zip(
                                  symbolic::operands( n ), symbolic::bits_of_operands( m_arena, m_known, n, more ) ) )
                            if ( operand != symbolic::k_none )
                                look.emplace_back( operand, asked );
                }
            }

            /// @brief a part with bits that have been marked since the last time
            [[nodiscard]] std::optional< std::pair< part_t, std::uint64_t > > next( ) {
                if ( m_new.empty( ) )
                    return std::nullopt;

                const auto out{ *m_new.begin( ) };

                m_new.erase( m_new.begin( ) );

                return out;
            }

            [[nodiscard]] std::uint64_t of( const part_t& part ) const {
                const auto at{ m_used.find( part ) };

                return at != m_used.end( ) ? at->second : 0;
            }

        private:
            static constexpr std::size_t k_max_known{ 20'000 }; ///< nodes looked at for the known bits of one

            void use_symbol(
                const c_effect_tree::index_t root, const std::string_view name, const std::uint64_t bits ) {
                const auto part{ state_part( name ) };

                if ( !part )
                    return;

                auto&      had{ m_used[ { root, *part } ] };
                const auto more{ bits & ~had };

                had |= more;

                if ( more != 0 )
                    m_new[ { root, *part } ] |= more;
            }

            const symbolic::c_arena& m_arena;
            symbolic::c_known_bits   m_known;

            std::unordered_map< std::uint64_t, std::uint64_t > m_seen{ }; ///< by tree and expression
            std::map< part_t, std::uint64_t >                  m_used{ };
            std::map< part_t, std::uint64_t >                  m_new{ };
        };

        constexpr auto k_all_bits{ ~std::uint64_t{ } };

        /// @brief part @p part of the state @p jump goes on with
        [[nodiscard]] part_t part_of( const c_effect_tree& tree, const node_t& jump, const std::size_t part ) {
            return { tree.heads( )[ jump.m_head ].m_first, part };
        }

        [[nodiscard]] c_used_bits used_bits_of( const symbolic::c_arena& arena, c_effect_tree& tree ) {
            auto&                                 nodes{ tree.nodes( ) };
            std::vector< c_effect_tree::index_t > root( nodes.size( ) );
            c_used_bits                           out{ arena };

            std::multimap< part_t, std::pair< c_effect_tree::index_t, symbolic::id_t > > comes_from{ };

            // parents come first
            for ( c_effect_tree::index_t n{ }; n < nodes.size( ); ++n ) {
                const auto& at{ nodes[ n ] };

                root[ n ] = at.m_parent == c_effect_tree::k_nowhere ? n : root[ at.m_parent ];

                for_each_expression( nodes[ n ], [ &out, of = root[ n ] ]( const symbolic::id_t& e ) {
                    out.use( of, e, k_all_bits );
                } );

                for ( std::size_t p{ }; p < at.m_state.size( ); ++p )
                    if ( at.m_state[ p ] != symbolic::k_none )
                        comes_from.emplace( part_of( tree, at, p ), std::pair{ root[ n ], at.m_state[ p ] } );
            }

            while ( const auto one{ out.next( ) } ) {
                const auto& [ part, bits ]{ *one };

                for ( auto [ from, end ]{ comes_from.equal_range( part ) }; from != end; ++from )
                    out.use( from->second.first, from->second.second, bits );
            }

            return out;
        }

        /// @brief finds out what is in the argument halves of the xmm registers if the function does not touch them
        class c_untouched_vectors {
        public:
            c_untouched_vectors(
                const symbolic::c_arena&                         arena,
                const c_effect_tree&                             tree,
                const std::function< bool( std::string_view ) >& is_anything )
                : m_arena{ arena },
                  m_tree{ tree },
                  m_is_anything{ is_anything } {
                // every part may be in there, until a way to that place shows otherwise
                for ( const auto& head : tree.heads( ) ) {
                    held_t all{ };

                    for ( auto& h : all ) {
                        h.m_is_reached = false;

                        for ( std::size_t p{ }; p < head.m_sizes.size( ); ++p )
                            h.m_parts.insert( p );
                    }

                    m_heads.push_back( std::move( all ) );
                }
            }

            [[nodiscard]] bool passes_all_on( ) {
                if ( computes_in_vectors( m_tree ) )
                    return false;

                while ( follow( ) )
                    continue;

                return m_all_passed_on;
            }

        private:
            /// low halves by register, and the upper one of xmm0
            static constexpr std::size_t k_halves{ arch::c_calling_convention::k_registers + 1 };

            /// @brief symbols whose value a half has
            struct half_t {
                std::string             m_name{ };            ///< of the entry or of a call
                std::set< std::size_t > m_parts{ };           ///< parts of the state at the root of this tree
                bool                    m_is_reached{ true }; ///< for a place: some way there has been looked at
            };

            using held_t = std::array< half_t, k_halves >;

            /// @brief goes through the trees once with what is known about the places. returns whether less is known
            ///        now
            [[nodiscard]] bool follow( ) {
                const auto&           nodes{ m_tree.nodes( ) };
                std::vector< held_t > after( nodes.size( ) );
                bool                  is_less{ };

                m_all_passed_on = true;

                // parents come first
                for ( std::size_t n{ }; n < nodes.size( ); ++n ) {
                    const auto& at{ nodes[ n ] };

                    auto held{ at.m_parent != c_effect_tree::k_nowhere ? after[ at.m_parent ] : first_of( n ) };

                    if ( at.m_kind == node_t::e_kind::jump )
                        is_less = arrive( held, at ) || is_less;
                    else if ( at.m_kind == node_t::e_kind::end )
                        m_all_passed_on = m_all_passed_on
                                       && has( held.front( ), at.m_xmm0[ 0 ] )
                                       && has( held.back( ), at.m_xmm0[ 1 ] );
                    else if ( at.m_kind == node_t::e_kind::effect && at.m_effect.m_kind == effect_t::e_kind::call )
                        call( held, at.m_effect );

                    after[ n ] = std::move( held );
                }

                return is_less;
            }

            [[nodiscard]] held_t first_of( const std::size_t root ) const {
                for ( std::size_t h{ }; h < m_heads.size( ); ++h )
                    if ( m_tree.heads( )[ h ].m_first == root )
                        return m_heads[ h ];

                held_t out{ };

                for ( std::size_t k{ }; k + 1 < k_halves; ++k )
                    out[ k ].m_name = xmm_name( k, 0 );

                out.back( ).m_name = xmm_name( 0, 1 );

                return out;
            }

            void call( held_t& held, const effect_t& e ) {
                for ( std::size_t k{ }; k < e.m_xmms.size( ); ++k )
                    m_all_passed_on = m_all_passed_on && has( held[ k ], e.m_xmms[ k ] );

                for ( std::size_t k{ 1 }; k < e.m_xmms.size( ); ++k )
                    if ( !e.m_kept.has_xmm( k ) )
                        held[ k ] = { };

                held.front( ) = held.back( ) = { };

                held.front( ).m_name = name_of( e.m_xmm0[ 0 ] );
                held.back( ).m_name  = name_of( e.m_xmm0[ 1 ] );
            }

            [[nodiscard]] bool arrive( const held_t& held, const node_t& jump ) {
                bool is_less{ };

                for ( auto&& [ there, here ] : std::views::zip( m_heads[ jump.m_head ], held ) ) {
                    if ( !here.m_is_reached )
                        continue;

                    if ( !there.m_is_reached || ( !there.m_name.empty( ) && there.m_name != here.m_name ) ) {
                        there.m_name = there.m_is_reached ? std::string{ } : here.m_name;

                        there.m_is_reached = is_less = true;
                    }

                    is_less = std::erase_if(
                                  there.m_parts,
                                  [ & ]( const std::size_t p ) {
                                      return p >= jump.m_state.size( ) || !has( here, jump.m_state[ p ] );
                                  } )
                               != 0
                           || is_less;
                }

                return is_less;
            }

            /// @brief whether @p half holds @p e. k_none is fine with anything
            [[nodiscard]] bool has( const half_t& half, const symbolic::id_t e ) const {
                if ( e == symbolic::k_none )
                    return true;

                const auto name{ name_of( e ) };

                if ( name.empty( ) )
                    return false;

                const auto part{ state_part( name ) };

                return name == half.m_name || ( part && half.m_parts.contains( *part ) ) || m_is_anything( name );
            }

            /// @brief empty if @p e is no whole symbol
            [[nodiscard]] std::string name_of( const symbolic::id_t e ) const {
                if ( e == symbolic::k_none )
                    return { };

                const auto& n{ m_arena.at( e ) };

                return n.m_kind == symbolic::e_kind::symbol && n.m_width == arch::c_calling_convention::k_slot
                         ? n.m_symbol
                         : std::string{ };
            }

            const symbolic::c_arena&                         m_arena;
            const c_effect_tree&                             m_tree;
            const std::function< bool( std::string_view ) >& m_is_anything;
            std::vector< held_t >                            m_heads{ };
            bool                                             m_all_passed_on{ };
        };

    } // namespace

    symbolic::id_t lost_value( symbolic::c_arena& arena, const std::uint8_t size ) {
        return arena.symbol( std::format( "{}{}", k_lost, size ), size );
    }

    bool is_lost( const std::string_view name ) noexcept {
        return name.starts_with( k_lost );
    }

    std::string answer_name( const std::size_t call, const std::size_t half ) {
        return std::format( "{}{}", k_answers_in_xmm0[ half ], call );
    }

    std::string second_name( const std::size_t call ) {
        return std::format( "{}{}", k_second_answer, call );
    }

    std::optional< std::size_t > call_of_second( const std::string_view name ) {
        if ( !name.starts_with( k_second_answer ) )
            return std::nullopt;

        std::size_t out{ };
        const auto  digits{ name.substr( k_second_answer.size( ) ) };
        const auto  read{ std::from_chars( digits.data( ), digits.data( ) + digits.size( ), out ) };

        return read.ec == std::errc{ } ? std::optional{ out } : std::nullopt;
    }

    std::string xmm_name( const std::size_t r, const std::size_t half ) {
        return std::format( "xmm{}.{}", r, half );
    }

    bool c_effect_tree::others_go_on( const node_t& n ) noexcept {
        return n.m_kind == node_t::e_kind::end && ( is_access( n.m_trap ) || n.m_trap == arch::e_trap::cut );
    }

    bool effect_t::same_as( const effect_t& other ) const {
        const auto of{ []( const effect_t& e ) {
            return std::tie(
                e.m_kind, e.m_address, e.m_size, e.m_value, e.m_was, e.m_import, e.m_slot, e.m_own, e.m_target,
                e.m_arguments, e.m_xmms, e.m_second, e.m_xmm0, e.m_code, e.m_reads, e.m_writes, e.m_of_thread,
                e.m_is_end, e.m_unwinding, e.m_frame );
        } };

        return of( *this ) == of( other );
    }

    c_effect_tree::index_t c_effect_tree::append( node_t node, const index_t parent ) {
        node.m_parent = parent;
        m_nodes.push_back( std::move( node ) );

        return static_cast< index_t >( m_nodes.size( ) - 1 );
    }

    /// @brief adds a run, node by node
    class c_effect_tree::c_adding {
    public:
        using done_t = std::expected< void, std::string >;

        c_adding( c_effect_tree& tree, const symbolic::c_arena& arena, const apart_t& apart )
            : m_tree{ tree },
              m_arena{ arena },
              m_apart{ apart },
              m_nodes_before{ tree.m_nodes.size( ) },
              m_heads_before{ tree.m_heads },
              m_at{ tree.m_nodes.empty( ) ? k_nowhere : index_t{ 0 } } {}

        [[nodiscard]] done_t add( const effect_run_t& run ) {
            for ( const auto& e : run.m_effects ) {
                if ( auto done{ decide_to( run, e.m_path_before ) }; !done )
                    return done;

                if ( auto done{ e.m_kind == effect_t::e_kind::arrive ? arrive( e ) : effect( e ) }; !done )
                    return done;
            }

            if ( auto done{ decide_to( run, run.m_path.size( ) ) }; !done )
                return done;

            return end( run );
        }

        [[nodiscard]] std::vector< index_t > take_path( ) noexcept { return std::move( m_walked ); }

        /// @brief brings back the trees as they were before the run
        void undo( ) {
            for ( auto& [ n, was ] : m_changed | std::views::reverse )
                m_tree.m_nodes[ n ] = std::move( was );

            m_tree.m_nodes.resize( m_nodes_before );
            m_tree.m_heads = std::move( m_heads_before );
        }

    private:
        /// @brief a node that is going to be changed
        [[nodiscard]] node_t& change( const index_t n ) {
            if ( n < m_nodes_before )
                m_changed.emplace_back( n, m_tree.m_nodes[ n ] );

            return m_tree.m_nodes[ n ];
        }

        /// @brief the next node of the run: the one that is there, or @p made
        [[nodiscard]] const node_t& step( node_t made ) {
            if ( m_at == k_nowhere ) {
                m_at = append( std::move( made ) );
            }
            else if ( others_go_on( m_tree.m_nodes[ m_at ] ) && !others_go_on( made ) ) {
                auto& there{ change( m_at ) };

                // others make the access that failed there, or come back from that call
                made.m_effect.m_fails = made.m_kind == node_t::e_kind::effect
                                     && is_access( there.m_trap )
                                     && made.m_effect.m_address == there.m_rax;
                made.m_parent         = there.m_parent;

                there = std::move( made );
            }

            m_walked.push_back( m_at );
            m_into.reset( );

            return m_tree.m_nodes[ m_at ];
        }

        [[nodiscard]] index_t append( node_t made ) {
            const auto parent{ m_walked.empty( ) || m_into ? k_nowhere : m_walked.back( ) };
            const auto out{ m_tree.append( std::move( made ), parent ) };

            if ( m_into )
                m_tree.m_heads[ *m_into ].m_first = out;
            else if ( parent != k_nowhere )
                ( m_other ? change( parent ).m_other : change( parent ).m_next ) = out;

            return out;
        }

        void go( const node_t& from, const bool to_other ) {
            m_other = to_other;
            m_at    = to_other ? from.m_other : from.m_next;
        }

        [[nodiscard]] done_t decide_to( const effect_run_t& run, const std::size_t end ) {
            for ( ; m_decided < end; ++m_decided )
                if ( const auto c{ run.m_path[ m_decided ] }; m_arena.at( c ).m_kind != symbolic::e_kind::constant )
                    if ( auto done{ decide( c ) }; !done )
                        return done;

            return { };
        }

        [[nodiscard]] done_t decide( const symbolic::id_t c ) {
            while ( true ) {
                const auto& n{ step( { .m_kind = node_t::e_kind::decision, .m_condition = c } ) };

                if ( n.m_kind != node_t::e_kind::decision )
                    return std::unexpected(
                        std::format(
                            "of two runs of the same path one comes to {}, the other decides on {}", text( m_arena, n ),
                            text( m_arena, c ) ) );

                if ( n.m_condition == c ) {
                    go( n, false );
                    return { };
                }

                if ( !m_apart( n.m_condition, c ).value_or( false ) )
                    return std::unexpected(
                        std::format(
                            "two runs decide differently at the same place: on {} and on {}",
                            text( m_arena, n.m_condition ), text( m_arena, c ) ) );

                go( n, true );
            }
        }

        [[nodiscard]] done_t effect( const effect_t& e ) {
            const auto& n{ step( { .m_kind = node_t::e_kind::effect, .m_effect = e } ) };

            if ( n.m_kind != node_t::e_kind::effect || !n.m_effect.same_as( e ) )
                return std::unexpected(
                    std::format(
                        "two runs of the same path do different things: {} and {}", text( m_arena, n ),
                        text( m_arena, e ) ) );

            go( n, false );

            return { };
        }

        [[nodiscard]] done_t arrive( const effect_t& e ) {
            const auto state{
                e.m_state | std::views::transform( &effect_t::state_t::m_value ) | std::ranges::to< std::vector >( ) };
            const auto& there{ step( { .m_kind = node_t::e_kind::jump, .m_head = e.m_head, .m_state = state } ) };

            if ( there.m_kind != node_t::e_kind::jump || there.m_head != e.m_head )
                return std::unexpected(
                    std::format(
                        "of two runs of the same path one comes to {}, the other to loop {}", text( m_arena, there ),
                        e.m_head ) );

            auto& n{ change( m_at ) };

            n.m_state.resize( std::max( n.m_state.size( ), state.size( ) ), symbolic::k_none );

            for ( std::size_t p{ }; p < state.size( ); ++p ) {
                const auto one{ either( m_arena, n.m_state[ p ], state[ p ] ) };

                if ( !one )
                    return std::unexpected(
                        std::format(
                            "two runs of the same path come to loop {} with different values in part {}: {} and {}",
                            e.m_head, p, text( m_arena, n.m_state[ p ] ), text( m_arena, state[ p ] ) ) );

                n.m_state[ p ] = *one;
            }

            enter( e );

            return { };
        }

        /// @brief goes on in the tree of the place @p e arrives at
        void enter( const effect_t& e ) {
            if ( m_tree.m_heads.size( ) <= e.m_head )
                m_tree.m_heads.resize( e.m_head + 1 );

            auto& head{ m_tree.m_heads[ e.m_head ] };

            head.m_sizes.resize( std::max( head.m_sizes.size( ), e.m_state.size( ) ) );

            for ( std::size_t p{ }; p < e.m_state.size( ); ++p )
                if ( const auto s{ e.m_state[ p ].m_symbol }; s != symbolic::k_none )
                    head.m_sizes[ p ] = m_arena.at( s ).m_width;

            m_at    = head.m_first;
            m_into  = m_at == k_nowhere ? std::optional{ e.m_head } : std::nullopt;
            m_other = false;
        }

        [[nodiscard]] done_t end( const effect_run_t& run ) {
            const auto& n{ step(
                { .m_kind   = node_t::e_kind::end,
                  .m_rax    = run.m_rax,
                  .m_second = run.m_second,
                  .m_xmm0   = run.m_xmm0,
                  .m_trap   = run.m_trap } ) };

            // another run gets past this access or call, only that tells the two apart
            if ( ( is_access( run.m_trap ) || run.m_trap == arch::e_trap::cut ) && !others_go_on( n ) ) {
                if ( is_access( run.m_trap )
                     && n.m_kind == node_t::e_kind::effect
                     && n.m_effect.m_address == run.m_rax )
                    change( m_at ).m_effect.m_fails = true;

                return { };
            }

            if ( n.m_kind != node_t::e_kind::end
                 || n.m_trap != run.m_trap
                 || n.m_rax != run.m_rax
                 || n.m_second != run.m_second
                 || n.m_xmm0 != run.m_xmm0 )
                return std::unexpected( "two runs that did the same give back different values" );

            return { };
        }

        c_effect_tree&           m_tree;
        const symbolic::c_arena& m_arena;
        const apart_t&           m_apart;

        std::size_t                                 m_nodes_before{ };
        std::vector< head_t >                       m_heads_before{ };
        std::vector< std::pair< index_t, node_t > > m_changed{ }; ///< as they were

        std::vector< index_t > m_walked{ };
        index_t                m_at{ };
        bool                   m_other{ }; ///< the last node was left on the side where its condition does not hold
        std::optional< std::size_t > m_into{ }; ///< the place whose tree is being entered
        std::size_t                  m_decided{ };
    };

    std::expected< std::vector< c_effect_tree::index_t >, std::string > c_effect_tree::add(
        const symbolic::c_arena& arena, const effect_run_t& run, const apart_t& apart ) {
        c_adding adding{ *this, arena, apart };

        if ( auto done{ adding.add( run ) }; !done ) {
            adding.undo( );
            return std::unexpected( std::move( done.error( ) ) );
        }

        return adding.take_path( );
    }

    std::vector< c_effect_tree::taken_t > c_effect_tree::path_to( const index_t node ) const {
        std::vector< taken_t > out{ };

        for ( auto at{ node }; m_nodes[ at ].m_parent != k_nowhere; at = m_nodes[ at ].m_parent )
            if ( const auto& p{ m_nodes[ m_nodes[ at ].m_parent ] }; p.m_kind == node_t::e_kind::decision )
                out.push_back( { p.m_condition, p.m_next == at } );

        std::ranges::reverse( out );

        return out;
    }

    std::vector< c_effect_tree::index_t > c_effect_tree::accesses_before( const index_t node ) const {
        std::vector< index_t > out{ };

        for ( auto at{ m_nodes[ node ].m_parent }; at != k_nowhere; at = m_nodes[ at ].m_parent )
            if ( const auto& n{ m_nodes[ at ] }; n.m_kind == node_t::e_kind::effect
                                                 && n.m_effect.m_address != symbolic::k_none
                                                 && !n.m_effect.m_in_frame )
                out.push_back( at );

        return out;
    }

    c_effect_tree::index_t c_effect_tree::root_of( index_t node ) const {
        while ( m_nodes[ node ].m_parent != k_nowhere )
            node = m_nodes[ node ].m_parent;

        return node;
    }

    bool c_effect_tree::acted_before( const index_t node ) const {
        // also back through the jumps that lead to its tree
        std::vector< index_t > look{ node };
        std::set< index_t >    seen{ };

        while ( !look.empty( ) ) {
            const auto at{ look.back( ) };

            look.pop_back( );

            if ( acts_before( at ) )
                return true;

            const auto root{ root_of( at ) };

            if ( !seen.insert( root ).second )
                continue;

            for ( index_t n{ }; n < m_nodes.size( ); ++n )
                if ( m_nodes[ n ].m_kind == node_t::e_kind::jump && m_heads[ m_nodes[ n ].m_head ].m_first == root )
                    look.push_back( n );
        }

        return false;
    }

    bool c_effect_tree::acts_before( const index_t node ) const {
        for ( auto at{ m_nodes[ node ].m_parent }; at != k_nowhere; at = m_nodes[ at ].m_parent )
            if ( const auto& n{ m_nodes[ at ] };
                 n.m_kind == node_t::e_kind::effect
                 && ( n.m_effect.m_kind == effect_t::e_kind::call
                      || ( n.m_effect.m_kind == effect_t::e_kind::store && !n.m_effect.m_in_frame ) ) )
                return true;

        return false;
    }

    std::string state_symbol( const std::size_t part, const std::uint8_t size ) {
        return std::format( "s{}_{}", part, size );
    }

    std::optional< std::size_t > state_part( const std::string_view name ) {
        std::size_t out{ };

        if ( !name.starts_with( 's' ) )
            return std::nullopt;

        const auto [ end, error ]{ std::from_chars( name.data( ) + 1, name.data( ) + name.size( ), out ) };

        return error == std::errc{ } && end != name.data( ) + name.size( ) && *end == '_' ? std::optional{ out }
                                                                                          : std::nullopt;
    }

    void drop_unused_state( symbolic::c_arena& arena, c_effect_tree& tree ) {
        const auto           used{ used_bits_of( arena, tree ) };
        symbolic::c_demanded demanded{ arena };

        for ( auto& n : tree.nodes( ) )
            for ( std::size_t p{ }; p < n.m_state.size( ); ++p )
                if ( const auto bits{ used.of( part_of( tree, n, p ) ) }; bits == 0 )
                    n.m_state[ p ] = symbolic::k_none;
                else if ( n.m_state[ p ] != symbolic::k_none )
                    n.m_state[ p ] = demanded.in( n.m_state[ p ], bits );
    }

    void use_wholes( symbolic::c_arena& arena, c_effect_tree& tree ) {
        const auto                      used{ used_bits_of( arena, tree ) };
        std::vector< symbolic::read_t > all{ };

        for ( auto& n : tree.nodes( ) ) {
            for_each_expression( n, [ &all ]( symbolic::id_t& e ) { all.push_back( { &e, k_all_bits } ); } );

            for ( std::size_t p{ }; p < n.m_state.size( ); ++p )
                if ( n.m_state[ p ] != symbolic::k_none )
                    all.push_back( { &n.m_state[ p ], used.of( part_of( tree, n, p ) ) } );
        }

        symbolic::use_wholes( arena, all );
    }

    void drop_idle_decisions( symbolic::c_arena& arena, c_effect_tree& tree ) {
        using enum node_t::e_kind;

        auto& nodes{ tree.nodes( ) };
        auto  is_found{ true };

        const auto is_same{ [ & ]( const node_t& a, const node_t& b ) {
            if ( a.m_kind != b.m_kind )
                return false;

            return a.m_kind == jump ? a.m_head == b.m_head && a.m_state == b.m_state
                                    : a.m_kind == end
                                          && a.m_trap == b.m_trap
                                          && a.m_rax == b.m_rax
                                          && a.m_second == b.m_second
                                          && a.m_xmm0 == b.m_xmm0;
        } };

        while ( std::exchange( is_found, false ) ) {
            drop_unused_state( arena, tree );

            // the first node that is no such decision
            std::vector< c_effect_tree::index_t > goes_to( nodes.size( ) );

            // children come first
            for ( auto n{ nodes.size( ) }; n-- > 0; ) {
                auto& at{ nodes[ n ] };

                goes_to[ n ] = static_cast< c_effect_tree::index_t >( n );

                if ( at.m_kind != decision )
                    continue;

                if ( !at.m_never
                     && at.m_next != c_effect_tree::k_nowhere
                     && at.m_other != c_effect_tree::k_nowhere
                     && is_same( nodes[ goes_to[ at.m_next ] ], nodes[ goes_to[ at.m_other ] ] ) ) {
                    at.m_condition = arena.constant( 1, 1 );
                    at.m_never     = true;

                    is_found = true;
                }

                if ( at.m_never && at.m_next != c_effect_tree::k_nowhere )
                    goes_to[ n ] = goes_to[ at.m_next ];
            }
        }
    }

    void drop_passed_on_vectors(
        symbolic::c_arena& arena, c_effect_tree& tree, const std::function< bool( std::string_view ) >& is_anything ) {
        if ( !c_untouched_vectors{ arena, tree, is_anything }.passes_all_on( ) )
            return;

        for ( auto& n : tree.nodes( ) ) {
            n.m_xmm0 = k_no_vector;

            n.m_effect.m_xmms.fill( symbolic::k_none );
        }

        drop_unused_state( arena, tree );
    }

    arch::c_register_set may_be_kept( const c_effect_tree& tree ) {
        using node_t = c_effect_tree::node_t;

        const auto&         nodes{ tree.nodes( ) };
        std::vector< bool > comes_back( nodes.size( ) );
        bool                is_more{ true };

        const auto leads_back{
            [ & ]( const c_effect_tree::index_t n ) { return n != c_effect_tree::k_nowhere && comes_back[ n ]; } };

        const auto may_come_back{ [ & ]( const node_t& n ) {
            switch ( n.m_kind ) {
                case node_t::e_kind::end:  return n.m_trap == arch::e_trap::none;
                case node_t::e_kind::jump: return leads_back( tree.heads( )[ n.m_head ].m_first );
                default:
                    return leads_back( n.m_next )
                        || leads_back( n.m_other )
                        || std::ranges::any_of( n.m_caught, leads_back );
            }
        } };

        // children come first, but a jump may lead to a tree further up
        while ( std::exchange( is_more, false ) )
            for ( auto n{ nodes.size( ) }; n-- > 0; ) {
                const auto back{ may_come_back( nodes[ n ] ) };

                is_more         = is_more || back != comes_back[ n ];
                comes_back[ n ] = back;
            }

        auto out{ arch::k_win64.volatiles( ) };

        for ( const auto& [ at, back ] : std::views::zip( nodes, comes_back ) ) {
            if ( !back )
                continue;

            if ( at.m_kind == node_t::e_kind::end )
                out &= at.m_kept;
            else if ( at.m_kind == node_t::e_kind::effect && at.m_effect.m_kind == effect_t::e_kind::call )
                out &= at.m_effect.m_kept;
        }

        return out;
    }

    bool computes_in_vectors( const c_effect_tree& tree ) {
        const auto is_vector{ []( const effect_t::held_t& h ) { return h.m_where == effect_t::held_t::e_where::xmm; } };

        return std::ranges::any_of( tree.nodes( ), [ & ]( const c_effect_tree::node_t& n ) {
            return n.m_kind == c_effect_tree::node_t::e_kind::effect
                && ( std::ranges::any_of( n.m_effect.m_reads, is_vector )
                     || std::ranges::any_of( n.m_effect.m_writes, is_vector ) );
        } );
    }

    void for_each_expression( c_effect_tree& tree, const std::function< void( symbolic::id_t& ) >& f ) {
        for ( auto& n : tree.nodes( ) ) {
            for_each_expression( n, f );

            for ( auto& s : n.m_state )
                if ( s != symbolic::k_none )
                    f( s );
        }
    }

} // namespace devmp::devirt::model
