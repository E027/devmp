#include "native_memory.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <ranges>
#include <set>
#include <unordered_map>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "devirt/recovery/memory/branches.hpp"
#include "devirt/recovery/memory/cells.hpp"
#include "devirt/recovery/memory/rewriter.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/known_bits.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::recovery {

    using emulation::c_emulator;
    using model::native_block_t;
    using model::native_function_t;
    using model::state_var_t;
    using symbolic::e_kind;
    using symbolic::id_t;
    using symbolic::k_none;

    namespace {

        /// @brief the conditions that all have to hold for those in @p all, without repetitions. none if one of them
        ///        never does
        [[nodiscard]] std::optional< std::vector< id_t > > terms_of(
            const symbolic::c_arena& arena, const std::span< const id_t > all ) {
            constexpr std::size_t k_max_known{ 64 };

            symbolic::c_known_bits known{ arena, k_max_known };
            symbolic::c_walk       left{ };
            std::vector< id_t >    out{ };

            const auto is_truth{ [ &known ]( const id_t e ) { return known.of( e ).maybe_ones( ) <= 1; } };

            left.add_range( all | std::views::reverse );

            while ( const auto e{ left.next( ) } ) {
                const auto& n{ arena.at( *e ) };

                if ( const auto value{ arena.constant_of( *e ) } ) {
                    if ( ( *value & 1U ) == 0 )
                        return std::nullopt;
                }
                else if ( n.m_kind == e_kind::extract ) {
                    left.add( n.m_a );
                }
                else if ( const auto two{ symbolic::both_of( arena, *e ) } ) {
                    left.add_range( std::array{ two->second, two->first } );
                }
                else if ( ( n.m_kind == e_kind::bit_and
                            && ( n.m_width == 1 || ( is_truth( n.m_a ) && is_truth( n.m_b ) ) ) )
                          || ( n.m_kind == e_kind::select && is_truth( n.m_a ) && arena.constant_of( n.m_c ) == 0U ) ) {
                    left.add_range( std::array{ n.m_b, n.m_a } );
                }
                else {
                    out.push_back( *e );
                }
            }

            return out;
        }

        /// @brief the conditions of which one is enough for @p c. a branch for each reads only what it needs: with "j <
        ///        0 or a[ j ] <= v" there is no a[ j ] unless j is in range
        [[nodiscard]] std::vector< id_t > alternatives_of( const symbolic::c_arena& arena, const id_t c ) {
            symbolic::c_walk    left{ c };
            std::vector< id_t > out{ };

            while ( const auto e{ left.next( ) } ) {
                const auto& n{ arena.at( *e ) };

                if ( n.m_kind == e_kind::extract )
                    left.add( n.m_a );
                else if ( n.m_kind == e_kind::bit_or && n.m_width == 1 )
                    left.add_range( std::array{ n.m_b, n.m_a } );
                else
                    out.push_back( *e );
            }

            return out;
        }

        [[nodiscard]] bool is_cell( const state_var_t& s ) {
            return !s.m_is_register && c_emulator::in_scratch( s.m_address );
        }

        /// @brief whether the block needs a variable for @p s
        [[nodiscard]] bool is_variable( const state_var_t& s ) {
            return s.m_live && !is_cell( s );
        }

        class c_converter {
        public:
            c_converter(
                symbolic::c_arena                           from,
                const model::function_model_t&              fm,
                const std::span< const pointer_argument_t > pointers,
                symbolic::c_arena&                          to )
                : m_known{ std::move( from ) },
                  m_to{ to },
                  m_fm{ fm },
                  m_pointers{ pointers } {}

            [[nodiscard]] std::expected< native_function_t, std::string > run( );

        private:
            static constexpr std::size_t k_entry{ }; ///< its block

            /// @brief what a block is made from
            struct source_t {
                cells_t                m_cells{ }; ///< the memory that it finds
                std::vector< draft_t > m_branches{ };
            };

            [[nodiscard]] std::expected< void, std::string > add_entry( );

            void add_block( const std::vector< state_var_t >& vars );

            /// @brief adds the ways from the entry: into the loops and the machines, or out of the function
            /// @param loops the first block of each loop
            /// @param machines the first block of each machine
            void add_ways_from_entry( std::span< const std::size_t > loops, std::span< const std::size_t > machines );

            /// @brief adds the branch from the entry to a loop
            /// @param conditions all of them have to hold
            /// @param vars the state of the loop
            void enter(
                const std::vector< id_t >& conditions, const std::vector< state_var_t >& vars, std::size_t target );

            void go(
                std::size_t                       from,
                id_t                              condition,
                const std::vector< state_var_t >& vars,
                const std::vector< id_t >&        next,
                std::size_t                       target );

            void leave( std::size_t from, const model::exit_t& x );

            /// @brief adds a branch, unless one of its conditions never holds
            /// @param contents what it leaves in the cells
            /// @param values the variables of @p target, or the result of the function
            void add_branch(
                std::size_t                  from,
                std::span< const id_t >      conditions,
                const contents_t&            contents,
                const std::vector< id_t >&   values,
                std::optional< std::size_t > target );

            /// @brief @p e with the memory as it is after the stores, where it computes what they leave in a cell. none
            ///        if it does not, or if it needs something from before the stores as well
            /// @param after what the cells hold then
            /// @param reloaded gets names for the cells that have to be read
            [[nodiscard]] std::optional< id_t > after_stores(
                const cells_t&                              cells,
                const contents_t&                           after,
                id_t                                        e,
                std::map< binary::c_address, std::string >& reloaded );

            /// @brief the conditions that replay adds where it follows one of @p pointers to a cell
            [[nodiscard]] std::set< id_t > reach_terms( const cells_t& cells, const std::set< id_t >& pointers );

            void finish( native_block_t& block, std::vector< draft_t >& branches );

            /// @brief the variables that a condition, a store or the result depends on, for each block
            [[nodiscard]] std::vector< std::set< std::string > > read_variables( ) const;

            void drop_unread( );

            symbolic::c_arena                     m_known; ///< that of the model, and what is folded here
            symbolic::c_arena&                    m_to;
            const model::function_model_t&        m_fm;
            std::span< const pointer_argument_t > m_pointers{ };
            std::vector< native_block_t >         m_blocks{ };
            std::vector< source_t >               m_sources{ }; ///< for each block
            std::string                           m_error{ };

            /// a few million are enough for most functions. nested loops over wide numbers would ask for minutes, their
            /// conditions stay as they are
            std::size_t m_proof_nodes{ 96'000'000 };
        };

        std::expected< native_function_t, std::string > c_converter::run( ) {
            if ( !m_fm.m_unmodelled_writes.empty( ) )
                return std::unexpected( "it writes memory the model does not carry" );

            if ( auto added{ add_entry( ) }; !added )
                return std::unexpected( std::move( added.error( ) ) );

            // where the blocks of each loop and machine begin
            std::vector< std::size_t > loops{ };
            std::vector< std::size_t > machines{ };

            for ( const auto& loop : m_fm.m_loops ) {
                loops.push_back( m_blocks.size( ) );

                add_block( loop.m_vars );
            }

            for ( const auto& m : m_fm.m_machines ) {
                machines.push_back( m_blocks.size( ) );

                for ( const auto& cut : m.m_cuts )
                    add_block( cut.m_vars );
            }

            add_ways_from_entry( loops, machines );

            for ( const auto& [ loop, head ] : std::views::zip( m_fm.m_loops, loops ) ) {
                for ( const auto& p : loop.m_paths )
                    go( head, p.m_continue, loop.m_vars, p.m_next, head );

                for ( const auto& x : loop.m_exits )
                    leave( head, x );
            }

            for ( const auto& [ m, first ] : std::views::zip( m_fm.m_machines, machines ) ) {
                for ( const auto& t : m.m_transitions )
                    go( first + t.m_from, t.m_condition, m.m_cuts[ t.m_to ].m_vars, t.m_next, first + t.m_to );

                for ( const auto& x : m.m_exits )
                    leave( first + x.m_from, x );
            }

            // the proofs are what takes the time, so not before it is clear that there will be code
            if ( !m_error.empty( ) )
                return std::unexpected( std::move( m_error ) );

            for ( const auto& [ block, source ] : std::views::zip( m_blocks, m_sources ) )
                finish( block, source.m_branches );

            native_function_t out{ .m_loops = m_blocks.size( ) > 1 };

            for ( const auto& block : m_blocks )
                if ( std::ranges::any_of( block.m_branches, []( const auto& b ) { return !b.m_stores.empty( ); } ) )
                    out.m_writes = true;

            drop_unread( );

            out.m_blocks = std::move( m_blocks );

            return out;
        }

        std::expected< void, std::string > c_converter::add_entry( ) {
            m_blocks.emplace_back( );

            auto& cells{ m_sources.emplace_back( ).m_cells };

            for ( const auto& input : m_fm.m_outputs ) {
                if ( c_emulator::is_stack_argument( input.m_address ) )
                    continue; // a value like one in a register

                if ( !c_emulator::in_scratch( input.m_address ) )
                    return std::unexpected( std::format( "it reads a global too ({})", input.m_name ) );

                cells.add( m_known, input.m_name, input.cell( ) );
            }

            return { };
        }

        void c_converter::add_block( const std::vector< state_var_t >& vars ) {
            auto& block{ m_blocks.emplace_back( ) };
            auto& cells{ m_sources.emplace_back( ).m_cells };

            for ( const auto& s : vars )
                if ( is_cell( s ) )
                    cells.add( m_known, s.m_name, s.cell( ) );
                else if ( is_variable( s ) )
                    block.m_vars.push_back( { s.m_name, s.m_size } );
        }

        void c_converter::add_ways_from_entry(
            const std::span< const std::size_t > loops, const std::span< const std::size_t > machines ) {
            for ( const auto& alt : m_fm.m_alts )
                if ( alt.m_loop ) {
                    const auto& loop{ m_fm.m_loops[ *alt.m_loop ] };

                    enter( { alt.m_path, loop.m_entry_path }, loop.m_vars, loops[ *alt.m_loop ] );
                }
                else if ( alt.m_machine ) {
                    const auto& m{ m_fm.m_machines[ *alt.m_machine ] };

                    enter(
                        { alt.m_path, m.m_entry_path }, m.m_cuts[ m.m_entry ].m_vars,
                        machines[ *alt.m_machine ] + m.m_entry );
                }
                else {
                    leave( k_entry, { .m_condition = alt.m_path, .m_result = alt.m_result, .m_memory = alt.m_memory } );
                }
        }

        void c_converter::enter(
            const std::vector< id_t >& conditions, const std::vector< state_var_t >& vars, const std::size_t target ) {
            const auto&         inputs{ m_sources[ k_entry ].m_cells.m_symbols };
            contents_t          contents{ };
            std::vector< id_t > values{ };

            for ( const auto& s : vars )
                if ( is_variable( s ) )
                    values.push_back( model::is_undefined_initial( m_known, s.m_initial ) ? k_none : s.m_initial );
                else if ( is_cell( s ) && !s.m_constant && inputs.contains( s.m_address ) )
                    contents.emplace( s.m_address, s.m_initial );

            add_branch( k_entry, conditions, contents, values, target );
        }

        void c_converter::go(
            const std::size_t                 from,
            const id_t                        condition,
            const std::vector< state_var_t >& vars,
            const std::vector< id_t >&        next,
            const std::size_t                 target ) {
            contents_t          contents{ };
            std::vector< id_t > values{ };

            for ( const auto& [ s, value ] : std::views::zip( vars, next ) )
                if ( is_variable( s ) )
                    values.push_back( value );
                else if ( s.m_live && value != k_none )
                    contents.emplace( s.m_address, value );

            for ( const auto alternative : alternatives_of( m_known, condition ) )
                add_branch( from, std::array{ alternative }, contents, values, target );
        }

        void c_converter::leave( const std::size_t from, const model::exit_t& x ) {
            contents_t contents{ };

            for ( const auto& [ output, value ] : std::views::zip( m_fm.m_outputs, x.m_memory ) )
                if ( c_emulator::in_scratch( output.m_address ) )
                    contents.emplace( output.m_address, value );

            for ( const auto alternative : alternatives_of( m_known, x.m_condition ) )
                add_branch( from, std::array{ alternative }, contents, { x.m_result }, std::nullopt );
        }

        void c_converter::add_branch(
            const std::size_t                  from,
            const std::span< const id_t >      conditions,
            const contents_t&                  contents,
            const std::vector< id_t >&         values,
            const std::optional< std::size_t > target ) {
            const auto terms{ terms_of( m_known, conditions ) };

            if ( !terms )
                return;

            // where the branch is taken its comparisons hold, so everything they choose is known. the pointer that a
            // loop starts with has a value only if the loop is entered, for example
            std::unordered_map< id_t, id_t > holds{ };

            for ( const auto t : *terms )
                if ( symbolic::is_comparison( m_known.at( t ).m_kind ) )
                    holds.emplace( t, m_known.constant( 1, m_known.at( t ).m_width ) );

            const auto  given{ [ & ]( const id_t e ) { return m_known.substitute( e, { }, holds ); } };
            const auto& cells{ m_sources[ from ].m_cells };
            contents_t  after{ };

            for ( const auto& [ address, value ] : contents )
                if ( cells.m_symbols.contains( address ) )
                    after.emplace( address, given( value ) );
                else
                    m_error = std::format( "the cell at {:#x} is not known where it is written", address );

            const auto stores{ stores_to( m_known, cells, after, true ) };

            if ( !stores ) {
                m_error = "its writes are too many to tell apart";
                return;
            }

            c_rewriter                                 rewriter{ m_known, m_to, cells, m_pointers };
            draft_t                                    draft{ };
            std::vector< id_t >                        results{ };
            std::map< binary::c_address, std::string > reloaded{ };

            for ( const auto v : values ) {
                const auto e{ given( v ) };

                results.push_back( rewriter.of( after_stores( cells, after, e, reloaded ).value_or( e ) ) );
            }

            auto& branch{ draft.m_branch };

            for ( const auto& [ address, name ] : reloaded )
                branch.m_reloads.push_back(
                    { name, rewriter.of( m_known.constant( address.value( ), arch::k_word ) ),
                      m_known.at( cells.m_symbols.at( address ) ).m_width } );

            branch.m_stores = rewriter.of( *stores );
            branch.m_target = target;

            if ( target )
                branch.m_next = std::move( results );
            else
                branch.m_result = results.front( );

            for ( const auto t : *terms )
                draft.m_terms.push_back( { .m_id = rewriter.of( t ) } );

            auto followed{ rewriter.read_through( ) };

            for ( const auto& s : *stores )
                if ( s.m_pointer )
                    followed.insert( *s.m_pointer );

            const auto reach{ reach_terms( cells, followed ) };

            for ( const auto& [ term, t ] : std::views::zip( draft.m_terms, *terms ) )
                term.m_is_reach = reach.contains( t );

            if ( !rewriter.error( ).empty( ) )
                m_error = rewriter.error( );

            m_sources[ from ].m_branches.push_back( std::move( draft ) );
        }

        std::optional< id_t > c_converter::after_stores(
            const cells_t&                              cells,
            const contents_t&                           after,
            const id_t                                  e,
            std::map< binary::c_address, std::string >& reloaded ) {
            std::unordered_map< id_t, id_t >           read_again{ };
            std::map< std::string, binary::c_address > names{ };
            std::set< std::string >                    written{ };

            for ( const auto& [ address, value ] : after ) {
                const auto own{ cells.m_symbols.at( address ) };

                // what was stored at a fixed address is no longer to compute than to read
                if ( value != own && m_known.at( value ).m_kind != e_kind::select )
                    continue;

                const auto name{ std::format( "after {:x}", address ) };

                read_again.emplace( value, m_known.symbol( name, m_known.at( own ).m_width ) );
                names.emplace( name, address );

                if ( value != own )
                    written.insert( name );
            }

            if ( written.empty( ) || e == k_none )
                return std::nullopt;

            const auto              out{ m_known.substitute( e, { }, read_again ) };
            std::set< std::string > used{ };
            symbolic::c_walk        nodes{ out };

            while ( const auto x{ nodes.next( ) } ) {
                const auto& n{ m_known.at( *x ) };

                // a read through a pointer stays one. as a choice between the cells it would end where they do
                const auto choice{ pointer_choice( m_known, *x ) };

                if ( n.m_kind == e_kind::load
                     || cells.m_by_name.contains( n.m_symbol )
                     || ( choice && cells.m_symbols.contains( choice->m_address ) ) )
                    return std::nullopt;

                if ( n.m_kind == e_kind::symbol )
                    used.insert( n.m_symbol );

                nodes.add_range( symbolic::operands( n ) );
            }

            if ( std::ranges::none_of( written, [ &used ]( const auto& name ) { return used.contains( name ); } ) )
                return std::nullopt;

            for ( const auto& [ name, address ] : names )
                if ( used.contains( name ) )
                    reloaded.emplace( address, name );

            return out;
        }

        std::set< id_t > c_converter::reach_terms( const cells_t& cells, const std::set< id_t >& pointers ) {
            const auto width_of{ [ this ]( const auto& cell ) { return m_known.at( cell.second ).m_width; } };
            const auto follows{ [ & ]( const auto& a, const auto& b ) {
                return width_of( a ) == width_of( b ) && a.first + width_of( a ) == b.first;
            } };

            std::set< id_t > out{ };

            for ( const auto row : cells.m_symbols | std::views::chunk_by( follows ) ) {
                const auto first{ row.begin( )->first };
                const auto last{ std::ranges::prev( row.end( ) )->first };
                const auto width{ width_of( *row.begin( ) ) };

                for ( const auto p : pointers ) {
                    const auto at_one{ symbolic::at_a_cell( m_known, p, first.value( ), last.value( ), width ) };

                    if ( const auto terms{ terms_of( m_known, std::array{ at_one } ) } )
                        out.insert_range( *terms );
                }
            }

            return out;
        }

        /// @brief drops the branches that another one makes needless: it does the same, and it is taken wherever they
        ///        are
        void drop_needless( std::vector< draft_t >& branches ) {
            std::vector< std::set< id_t > > terms{ }; // of each branch

            terms.reserve( branches.size( ) );

            for ( const auto& b : branches )
                terms.emplace_back( std::from_range, b.m_terms | std::views::transform( &term_t::m_id ) );

            std::vector< draft_t > kept{ };

            for ( std::size_t i{ }; i < branches.size( ); ++i ) {
                auto is_needless{ false };

                // of two with the same conditions the first one stays
                for ( std::size_t j{ }; j < branches.size( ) && !is_needless; ++j )
                    is_needless = i != j
                               && same_outcome( branches[ i ].m_branch, branches[ j ].m_branch )
                               && std::ranges::includes( terms[ i ], terms[ j ] )
                               && ( terms[ i ].size( ) > terms[ j ].size( ) || j < i );

                if ( !is_needless )
                    kept.push_back( branches[ i ] );
            }

            branches = std::move( kept );
        }

        void c_converter::finish( native_block_t& block, std::vector< draft_t >& branches ) {
            c_branch_simplifier simplifier{ m_to, m_proof_nodes };

            for ( auto& [ terms, branch ] : branches ) {
                for ( auto& t : terms )
                    t.m_id = simplifier.value( t.m_id );

                for ( auto& s : branch.m_stores ) {
                    s.m_address = simplifier.value( s.m_address );
                    s.m_value   = simplifier.value( s.m_value );
                }

                for ( auto& e : branch.m_next )
                    e = simplifier.value( e );

                branch.m_result = simplifier.value( branch.m_result );
            }

            drop_needless( branches );

            block.m_covered = simplifier.simplify( branches );

            for ( auto& b : branches )
                block.m_branches.push_back( std::move( b.m_branch ) );
        }

        std::vector< std::set< std::string > > c_converter::read_variables( ) const {
            std::vector< std::set< std::string > > out( m_blocks.size( ) );

            // a variable may only be needed for one of the next block, so until nothing changes any more
            for ( auto changed{ true }; changed; ) {
                changed = false;

                for ( const auto& [ block, names ] : std::views::zip( m_blocks, out ) ) {
                    const auto before{ names.size( ) };

                    const auto add{ [ & ]( const id_t e ) {
                        if ( e != k_none )
                            m_to.collect_symbols( e, names );
                    } };

                    for ( const auto& branch : block.m_branches ) {
                        std::ranges::for_each( branch.m_terms, add );
                        std::ranges::for_each( branch.m_stores, add, &model::native_store_t::m_address );
                        std::ranges::for_each( branch.m_stores, add, &model::native_store_t::m_value );

                        add( branch.m_result );

                        if ( !branch.m_target )
                            continue;

                        for ( const auto& [ variable, value ] :
                              std::views::zip( m_blocks[ *branch.m_target ].m_vars, branch.m_next ) )
                            if ( out[ *branch.m_target ].contains( variable.m_name ) )
                                add( value );
                    }

                    changed = changed || names.size( ) != before;
                }
            }

            return out;
        }

        void c_converter::drop_unread( ) {
            const auto read{ read_variables( ) };

            for ( auto& block : m_blocks )
                for ( auto& branch : block.m_branches ) {
                    if ( !branch.m_target )
                        continue;

                    std::vector< id_t > kept{ };

                    for ( const auto& [ variable, value ] :
                          std::views::zip( m_blocks[ *branch.m_target ].m_vars, branch.m_next ) )
                        if ( read[ *branch.m_target ].contains( variable.m_name ) )
                            kept.push_back( value );

                    branch.m_next = std::move( kept );
                }

            for ( const auto& [ block, names ] : std::views::zip( m_blocks, read ) )
                std::erase_if( block.m_vars, [ & ]( const auto& v ) { return !names.contains( v.m_name ); } );
        }

    } // namespace

    std::expected< native_function_t, std::string > to_native(
        const symbolic::c_arena&                    from,
        const model::function_model_t&              fm,
        const std::span< const pointer_argument_t > pointers,
        symbolic::c_arena&                          to ) {
        return c_converter{ from, fm, pointers, to }.run( );
    }

} // namespace devmp::devirt::recovery
