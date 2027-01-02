#include "lift.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <format>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "devirt/recovery/blocks/parts.hpp"
#include "devirt/recovery/blocks/places.hpp"
#include "devirt/recovery/blocks/separation.hpp"
#include "devirt/recovery/blocks/tree.hpp"
#include "devirt/recovery/blocks/vm_entry.hpp"
#include "devirt/recovery/blocks/work_list.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "diagnostics/profile.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using emulation::c_emulator;
        using model::c_effect_tree;
        using model::effect_t;
        using symbolic::id_t;
        using symbolic::k_none;

        /// instructions for one function, with all the code that is run again
        constexpr std::size_t k_max_steps{ 40'000'000 };
        constexpr std::size_t k_max_steps_in_all{ 5 * k_max_steps }; ///< in all attempts together

        constexpr std::size_t k_max_blocks{ 20'000 };

        /// decisions in the code of one place, and expressions of one function. code that needs more does not come to
        /// an end
        constexpr std::size_t k_max_nodes{ 50'000 };
        constexpr std::size_t k_max_expressions{ 30'000'000 };

        /// places that differ only in their separators. if there are more, a separator changes in every round of some
        /// loop, and the states grow with it. the functions recovered so far have up to 8
        constexpr std::size_t k_max_alike{ 256 };

        /// stack depths at one place. if there are more, a loop pushes something each time, or a piece of the function
        /// calls itself
        constexpr std::size_t k_max_depths{ 64 };

        /// calls inside of each other. if there are more, a function calls itself
        constexpr std::size_t k_max_open_calls{ 48 };

        /// @brief what the failed attempts have shown about a function
        struct hints_t {
            separators_t           m_separators{ }; ///< what keeps paths apart whose join lost a number
            std::set< location_t > m_halved{ };     ///< see c_separation::halved
            std::set< location_t > m_idle{ };       ///< see c_vm_entry::idle
            shared_t    m_shares_early{ };          ///< the part of the stack that has to be shared from the beginning
            no_return_t m_no_return{ };

            [[nodiscard]] bool operator==( const hints_t& ) const = default;
        };

        /// an instruction and a position in the bytecode
        using vm_place_t = std::pair< binary::c_address, binary::c_address >;

        /// @brief where the function at @p function begins in the VM, if that looks at its computer before. none if it
        ///        is simply the beginning of the bytecode
        [[nodiscard]] std::optional< vm_place_t > beginning_of(
            const emulation::c_program& image, const binary::c_address function ) {
            if ( image.loader( ) == nullptr )
                return std::nullopt;

            symbolic::c_arena arena{ };
            c_static_machine  machine{ arena, image, nullptr, { } };

            return path_to_vm( machine, function ).transform( []( const path_to_vm_t& path ) {
                return vm_place_t{ path.m_state.m_rip, path.m_state.m_bytecode };
            } );
        }

        /// @brief one side of a decision that still has to be followed
        struct side_t {
            std::size_t m_node{ };
            state_t     m_state{ }; ///< at its beginning
            bool        m_at_place{ };
        };

        class c_lifter {
        public:
            c_lifter(
                symbolic::c_arena&          arena,
                const emulation::c_program& image,
                const binary::c_address     function,
                vmprotect::c_callees* const callees,
                const manner_t&             manner,
                std::optional< vm_place_t > begins_at,
                hints_t                     hints,
                diagnostics::c_journal&     log )
                : m_arena{ arena },
                  m_image{ image },
                  m_known{ manner.m_others },
                  m_hints{ std::move( hints ) },
                  m_machine{ arena, image, callees, m_hints.m_no_return },
                  m_parts{ arena, m_machine, m_hints.m_halved },
                  m_separation{ arena, m_machine, m_parts, m_blocks, m_hints.m_separators },
                  m_vm_entry{ arena, m_machine, function, m_hints.m_idle },
                  m_begins_at{ std::move( begins_at ) },
                  m_calling{ callees != nullptr },
                  m_results{ .m_second = callees != nullptr && callees->gives_second( function ),
                             .m_xmm0   = callees != nullptr },
                  m_expressions_before{ arena.size( ) },
                  m_log{ log },
                  m_shares_early{ m_hints.m_shares_early } {
                m_machine.share_early( m_shares_early );
                m_machine.keep_addresses( manner.m_keeps_addresses );
                m_machine.give_second( m_results.m_second );
            }

            [[nodiscard]] bool forgets_addresses( ) const noexcept { return m_machine.forgets_addresses( ); }

            [[nodiscard]] std::expected< c_effect_tree, std::string > lift( ) {
                const auto at{ m_vm_entry.function( ) };

                auto first{ m_machine.entered( at ) };

                m_blocks.m_all.push_back(
                    { .m_place = place_t{ at, { }, c_emulator::k_entry_rsp }, .m_entry = std::move( first ) } );
                m_blocks.m_at.emplace( m_blocks.m_all.front( ).m_place, 0 );

                m_work.add( 0, e_news::code );

                while ( const auto b{ m_work.take( ) } ) {
                    if ( !m_blocks[ *b ].m_dropped )
                        run( *b );

                    if ( !m_failure.empty( ) )
                        return std::unexpected( m_failure );

                    if ( m_steps > k_max_steps || m_blocks.size( ) > k_max_blocks )
                        return std::unexpected(
                            std::format( "its code is too long: {} place(s), {} step(s)", m_blocks.size( ), m_steps ) );
                }

                return tree_of( m_arena, m_machine, m_parts, m_blocks, m_results );
            }

            /// @brief after a failure: the hints for the next attempt. the same as before if there is nothing new
            [[nodiscard]] hints_t learned( ) const {
                auto out{ m_hints };

                // a path that does not exist may have caused all the rest
                if ( const auto& call{ m_machine.learned( ) }; call && out.m_no_return.m_sites.insert( *call ).second )
                    return out;

                out.m_halved.insert_range( m_separation.halved( ) );

                out.m_separators   = m_separation.separators( );
                out.m_idle         = m_vm_entry.idle( );
                out.m_shares_early = m_shares_early;

                return out;
            }

            /// @brief see lifted_function_t::m_returns
            [[nodiscard]] const std::set< binary::c_address >& returns( ) const noexcept {
                return m_machine.returns( );
            }

            /// @brief after a success: where the functions that it calls inside of the VM begin there
            [[nodiscard]] std::vector< emulation::inner_entry_t > inner_entries( ) const {
                std::vector< emulation::inner_entry_t > out{ };

                if ( auto own{ m_vm_entry.inner( ) } )
                    out.push_back( *std::move( own ) );

                for ( const auto& [ at, other ] : m_others )
                    if ( auto called{ other.inner( ) } )
                        out.push_back( *std::move( called ) );

                return out;
            }

            /// @brief after a success: see lifted_function_t::m_taken_frames
            [[nodiscard]] std::vector< emulation::taken_frame_t > taken_frames( ) const {
                std::vector< emulation::taken_frame_t > out{ };

                for ( block_index_t b{ }; b < m_blocks.size( ); ++b )
                    for ( const auto& n : m_blocks[ b ].m_nodes )
                        for ( const auto& taken : n.m_taken_frames )
                            add_frame( out, taken );

                return out;
            }

            /// @brief see not_lifted_t::m_is_final
            [[nodiscard]] bool refuses_call( ) const noexcept { return m_machine.refuses_call( ); }

            /// @brief see lifted_function_t::m_meets_others
            [[nodiscard]] bool meets_others( ) const noexcept { return !m_others.empty( ); }

            [[nodiscard]] std::size_t steps( ) const noexcept { return m_steps; }

            [[nodiscard]] std::size_t runs( ) const noexcept { return m_runs; }

        private:
            /// @brief paths that are kept apart may take more or less memory at the same place. what all of them take
            ///        is added
            static void add_frame(
                std::vector< emulation::taken_frame_t >& frames, const emulation::taken_frame_t& taken ) {
                const auto of{
                    []( const emulation::taken_frame_t& f ) { return std::tie( f.m_at, f.m_base, f.m_registers ); } };

                if ( const auto known{ std::ranges::find( frames, of( taken ), of ) }; known != frames.end( ) )
                    known->m_size = std::min( known->m_size, taken.m_size );
                else
                    frames.push_back( taken );
            }

            [[nodiscard]] place_t here( ) {
                const auto& separators{ m_separation.separators( ) };

                place_t out{ .m_rip        = m_machine.rip( ),
                             .m_bytecode   = m_machine.bytecode( ),
                             .m_rsp        = m_machine.rsp( ),
                             .m_shared     = m_machine.shared( ),
                             .m_taken_from = m_machine.reserved( ).m_from,
                             .m_handling   = m_machine.handling( ) };

                // the protector calls its own pieces as if it jumped, and nothing returns from there. a return address
                // inside of the VM keeps paths apart like any other number does
                if ( out.m_bytecode == binary::c_address{ } )
                    out.m_calls = m_machine.open_calls( );

                for ( const auto at : { binary::c_address{ }, out.m_bytecode } )
                    if ( const auto by{ separators.find( { out.m_rip, at } ) }; by != separators.end( ) ) {
                        const auto state{ m_machine.state( ) };

                        for ( const auto& l : by->second )
                            out.m_separators.push_back( m_parts.number_at( state, l ) );
                    }

                return out;
            }

            /// @brief forgets all code that only @p b leads to. it will be found again
            void forget_after( const block_index_t b ) {
                for ( const auto& p : m_blocks[ b ].m_passed )
                    if ( const auto at{ m_passed_by.find( p ) }; at != m_passed_by.end( ) && at->second == b )
                        m_passed_by.erase( at );

                m_blocks[ b ].m_passed.clear( );

                // a block is always made after the one that leads to it
                std::set< block_index_t > gone{ b };

                for ( auto k{ b + 1 }; k < m_blocks.size( ); ++k ) {
                    auto& o{ m_blocks[ k ] };

                    if ( o.m_dropped || o.m_meeting || !o.m_before || !gone.contains( *o.m_before ) )
                        continue;

                    gone.insert( k );

                    drop( k );
                }
            }

            void drop( const block_index_t k ) {
                auto& o{ m_blocks[ k ] };

                for ( const auto& p : o.m_passed )
                    if ( const auto at{ m_passed_by.find( p ) }; at != m_passed_by.end( ) && at->second == k )
                        m_passed_by.erase( at );

                m_blocks.m_at.erase( o.m_place );

                o = { .m_dropped = true };
            }

            /// @brief the code of one block while it is followed
            struct run_t {
                block_index_t         m_block{ };
                std::vector< node_t > m_nodes{ };
                std::vector< side_t > m_sides{ };
                bool                  m_again{ }; ///< it goes through the same place twice, so it has to end there
            };

            /// @brief runs the code of @p b up to the next places
            void run( const block_index_t b ) {
                forget_after( b );

                ++m_runs;

                run_t r{ .m_block = b };

                r.m_nodes.resize( 1 );
                r.m_sides.push_back( { 0, m_blocks[ b ].m_entry } );

                while ( !r.m_again && m_failure.empty( ) && !r.m_sides.empty( ) ) {
                    auto side{ std::move( r.m_sides.back( ) ) };

                    r.m_sides.pop_back( );

                    follow( r, std::move( side ) );
                }

                if ( !m_failure.empty( ) )
                    return;

                if ( r.m_again ) {
                    cut( b );
                    return;
                }

                m_blocks[ b ].m_nodes = std::move( r.m_nodes );

                // the first side of a decision is run last. this way paths join before the code behind the join is run
                for ( std::size_t n{ }; n < m_blocks[ b ].m_nodes.size( ); ++n ) {
                    if ( m_blocks[ b ].m_nodes[ n ].m_end == node_t::e_end::arrival )
                        arrive( b, n );

                    // this may add blocks, and then the others move in memory
                    for ( std::size_t c{ }; c < m_blocks[ b ].m_nodes[ n ].m_caught.size( ); ++c ) {
                        const auto caught{ m_blocks[ b ].m_nodes[ n ].m_caught[ c ] };

                        arrive_thrown( caught.m_place, caught.m_state );
                    }
                }
            }

            /// @brief follows @p side to its end
            void follow( run_t& r, side_t side ) {
                std::vector< effect_t > effects{ };
                const auto              n{ side.m_node };

                m_machine.resume( std::move( side.m_state ), effects );

                auto at_place{ side.m_at_place };

                // a side may go straight to the next decision. so this is checked before each step, not only after one
                do {
                    if ( ++m_steps > k_max_steps
                         || r.m_nodes.size( ) > k_max_nodes
                         || m_arena.size( ) - m_expressions_before > k_max_expressions ) {
                        fail( r.m_nodes[ n ], "its code is too long" );
                        break;
                    }
                } while ( go_on( r, n, std::exchange( at_place, false ), effects ) );

                auto& node{ r.m_nodes[ n ] };

                if ( node.m_end == node_t::e_end::failed ) {
                    m_failure = node.m_why;

                    if ( m_machine.blamed( ) != k_none )
                        m_separation.separate_paths( m_machine.blamed( ), r.m_block );

                    const auto& from{ m_blocks[ r.m_block ].m_place };

                    m_log.debug( "blocks: at {:#x}, bytecode {:#x}: {}", from.m_rip, from.m_bytecode, m_failure );
                }

                node.m_effects = std::move( effects );

                for ( auto& c : node.m_caught )
                    c.m_place = place_of( c.m_state );
            }

            static void fail( node_t& node, std::string why ) {
                node.m_end = node_t::e_end::failed;
                node.m_why = std::move( why );
            }

            /// @brief no input leads to @p node
            static void never( node_t& node ) {
                node.m_end  = node_t::e_end::ended;
                node.m_trap = arch::e_trap::undefined;
            }

            /// @brief one more instruction on the path of node @p n. false if the node ends before it, then the node
            ///        says how
            [[nodiscard]] bool go_on(
                run_t& r, const std::size_t n, const bool at_place, std::vector< effect_t >& effects ) {
                if ( ends( r, n ) )
                    return false;

                m_machine.go_on_in_function( );

                const auto jumped{ m_machine.jumped( ) };

                if ( jumped && enters_vm( r, n, effects ) )
                    return r.m_nodes[ n ].m_end != node_t::e_end::failed;

                if ( jumped || at_place ) {
                    // this has to be decided before the paths join, afterwards it is not known where the VM goes on
                    if ( !m_machine.open( ).empty( ) && !passes_on( n ) ) {
                        decide( r, n, choice_t{ m_machine.open( ).front( ) }, true );
                        return false;
                    }

                    if ( stop_here( r, n ) )
                        return false;
                }

                const auto* const dec{ m_machine.fetch( ) };

                if ( dec == nullptr ) {
                    fail( r.m_nodes[ n ], std::format( "there is no code at {:#x}", m_machine.rip( ) ) );
                    return false;
                }

                while ( const auto c{ m_machine.undecided( *dec ) } ) {
                    // there is no value left. the decisions on this path contradict each other, so no input leads here
                    if ( c->m_values.empty( ) ) {
                        never( r.m_nodes[ n ] );
                        return false;
                    }

                    if ( c->m_values.size( ) != 1 || c->m_is_cut ) {
                        decide( r, n, *c );
                        return false;
                    }

                    m_machine.resume( m_machine.decide( m_machine.state( ), *c, 0 ), effects );
                }

                m_machine.step( *dec );

                if ( const auto& taken{ m_machine.taken_frame( ) } )
                    r.m_nodes[ n ].m_taken_frames.push_back( *taken );

                take_caught( r.m_nodes[ n ] );

                return true;
            }

            /// @brief notes where the function goes on if the last effects of @p n throw
            void take_caught( node_t& n ) {
                for ( auto& [ effect, state ] : m_machine.take_caught( ) )
                    n.m_caught.push_back( { .m_effect = effect, .m_state = std::move( state ) } );
            }

            /// @brief the place that @p state is at. the machine is left in that state
            [[nodiscard]] place_t place_of( const state_t& state ) {
                std::vector< effect_t > none{ };

                m_machine.resume( state, none );

                return here( );
            }

            /// @brief checks whether the bytecode of a function begins here. if the path of node @p n comes back to its
            ///        own beginning or to that of another function, this is a call. true if there was one, it is done
            ///        then
            [[nodiscard]] bool enters_vm( run_t& r, const std::size_t n, std::vector< effect_t >& effects ) {
                if ( m_machine.bytecode( ) == binary::c_address{ } )
                    return false;

                // the VM may look at its computer before the function itself begins
                if ( m_begins_at
                     && !m_vm_entry.is_known( )
                     && *m_begins_at != std::pair{ m_machine.rip( ), m_machine.bytecode( ) } )
                    return false;

                const auto is_own{ m_vm_entry.is_at( m_machine.rip( ), m_machine.bytecode( ) ) };
                const auto is_first{ r.m_block == 0 && n == 0 && only_looks( effects ) };

                if ( !std::exchange( m_in_vm, true ) || ( is_first && is_own ) ) {
                    if ( is_first )
                        m_machine.resume( m_vm_entry.begin( m_machine.state( ) ), effects );

                    return false;
                }

                if ( !m_calling && !is_own )
                    return false;

                auto* const entry{ is_own ? &m_vm_entry : other_entry( ) };

                if ( entry == nullptr )
                    return false;

                const auto call{ entry->call( m_machine.state( ) ) };

                if ( !call && call.error( ) == k_none )
                    return false;

                // taken for a part of the function, this would never end
                if ( !m_calling ) {
                    fail( r.m_nodes[ n ], "it calls itself" );
                    return true;
                }

                if ( !call ) {
                    // none of the paths has a number there, so this is no return address
                    if ( !m_separation.separate_paths( call.error( ), r.m_block ) )
                        return false;

                    // paths have joined before that make different calls here
                    fail( r.m_nodes[ n ], "it makes one call inside the VM from more than one place" );

                    return true;
                }

                // another function is not looked into. if what it needs were not there, the program itself would not
                // work
                if ( const auto is_as_known{ entry->admits( *call ) }; is_own && !is_as_known ) {
                    fail( r.m_nodes[ n ], "it calls itself" );
                    return true;
                }

                m_machine.call_inside( entry->function( ), call->m_gpr );

                take_caught( r.m_nodes[ n ] );

                return true;
            }

            /// @brief the other function whose bytecode begins here. null if there is none
            [[nodiscard]] c_vm_entry* other_entry( ) {
                if ( m_known == nullptr )
                    return nullptr;

                const auto function{ m_known->at( m_machine.rip( ), m_machine.bytecode( ) ) };

                if ( !function || *function == m_vm_entry.function( ) || is_handler( *function ) )
                    return nullptr;

                if ( const auto known{ m_others.find( *function ) }; known != m_others.end( ) )
                    return &known->second;

                c_static_machine machine{ m_arena, m_image, nullptr, { } };

                auto path{ path_to_vm( machine, *function ) };

                if ( !path )
                    return nullptr;

                auto& out{ m_others.try_emplace( *function, m_arena, m_machine, *function, std::set< location_t >{ } )
                               .first->second };

                std::ignore = out.begin( std::move( path->m_state ) );

                return &out;
            }

            /// @brief whether an exception leads to @p at. windows runs a handler like a function, but here it is a
            ///        part of this one
            [[nodiscard]] bool is_handler( const binary::c_address at ) const {
                return std::ranges::any_of( m_blocks.m_at | std::views::keys, [ at ]( const place_t& p ) {
                    return p.m_rip == at && !p.m_handling.empty( );
                } );
            }

            /// @brief whether the path of node @p n ends here: the function is over, or the path cannot be followed
            [[nodiscard]] bool ends( run_t& r, const std::size_t n ) {
                auto& node{ r.m_nodes[ n ] };

                if ( !m_machine.error( ).empty( ) ) {
                    fail( node, m_machine.error( ) );
                    return true;
                }

                if ( m_machine.ended_by( ) != arch::e_trap::none ) {
                    node.m_end   = node_t::e_end::ended;
                    node.m_trap  = m_machine.ended_by( );
                    node.m_state = m_machine.state( );

                    return true;
                }

                if ( !m_machine.returned( ) )
                    return false;

                node.m_end   = node_t::e_end::returned;
                node.m_state = m_machine.state( );

                if ( const auto lost{ m_parts.not_restored( node.m_state ) } ) {
                    constexpr std::size_t k_max_shown{ 300 };

                    const auto has{ node.m_state.m_gpr[ *lost ] };

                    m_failure = std::format(
                        "it does not restore {}: {}", arch::k_gpr_names[ *lost ], m_arena.print( has, k_max_shown ) );

                    m_separation.separate_paths( has, r.m_block );
                }
                else if ( node.m_state.m_x87.front( ) != k_none ) {
                    m_failure = "it leaves something on the x87 stack";
                }

                return true;
            }

            /// @brief a chain of decisions for the values of @p c. each side becomes a node that has to be followed
            /// @param at_place paths may join here. the decision comes first, and then the sides look for that
            void decide( run_t& r, std::size_t n, const choice_t& c, const bool at_place = false ) {
                const auto state{ m_machine.state( ) };

                const auto asked{ c.m_values.size( ) - ( c.m_is_cut ? 0U : 1U ) };

                if ( c.m_is_cut )
                    m_log.debug(
                        "blocks: at {:#x}, bytecode {:#x}: a table of {} entries, and nothing says so", state.m_rip,
                        state.m_bytecode, asked );

                for ( std::size_t v{ }; v < asked; ++v ) {
                    const auto yes{ r.m_nodes.size( ) };

                    r.m_nodes.resize( yes + 2 );

                    auto& node{ r.m_nodes[ n ] };

                    node.m_end       = node_t::e_end::decision;
                    node.m_condition = m_machine.equals( c.m_of, c.m_values[ v ] );
                    node.m_yes       = yes;
                    node.m_no        = yes + 1;

                    r.m_sides.push_back( { yes, m_machine.decide( state, c, v ), at_place } );

                    n = yes + 1;
                }

                if ( c.m_is_cut )
                    never( r.m_nodes[ n ] );
                else
                    r.m_sides.push_back( { n, m_machine.decide( state, c, asked ), at_place } );
            }

            /// @brief whether the path of node @p n just goes on through this place: it has decided nothing yet, and no
            ///        other path was here
            [[nodiscard]] bool passes_on( const std::size_t n ) {
                const auto p{ here( ) };

                return n == 0 && !m_blocks.m_at.contains( p ) && !m_passed_by.contains( p );
            }

            /// @brief whether the path ends at this place: other paths come here too, or something was decided on the
            ///        way
            [[nodiscard]] bool stop_here( run_t& r, const std::size_t n ) {
                auto       p{ here( ) };
                const auto known{ m_blocks.m_at.contains( p ) };

                if ( m_machine.open_calls( ).size( ) > k_max_open_calls ) {
                    fail( r.m_nodes[ n ], "it calls itself" );
                    return true;
                }

                if ( !known && n == 0 ) {
                    const auto [ at, is_new ]{ m_passed_by.emplace( p, r.m_block ) };

                    if ( is_new ) {
                        m_blocks[ r.m_block ].m_passed.push_back( std::move( p ) );
                        return false;
                    }

                    // this path or another one went through here before. both of them have to end here now
                    const auto by{ at->second };

                    m_passed_by.erase( at );

                    meet( p, m_machine.state( ) );

                    if ( by == r.m_block )
                        r.m_again = true;
                    else
                        cut( by );
                }

                auto& node{ r.m_nodes[ n ] };

                node.m_end   = node_t::e_end::arrival;
                node.m_place = std::move( p );
                node.m_state = m_machine.state( );

                return true;
            }

            block_index_t add( block_t block ) {
                const auto b{ m_blocks.size( ) };

                m_blocks.m_at.emplace( block.m_place, b );

                if ( count_alike( block.m_place ) > k_max_alike )
                    m_failure = std::format( "it loops at {:#x} without an end in sight", block.m_place.m_rip );

                const auto& p{ block.m_place };
                auto&       depths{ m_depths[ { p.m_rip, p.m_bytecode } ] };

                if ( depths.insert( p.m_rsp ).second && depths.size( ) > k_max_depths )
                    m_failure = std::format( "it goes down its stack at {:#x} without an end in sight", p.m_rip );

                m_blocks.m_all.push_back( std::move( block ) );

                return b;
            }

            /// @brief how many places differ from @p p only in their separators
            [[nodiscard]] std::size_t count_alike( const place_t& p ) const {
                if ( p.m_separators.empty( ) )
                    return 1;

                const auto same{ []( const place_t& o ) {
                    return std::tie( o.m_rip, o.m_bytecode, o.m_rsp, o.m_shared, o.m_taken_from, o.m_handling );
                } };

                auto first{ p };

                first.m_separators.clear( );
                first.m_calls.clear( );

                std::size_t out{ };

                for ( auto at{ m_blocks.m_at.lower_bound( first ) };
                      at != m_blocks.m_at.end( ) && same( at->first ) == same( p ); ++at )
                    ++out;

                return out;
            }

            /// @brief looks whether paths also join at a place like @p p where only another part of the stack is
            ///        shared. all the code behind it would exist twice then. if that part is shared from the beginning,
            ///        all of them join at the same place
            void compare_shared( const place_t& p ) {
                const auto like{ []( const place_t& o ) { return std::tie( o.m_rip, o.m_bytecode, o.m_rsp ); } };

                auto first{ p };

                first.m_shared     = { };
                first.m_taken_from = { };
                first.m_handling.clear( );
                first.m_separators.clear( );
                first.m_calls.clear( );

                const auto before{ m_shares_early };
                auto       all{ before };

                for ( auto at{ m_blocks.m_at.lower_bound( first ) };
                      at != m_blocks.m_at.end( ) && like( at->first ) == like( p ); ++at )
                    if ( const auto& shared{ at->first.m_shared };
                         shared != p.m_shared && m_blocks[ at->second ].m_meeting )
                        all = all.with( shared ).with( p.m_shared );

                // where the shared part of the frame begins is only chosen once
                if ( before.m_from == binary::c_address{ } )
                    m_shares_early.m_from = all.m_from;

                m_shares_early.m_arguments = all.m_arguments;

                if ( m_shares_early != before )
                    m_failure = std::format(
                        "paths join at {:#x}, and others may see the frame on some of them only", p.m_rip );
            }

            /// @brief has @p b run again, because another path came to a place that it goes through. it has to end
            ///        there. until it does, both seem to go through everything behind that place, and it would be cut
            ///        at every jump
            void cut( const block_index_t b ) { m_work.add( b, e_news::code ); }

            /// @brief makes a new join of @p p, with @p state as the first one to come
            void meet( const place_t& p, const state_t& state ) {
                run_from(
                    add( { .m_place = p, .m_parts = m_parts.parts_of( state ), .m_meeting = true } ), state,
                    e_news::code );
                compare_shared( p );
            }

            /// @brief has @p b run from what is known there, with the rsp of @p like
            void run_from( const block_index_t b, const state_t& like, const e_news news ) {
                m_blocks[ b ].m_entry = m_parts.entry_of( m_blocks[ b ], like );

                m_work.add( b, news );
            }

            /// @brief an exception leads to @p p, the beginning of a handler. a handler always is a block of its own
            void arrive_thrown( const place_t& p, const state_t& state ) {
                if ( !m_blocks.at( p ) )
                    meet( p, state );

                if ( const auto q{ *m_blocks.at( p ) }; const auto news{ m_parts.absorb( m_blocks[ q ], state ) } )
                    run_from( q, state, *news );
            }

            /// @brief leaf @p n of @p b comes to a place
            void arrive( const block_index_t b, const std::size_t n ) {
                const auto p{ m_blocks[ b ].m_nodes[ n ].m_place };
                const auto at{ m_blocks.m_at.find( p ) };

                if ( at == m_blocks.m_at.end( ) ) {
                    if ( const auto by{ m_passed_by.find( p ) }; by != m_passed_by.end( ) ) {
                        const auto other{ by->second };

                        m_passed_by.erase( by );

                        meet( p, m_blocks[ b ].m_nodes[ n ].m_state );
                        cut( other );

                        return;
                    }

                    m_work.add(
                        add( { .m_place = p, .m_entry = m_blocks[ b ].m_nodes[ n ].m_state, .m_before = b } ),
                        e_news::code );

                    return;
                }

                const auto  q{ at->second };
                const auto& state{ m_blocks[ b ].m_nodes[ n ].m_state };

                if ( !m_blocks[ q ].m_meeting ) {
                    if ( q == 0 )
                        m_blocks[ q ].m_entry.m_rip = p.m_rip;

                    auto& block{ m_blocks[ q ] };

                    block.m_meeting = true;
                    block.m_before.reset( );
                    block.m_parts = m_parts.parts_of( block.m_entry );

                    std::ignore = m_parts.absorb( block, state );

                    run_from( q, block.m_entry, e_news::values );
                    compare_shared( p );
                }
                else if ( const auto news{ m_parts.absorb( m_blocks[ q ], state ) } ) {
                    run_from( q, state, *news );
                }
            }

            symbolic::c_arena&                        m_arena;
            const emulation::c_program&               m_image;
            const c_vm_functions*                     m_known{ }; ///< see manner_t::m_others
            hints_t                                   m_hints{ };
            c_static_machine                          m_machine;
            blocks_t                                  m_blocks{ };
            c_parts                                   m_parts;
            c_separation                              m_separation;
            c_vm_entry                                m_vm_entry;
            std::optional< vm_place_t >               m_begins_at{ }; ///< see beginning_of
            std::map< binary::c_address, c_vm_entry > m_others{ };    ///< the functions it calls inside of the VM
            bool                                      m_in_vm{ };     ///< some path has come to the bytecode
            bool                                      m_calling{ };   ///< calls become effects
            results_t                                 m_results{ };   ///< that callers look at
            std::string                               m_failure{ };
            std::size_t                        m_expressions_before{ }; ///< the size of the arena at the beginning
            diagnostics::c_journal&            m_log;
            shared_t                           m_shares_early{ };
            std::map< place_t, block_index_t > m_passed_by{ };

            /// the stack pointers at each place in the bytecode
            std::map< std::pair< binary::c_address, binary::c_address >, std::set< binary::c_address > > m_depths{ };
            c_work_list                                                                                  m_work{ };
            std::size_t                                                                                  m_steps{ };
            std::size_t                                                                                  m_runs{ };
        };

    } // namespace

    std::expected< std::unique_ptr< lifted_function_t >, not_lifted_t > lift(
        const emulation::c_program& image,
        const binary::c_rva         rva,
        vmprotect::c_callees* const callees,
        diagnostics::c_journal&     log,
        const manner_t&             manner ) {
        hints_t     hints{ };
        std::size_t steps{ };
        auto        meets_others{ false };

        if ( callees != nullptr )
            hints.m_no_return.m_names = callees->never_return( );

        const auto begins_at{ beginning_of( image, image.address_of( rva ) ) };

        for ( std::size_t tries{ 1 };; ++tries ) {
            const auto begun{ std::chrono::steady_clock::now( ) };
            auto       out{ std::make_unique< lifted_function_t >( ) };
            c_lifter   lifter{ out->m_arena, image, image.address_of( rva ), callees, manner, begins_at, hints, log };
            auto       tree{ lifter.lift( ) };

            steps += lifter.steps( );

            meets_others = meets_others || lifter.meets_others( );

            log.debug(
                "blocks, try {}: {} step(s) in {} run(s), {} node(s), {:.1f} s", tries, lifter.steps( ), lifter.runs( ),
                out->m_arena.size( ), diagnostics::profile::ms_since( begun ) / 1000.0 );

            if ( tree ) {
                out->m_tree              = *std::move( tree );
                out->m_inner_entries     = lifter.inner_entries( );
                out->m_taken_frames      = lifter.taken_frames( );
                out->m_forgets_addresses = lifter.forgets_addresses( );
                out->m_meets_others      = meets_others;
                out->m_returns           = lifter.returns( );
                out->m_comes_back        = out->m_returns;
                out->m_unwinder          = vmprotect::unwinder_of( image, rva );

                for ( const auto& last : hints.m_no_return.m_sites )
                    out->m_comes_back.erase( last.m_returns_to );

                model::drop_idle_decisions( out->m_arena, out->m_tree );

                return out;
            }

            auto learned{ lifter.learned( ) };

            if ( learned == hints || steps > k_max_steps_in_all )
                return std::unexpected( not_lifted_t{ std::move( tree.error( ) ), lifter.refuses_call( ) } );

            hints = std::move( learned );
        }
    }

} // namespace devmp::devirt::recovery::blocks
