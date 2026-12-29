#include "transitions.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "arch/x64/decoder.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/loops/liveness.hpp"
#include "devirt/recovery/loops/positions.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using done_t = std::expected< void, loop_refusal_t >;

        constexpr std::size_t k_max_cuts{ 16 };

        [[nodiscard]] std::unexpected< loop_refusal_t > refused(
            std::string why, const e_loop_refusal kind = e_loop_refusal::not_modelled ) {
            return std::unexpected( loop_refusal_t{ kind, std::move( why ) } );
        }

        /// @brief whether they are the same except for how often they were seen
        [[nodiscard]] bool alike( const transition_t& a, const transition_t& b ) {
            return a.m_from == b.m_from && a.m_to == b.m_to && a.m_condition == b.m_condition && a.m_next == b.m_next;
        }

        /// @brief both halves of every register that an SSE instruction of the run names. a native function that the VM
        ///        calls may keep the state of its loop there, the handlers never use them
        [[nodiscard]] std::set< std::uint8_t > vector_halves( const emulation::c_steps& steps ) {
            std::set< std::uint8_t > out{ };

            for ( std::uint32_t code{ }; code < steps.codes( ); ++code ) {
                const auto instruction{ arch::x64::decode( steps.code_bytes( code ) ) };

                if ( !instruction || instruction->m_vector == arch::x64::e_vector_op::none )
                    continue;

                for ( const auto& o : instruction->operands( ) )
                    if ( const auto xmm{ o.m_register.xmm( ) } )
                        for ( const auto half : { 0, 1 } )
                            out.insert( static_cast< std::uint8_t >( model::k_xmm_base + 2 * *xmm + half ) );
            }

            return out;
        }

        class c_machine_builder {
        public:
            c_machine_builder(
                symbolic::c_arena&              arena,
                const emulation::c_program&     image,
                const emulation::call_result_t& run,
                const loop_options_t&           options,
                const machine_model_t* const    known )
                : m_arena{ arena },
                  m_image{ image },
                  m_run{ run },
                  m_options{ options },
                  m_known{ known } {}

            [[nodiscard]] std::expected< machine_model_t, loop_refusal_t > build( );

        private:
            /// @brief cuts the run so that nothing repeats between two cuts
            [[nodiscard]] done_t find_cuts( );

            [[nodiscard]] done_t find_parts( const c_cut_run& cut );

            /// @brief adds @p cells to the state of cut point @p c, unless the other machine has them there already
            [[nodiscard]] done_t add_cells(
                std::size_t c, const std::vector< cell_t >& cells, const std::string& prefix );

            /// @brief decides which parts are constants, until a piece changes one of them (c_cut_run::follow)
            void find_constants( const c_cut_run& cut );

            void add_transitions( const c_cut_run& cut );

            /// @brief cut point @p c of the other machine, if it has that
            [[nodiscard]] const cut_point_t* known_cut( const std::size_t c ) const {
                return m_known != nullptr && c < m_known->m_cuts.size( ) ? &m_known->m_cuts[ c ] : nullptr;
            }

            symbolic::c_arena&              m_arena;
            const emulation::c_program&     m_image;
            const emulation::call_result_t& m_run;
            const loop_options_t&           m_options;
            const machine_model_t*          m_known;
            machine_model_t                 m_out{ };

            /// where the run is cut: the cut point and the step, in order
            std::vector< std::pair< std::size_t, std::size_t > > m_at{ };
        };

        std::expected< machine_model_t, loop_refusal_t > c_machine_builder::build( ) {
            if ( auto found{ find_cuts( ) }; !found )
                return std::unexpected( std::move( found.error( ) ) );

            m_out.m_entry = m_at.front( ).first;
            m_out.m_steps = m_at.size( ) - 1;

            c_cut_run cut{ m_arena, m_image, m_run, m_options,
                           m_at | std::views::transform( [ this ]( const auto& at ) {
                               return c_cut_run::piece_t{ .m_first = at.second,
                                                          .m_state = &m_out.m_cuts[ at.first ].m_vars };
                           } ) | std::ranges::to< std::vector >( ) };

            return find_parts( cut )
                .and_then( [ & ] { return cut.replay_prefix( ); } )
                .and_then( [ & ]( const replay::result_t& prefix ) {
                    m_out.m_entry_path = cut.enter( prefix );

                    find_constants( cut );

                    return cut.follow( );
                } )
                .and_then( [ & ] { return cut.exit( ); } )
                .and_then( [ & ]( model::exit_t exit ) {
                    exit.m_from = m_at.back( ).first;

                    m_out.m_exits.push_back( std::move( exit ) );

                    add_transitions( cut );

                    mark_live( m_arena, m_out );

                    return cut.check( );
                } )
                .and_then( [ & ] {
                    return cut.check( run_machine_model( m_arena, m_out, cut.inputs( ), cut.max_rounds( ) ) );
                } )
                .transform( [ this ] { return std::move( m_out ); } );
        }

        done_t c_machine_builder::find_cuts( ) {
            const auto positions{ positions_of( m_image, m_run ) };

            if ( !positions )
                return refused( positions.error( ) );

            std::set< position_t > cuts{ };

            if ( m_known != nullptr )
                for ( const auto& cut : m_known->m_cuts ) {
                    cuts.insert( cut.m_position );
                    m_out.m_cuts.push_back( { .m_position = cut.m_position, .m_rsp = cut.m_rsp } );
                }

            while ( const auto repeated{ uncut_repeat( *positions, cuts ) } ) {
                cuts.insert( *repeated );

                if ( cuts.size( ) > k_max_cuts )
                    return refused( std::format( "there are more than {} loops", k_max_cuts ) );
            }

            for ( const auto& [ position, step ] : *positions ) {
                if ( !cuts.contains( position ) )
                    continue;

                const auto rsp{ m_run.m_steps[ step ].rsp( ) };
                const auto c{ static_cast< std::size_t >(
                    std::ranges::find( m_out.m_cuts, position, &cut_point_t::m_position ) - m_out.m_cuts.begin( ) ) };

                if ( c == m_out.m_cuts.size( ) )
                    m_out.m_cuts.push_back( { .m_position = position, .m_rsp = rsp } );
                else if ( m_out.m_cuts[ c ].m_rsp != rsp )
                    return refused( "the stack pointer is not the same in every round" );

                m_at.emplace_back( c, step );
            }

            if ( m_at.empty( ) )
                return refused( "no position repeats", e_loop_refusal::no_loop );

            return { };
        }

        done_t c_machine_builder::find_parts( const c_cut_run& cut ) {
            const auto halves{ vector_halves( m_run.m_steps ) };

            // all cut points get the memory of all pieces. what a piece does not touch then stays a symbol there, and
            // is not taken for the value it happens to have
            const auto cells{ cut.cells( ) };

            for ( std::size_t c{ }; c < m_out.m_cuts.size( ); ++c ) {
                const auto prefix{ std::format( "h{}.S.", c ) };
                auto&      vars{ m_out.m_cuts[ c ].m_vars };

                if ( const auto* const known{ known_cut( c ) } )
                    for ( const auto& s : known->m_vars )
                        vars.push_back(
                            { .m_is_register = s.m_is_register,
                              .m_register    = s.m_register,
                              .m_address     = s.m_address,
                              .m_size        = s.m_size,
                              .m_name        = s.m_name } );
                else
                    vars = register_parts( prefix );

                for ( const auto half : halves )
                    if ( auto part{ register_part( half, prefix ) };
                         !std::ranges::contains( vars, part.m_name, &state_var_t::m_name ) )
                        vars.push_back( std::move( part ) );

                if ( auto added{ add_cells( c, cells, prefix ) }; !added )
                    return added;
            }

            return { };
        }

        done_t c_machine_builder::add_cells(
            const std::size_t c, const std::vector< cell_t >& cells, const std::string& prefix ) {
            const auto* const known{ known_cut( c ) };

            auto& cut{ m_out.m_cuts[ c ] };

            for ( const auto& cell : cells ) {
                const auto shares_bytes{ [ & ]( const state_var_t& s ) {
                    return !s.m_is_register && binary::overlaps( s.m_address, s.m_size, cell.m_address, cell.m_size );
                } };

                if ( known != nullptr )
                    if ( const auto there{ std::ranges::find_if( known->m_vars, shares_bytes ) };
                         there != known->m_vars.end( ) ) {
                        if ( there->cell( ) == cell )
                            continue;

                        return refused(
                            std::format( "the memory at {:#x} is not divided as in an earlier run", cell.m_address ) );
                    }

                cut.m_vars.push_back( cell_part( cell, cut.m_rsp, prefix ) );
            }

            return { };
        }

        void c_machine_builder::find_constants( const c_cut_run& cut ) {
            for ( std::size_t c{ }; c < m_out.m_cuts.size( ); ++c ) {
                const auto* const known{ known_cut( c ) };

                auto& vars{ m_out.m_cuts[ c ].m_vars };

                for ( std::size_t v{ }; v < vars.size( ); ++v ) {
                    auto& s{ vars[ v ] };

                    // the trace has no values of these
                    if ( s.is_xmm( ) )
                        continue;

                    const auto* const other{ known != nullptr && v < known->m_vars.size( ) ? &known->m_vars[ v ]
                                                                                           : nullptr };

                    // this run cannot tell
                    if ( other != nullptr && !cut.is_seen( vars, v ) ) {
                        s.m_constant = other->m_constant;
                        s.m_value    = other->m_value;
                        continue;
                    }

                    const auto value{ cut.common_value( vars, v ) };

                    s.m_constant = value
                                && ( c != m_out.m_entry || m_arena.constant_of( s.m_initial ) == value )
                                && ( other == nullptr || ( other->m_constant && other->m_value == value ) );
                    s.m_value    = value.value_or( 0 );
                }
            }
        }

        void c_machine_builder::add_transitions( const c_cut_run& cut ) {
            for ( std::size_t i{ }; i + 1 < m_at.size( ); ++i ) {
                const auto&  piece{ cut.pieces( )[ i ] };
                transition_t t{ .m_from      = m_at[ i ].first,
                                .m_to        = m_at[ i + 1 ].first,
                                .m_condition = piece.m_path,
                                .m_next      = piece.m_next,
                                .m_observed  = 1 };

                const auto known{ std::ranges::find_if( m_out.m_transitions, [ & ]( const transition_t& other ) {
                    return alike( t, other );
                } ) };

                if ( known != m_out.m_transitions.end( ) )
                    ++known->m_observed;
                else
                    m_out.m_transitions.push_back( std::move( t ) );
            }
        }

    } // namespace

    std::expected< machine_model_t, loop_refusal_t > recover_machine_model(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& run,
        const loop_options_t&           options,
        const machine_model_t* const    known ) {
        return c_machine_builder{ arena, image, run, options, known }.build( );
    }

    bool same_layout( const machine_model_t& a, const machine_model_t& b ) {
        const auto same_part{ []( const state_var_t& x, const state_var_t& y ) {
            return x.m_name == y.m_name
                && x.m_is_register == y.m_is_register
                && x.m_register == y.m_register
                && x.cell( ) == y.cell( )
                && x.m_constant == y.m_constant
                && ( !x.m_constant || x.m_value == y.m_value );
        } };

        return std::ranges::equal( a.m_cuts, b.m_cuts, [ & ]( const cut_point_t& x, const cut_point_t& y ) {
            return x.m_position == y.m_position
                && x.m_rsp == y.m_rsp
                && std::ranges::equal( x.m_vars, y.m_vars, same_part );
        } );
    }

    void pool_machines( const symbolic::c_arena& arena, const std::span< machine_model_t* const > machines ) {
        std::vector< transition_t >  transitions{ };
        std::vector< model::exit_t > exits{ };

        for ( const auto* const m : machines ) {
            for ( const auto& t : m->m_transitions ) {
                const auto known{ std::ranges::find_if( transitions, [ & ]( const transition_t& other ) {
                    return alike( t, other );
                } ) };

                if ( known != transitions.end( ) )
                    known->m_observed = std::max( known->m_observed, t.m_observed );
                else
                    transitions.push_back( t );
            }

            for ( const auto& x : m->m_exits )
                if ( !std::ranges::contains( exits, x ) )
                    exits.push_back( x );
        }

        for ( auto* const m : machines ) {
            m->m_transitions = transitions;
            m->m_exits       = exits;

            mark_live( arena, *m );
        }
    }

} // namespace devmp::devirt::recovery
