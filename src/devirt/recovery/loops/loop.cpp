#include "loop.hpp"

#include <algorithm>
#include <format>
#include <map>
#include <ranges>
#include <set>
#include <string>
#include <string_view>
#include <utility>

#include "arch/registers.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/loops/liveness.hpp"

namespace devmp::devirt::recovery {

    namespace {

        /// a position has to repeat that often to be taken for the head of a loop
        constexpr std::size_t k_min_rounds{ 2 };

        [[nodiscard]] std::unexpected< loop_refusal_t > refused(
            std::string why, const e_loop_refusal kind = e_loop_refusal::not_modelled ) {
            return std::unexpected( loop_refusal_t{ kind, std::move( why ) } );
        }

        [[nodiscard]] std::vector< position_t > positions_in( const std::span< const position_at_t > part ) {
            return part | std::views::transform( &position_at_t::m_position ) | std::ranges::to< std::vector >( );
        }

        [[nodiscard]] bool has_repeats( const std::span< const position_at_t > part ) {
            auto positions{ positions_in( part ) };

            std::ranges::sort( positions );

            return std::ranges::adjacent_find( positions ) != positions.end( );
        }

        /// @brief decides which parts are constants, until a round changes one of them (c_cut_run::follow)
        void find_constants(
            const symbolic::c_arena&  arena,
            const c_cut_run&          run,
            loop_model_t&             loop,
            const loop_model_t* const known ) {
            std::set< std::string_view > variables{ };

            if ( known != nullptr )
                for ( const auto& s : known->m_vars )
                    if ( !s.m_constant )
                        variables.insert( s.m_name );

            for ( std::size_t v{ }; v < loop.m_vars.size( ); ++v ) {
                auto&      s{ loop.m_vars[ v ] };
                const auto value{ arena.constant_of( s.m_initial ) };

                s.m_constant = value && run.common_value( loop.m_vars, v ) == value && !variables.contains( s.m_name );
                s.m_value    = value.value_or( 0 );
            }
        }

        /// @brief the different ways that the rounds of a loop go
        [[nodiscard]] std::vector< loop_path_t > paths_of( const std::span< const c_cut_run::piece_t > rounds ) {
            std::vector< loop_path_t > out{ };

            for ( const auto& round : rounds ) {
                const auto same{ std::ranges::find_if( out, [ & ]( const loop_path_t& p ) {
                    return p.m_continue == round.m_path && p.m_next == round.m_next;
                } ) };

                if ( same != out.end( ) ) {
                    ++same->m_observed;
                    continue;
                }

                out.push_back(
                    { .m_continue     = round.m_path,
                      .m_next         = round.m_next,
                      .m_observed     = 1,
                      .m_address_pins = round.m_replay->m_result.m_address_pins,
                      .m_target_pins  = round.m_replay->m_result.m_target_pins } );
            }

            return out;
        }

    } // namespace

    std::expected< loop_head_t, loop_refusal_t > find_loop_head(
        const std::span< const position_at_t > positions, const std::optional< position_t >& known ) {
        std::map< position_t, std::vector< std::size_t > > places{ };

        for ( std::size_t i{ }; i < positions.size( ); ++i )
            places[ positions[ i ].m_position ].push_back( i );

        // the most frequent one, and the first of them if there are several
        const auto head{ known ? places.find( *known ) : std::ranges::max_element( places, { }, []( const auto& p ) {
            return std::pair{ p.second.size( ), ~p.second.front( ) };
        } ) };

        if ( head == places.end( ) )
            return refused(
                known ? "it does not come to the known loop" : "no position repeats", e_loop_refusal::no_loop );

        const auto& at{ head->second };
        const auto  rounds{ at.size( ) - 1 };

        if ( !known && rounds < k_min_rounds )
            return refused(
                std::format( "no position repeats more than {} time(s)", rounds ), e_loop_refusal::no_loop );

        std::set< std::vector< position_t > > bodies{ };

        for ( const auto [ from, to ] : at | std::views::pairwise ) {
            const auto round{ positions.subspan( from, to - from ) };

            if ( has_repeats( round ) )
                return refused( "a position repeats inside of a round: a nested loop" );

            bodies.insert( positions_in( round ) );
        }

        if ( has_repeats( positions.first( at.front( ) ) ) )
            return refused( "a position repeats before the loop: there are several" );

        if ( has_repeats( positions.subspan( at.back( ) ) ) )
            return refused( "a position repeats after the loop: there are several" );

        // most likely another position is the head, or there is no loop at all. a known head was shown to be one by a
        // longer run, so there a few rounds that all differ are fine
        if ( !known && bodies.size( ) > 1 && bodies.size( ) * 2 > rounds )
            return refused( std::format( "{} rounds take {} different paths: no loop", rounds, bodies.size( ) ) );

        const auto step_of{ [ & ]( const std::size_t i ) { return positions[ i ].m_step; } };

        return loop_head_t{ .m_position = head->first,
                            .m_steps    = at | std::views::transform( step_of ) | std::ranges::to< std::vector >( ),
                            .m_bodies   = bodies.size( ) };
    }

    std::expected< found_loop_t, loop_refusal_t > recover_loop_model(
        symbolic::c_arena&              arena,
        const emulation::c_program&     image,
        const emulation::call_result_t& run,
        const loop_options_t&           options,
        const loop_model_t* const       known ) {
        const auto positions{ positions_of( image, run ) };

        if ( !positions )
            return refused( positions.error( ) );

        auto head{ find_loop_head( *positions, known != nullptr ? std::optional{ known->m_position } : std::nullopt ) };

        if ( !head )
            return std::unexpected( std::move( head.error( ) ) );

        const auto rsp{ run.m_steps[ head->m_steps.front( ) ].rsp( ) };

        if ( std::ranges::any_of( head->m_steps, [ & ]( const std::size_t step ) {
                 return run.m_steps[ step ].rsp( ) != rsp;
             } ) )
            return refused( "the stack pointer is not the same in every round" );

        found_loop_t out{ .m_model = { .m_position = head->m_position }, .m_heads = std::move( head->m_steps ) };
        auto&        loop{ out.m_model };

        c_cut_run cut{ arena, image, run, options,
                       out.m_heads | std::views::transform( [ & ]( const std::size_t step ) {
                           return c_cut_run::piece_t{ .m_first = step, .m_state = &loop.m_vars };
                       } ) | std::ranges::to< std::vector >( ) };

        const auto prefix{ cut.replay_prefix( ) };

        if ( !prefix )
            return std::unexpected( prefix.error( ) );

        const std::string k_prefix{ "S." };

        loop.m_vars = register_parts( k_prefix );

        // a native function that the VM calls may loop over xmm registers. those that nothing has set before the loop
        // are not a part of its state
        for ( std::size_t half{ }; half < prefix->m_result.m_xmm.size( ); ++half )
            if ( prefix->m_result.m_xmm[ half ] != symbolic::k_none )
                loop.m_vars.push_back(
                    register_part( static_cast< std::uint8_t >( model::k_xmm_base + half ), k_prefix ) );

        for ( const auto& cell : cut.cells( ) )
            loop.m_vars.push_back( cell_part( cell, rsp, k_prefix ) );

        loop.m_entry_path = cut.enter( *prefix );

        find_constants( arena, cut, loop, known );

        return cut.follow( )
            .and_then( [ & ] { return cut.exit( ); } )
            .and_then( [ & ]( model::exit_t exit ) {
                loop.m_paths = paths_of( cut.pieces( ).first( out.iterations( ) ) );
                loop.m_exits.push_back( std::move( exit ) );

                mark_live( arena, loop );

                return cut.check( );
            } )
            .and_then( [ & ] { return cut.check( run_loop_model( arena, loop, cut.inputs( ), cut.max_rounds( ) ) ); } )
            .transform( [ & ] {
                out.m_stats = cut.stats( );
                return std::move( out );
            } );
    }

} // namespace devmp::devirt::recovery
