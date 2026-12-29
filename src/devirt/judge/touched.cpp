#include "touched.hpp"

#include <algorithm>
#include <map>
#include <optional>
#include <ranges>
#include <utility>

#include "devirt/judge/live_code.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        /// @brief the accesses of one call, one entry per buffer
        [[nodiscard]] std::vector< touched_t > parts_of(
            const std::size_t input, const bool returned, const std::span< const emulation::access_t > accesses ) {
            std::map< std::size_t, touched_t > parts{ };

            for ( const auto& a : accesses | std::views::filter( []( const emulation::access_t& one ) {
                                      return c_emulator::in_scratch( one.m_address );
                                  } ) ) {
                const auto at{ c_emulator::scratch_offset( a.m_address ) };
                const auto part{ at / c_emulator::k_scratch_stride };
                auto&      touched{ parts.try_emplace( part, input, part, returned ).first->second };

                for ( auto k{ at % c_emulator::k_scratch_stride }, end{ k + a.m_size };
                      k < std::min< std::uint64_t >( end, c_emulator::k_scratch_size ); ++k )
                    touched.m_bytes.set( k );
            }

            return parts | std::views::values | std::ranges::to< std::vector >( );
        }

    } // namespace

    std::size_t touched_t::begin( ) const {
        std::size_t out{ };

        while ( out < m_bytes.size( ) && !m_bytes[ out ] )
            ++out;

        return out;
    }

    std::size_t touched_t::end( ) const {
        auto out{ m_bytes.size( ) };

        while ( out != 0 && !m_bytes[ out - 1 ] )
            --out;

        return out;
    }

    std::vector< touched_t > touched_by(
        const emulation::c_program&                image,
        const binary::c_rva                        rva,
        const function::analysis_t&                e,
        const std::span< const function::input_t > inputs,
        const std::size_t                          needed ) {
        constexpr std::uint64_t k_max_steps{ 10'000'000 }; // for all calls together, because recorded steps need memory
        constexpr std::uint64_t k_max_of_one{ 2'000'000 };

        std::vector< touched_t > out{ };

        if ( !std::ranges::contains( e.m_objects, true, &function::object_t::m_used ) )
            return out;

        const auto    globals{ function::globals_of( e ) };
        c_emulator    emulator{ image };
        std::uint64_t left{ k_max_steps };

        for ( std::size_t i{ }; i < inputs.size( ) && ( left != 0 || i < needed ); ++i ) {
            if ( left == 0 ) {
                for ( const auto& o : e.m_objects | std::views::filter( &function::object_t::m_used ) )
                    out.push_back( { i, c_emulator::scratch_offset( o.m_address ) / c_emulator::k_scratch_stride } );

                continue;
            }

            const auto& input{ inputs[ i ] };
            auto        call{ function::call_with( e, input ) };
            const auto  variables{ function::variables_of( image, globals, input.m_globals ) };

            emulator.set_junk( { .m_seed = input.m_junk } );

            const auto run{ emulator.call_partial(
                rva, call.m_arguments, std::min( left, k_max_of_one ), call.m_page,
                function::patches_of( variables ) ) };

            left -= std::min( left, emulator.steps_run( ) );

            if ( run.m_error.empty( ) || run.m_fault.m_kind == emulation::e_fault::step_limit )
                out.append_range( parts_of( i, run.m_error.empty( ), run.m_result.m_accesses ) );
        }

        return out;
    }

    std::vector< extent_t > always_touched(
        const function::analysis_t& e, const std::span< const touched_t > touched ) {
        std::map< std::size_t, touched_t > common{ };

        for ( const auto& t : touched )
            common.try_emplace( t.m_part, t ).first->second.m_bytes &= t.m_bytes;

        std::vector< extent_t > out{ };

        for ( const auto& o : e.m_objects ) {
            const auto at{ c_emulator::scratch_offset( o.m_address ) };
            const auto found{ common.find( at / c_emulator::k_scratch_stride ) };

            if ( o.m_null || found == common.end( ) || found->second.m_bytes.none( ) ) {
                out.emplace_back( );
                continue;
            }

            const auto pointer{ static_cast< std::int64_t >( at % c_emulator::k_scratch_stride ) };

            out.push_back(
                { static_cast< std::int64_t >( found->second.begin( ) ) - pointer,
                  static_cast< std::int64_t >( found->second.end( ) ) - pointer } );
        }

        return out;
    }

    std::vector< edge_t > edges_of( const std::span< const touched_t > touched ) {
        std::vector< edge_t > out{ };

        for ( const auto& t : touched | std::views::filter( &touched_t::m_returned ) ) {
            const auto part{ static_cast< std::int64_t >( t.m_part * c_emulator::k_scratch_stride ) };
            const auto begin{ part + static_cast< std::int64_t >( t.begin( ) ) };

            out.push_back( { t.m_input, part + static_cast< std::int64_t >( t.end( ) ) } );
            out.push_back( { t.m_input, begin - static_cast< std::int64_t >( c_live_page::k_hole ) } );
        }

        return out;
    }

} // namespace devmp::devirt::judge
