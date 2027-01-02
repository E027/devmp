#pragma once

#include <algorithm>
#include <cstddef>
#include <initializer_list>
#include <memory>
#include <span>
#include <string>
#include <vector>

#include "arch/x64/decoder.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/windows/pe.hpp"
#include "built_function.hpp"
#include "devirt/judge/choose.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "diagnostics/journal.hpp"
#include "emulation/emulator.hpp"
#include "emulation/emulator_pool.hpp"
#include "emulation/program.hpp"

namespace devmp::tests {

    struct tried_t {
        std::size_t m_places{ };
        std::size_t m_loads{ };
        std::size_t m_stores{ };
        std::size_t m_calls{ };
        std::size_t m_ends{ };
        std::size_t m_lost{ };    ///< of these, behind a call that does not come back
        std::size_t m_seconds{ }; ///< ends that give a second result
        std::size_t m_tries{ };   ///< of the lifter, each keeps more paths apart than the one before
        std::string m_why{ };     ///< empty if there is native code
        bytes_t     m_code{ };    ///< then: the new code
        bool        m_unwound{ }; ///< and whether an exception gets through it
        bool        m_forgets{ }; ///< see lifted_function_t::m_forgets_addresses
        bool        m_asked{ };   ///< the function has only returned for inputs that were found in the new code
        bool        m_goes_on{ }; ///< some judged run returns after a call
    };

    /// @brief the function of @p file with its calls as calls: recovered, written and judged
    /// @param ends_exceptions see lifted_function_t
    [[nodiscard]] inline tried_t tried_in(
        const bytes_t&                            file,
        const bool                                ends_exceptions = false,
        const devirt::recovery::blocks::manner_t& manner          = { } ) {
        const auto image{ emulation::c_program::load( file ) };

        if ( !image )
            return { .m_why = image.error( ) };

        diagnostics::c_journal       log{ };
        devirt::vmprotect::c_callees callees{ *image };
        auto lifted{ devirt::recovery::blocks::lift( *image, k_function, &callees, log, manner ) };

        if ( !lifted )
            return { .m_why = "not recovered: " + lifted.error( ).m_why };

        ( *lifted )->m_ends_exceptions = ends_exceptions;

        tried_t out{ .m_places = ( *lifted )->m_tree.heads( ).size( ), .m_forgets = ( *lifted )->m_forgets_addresses };

        out.m_tries = static_cast< std::size_t >( std::ranges::count_if( log.lines( ), []( const auto& l ) {
            return l.m_text.contains( "blocks, try " );
        } ) );

        for ( const auto& n : ( *lifted )->m_tree.nodes( ) ) {
            out.m_ends += n.m_kind == devirt::model::c_effect_tree::node_t::e_kind::end ? 1 : 0;
            out.m_lost += n.m_trap == arch::e_trap::no_return ? 1 : 0;
            out.m_seconds += n.m_second != symbolic::k_none ? 1 : 0;

            if ( n.m_kind != devirt::model::c_effect_tree::node_t::e_kind::effect )
                continue;

            out.m_loads += n.m_effect.m_kind == devirt::model::effect_t::e_kind::load ? 1 : 0;
            out.m_stores += n.m_effect.m_kind == devirt::model::effect_t::e_kind::store ? 1 : 0;
            out.m_calls += n.m_effect.m_kind == devirt::model::effect_t::e_kind::call ? 1 : 0;
        }

        emulation::c_emulator      explorer{ *image };
        emulation::c_emulator_pool oracles{ *image, 2, emulation::e_call_mode::oracle };

        const auto made{ devirt::judge::choose_calling_code(
            *binary::pe::c_file::parse( file ), *image, explorer, oracles, k_function, lifted->get( ), log ) };

        out.m_asked = std::ranges::any_of( log.lines( ), []( const auto& l ) {
            return l.m_text.contains( "input(s) by its code" );
        } );

        if ( !made ) {
            out.m_why = "judged: " + made.error( ).m_why;
        }
        else {
            out.m_code    = made->m_replacement.m_code.m_bytes;
            out.m_unwound = !made->m_replacement.m_code.m_unwind.empty( );
            out.m_goes_on = std::ranges::any_of( made->m_runs, []( const auto& run ) {
                return !run.m_seen.m_calls.empty( ) && run.m_seen.m_trap == arch::e_trap::none;
            } );
        }

        return out;
    }

    [[nodiscard]] inline tried_t tried( const bytes_t& code ) {
        return tried_in( called( code ) );
    }

    /// @brief the instructions of @p code up to the first way out
    [[nodiscard]] inline std::vector< arch::x64::instruction_t > instructions( const bytes_t& code ) {
        std::vector< arch::x64::instruction_t > out{ };

        for ( std::size_t at{ }; at < code.size( ); at += out.back( ).m_length ) {
            const auto i{ arch::x64::decode( std::span{ code }.subspan( at ) ) };

            if ( !i || i->m_length == 0 )
                break;

            out.push_back( *i );

            if ( i->m_flow == arch::x64::e_control_flow::ret )
                break;
        }

        return out;
    }

} // namespace devmp::tests
