#include "run_check.hpp"

#include <format>

#include "diagnostics/profile.hpp"

namespace devmp::devirt::replay {

    c_run_check::c_run_check( const symbolic::c_arena& arena, const symbolic::bindings_t& values, const bool on )
        : m_arena{ arena },
          m_values{ values },
          m_on{ on } {
        m_known.fill( true );
        m_checked.fill( symbolic::k_none );
    }

    void c_run_check::registers( const arch::x64::c_registers& model, const arch::gprs_t& real ) {
        if ( !m_on )
            return;

        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::verify_regs };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( m_checked[ r ] != model[ r ] || m_against[ r ] != real[ r ] )
                check_register( r, model[ r ], real[ r ] );
    }

    bool c_run_check::differs_in_upper_half( const symbolic::id_t model, const std::uint64_t real ) {
        const auto got{ m_on ? value_of( model ) : std::nullopt };

        return got && *got != real && static_cast< std::uint32_t >( *got ) == static_cast< std::uint32_t >( real );
    }

    void c_run_check::wrong_branch( ) {
        if ( !m_on )
            return;

        ++m_found.m_path_divergences;

        m_found.describe( std::format( "BRANCH-DIVERGE @step{} rva0x{:x}", m_step, m_rva ) );
    }

    void c_run_check::orders_memory( ) {
        ++m_found.m_atomics;

        m_found.describe( std::format( "at rva 0x{:x} it orders memory for other threads", m_rva ) );
    }

    void c_run_check::uses_x87( ) {
        ++m_found.m_x87;

        m_found.describe( std::format( "at rva 0x{:x} it uses the x87 stack", m_rva ) );
    }

    void c_run_check::goes_beyond( ) {
        ++m_found.m_beyond;

        m_found.describe( std::format( "at rva 0x{:x} it does something that is not modelled", m_rva ) );
    }

    void c_run_check::stored_byte(
        const binary::c_address at, const arch::x64::byte_cell_t& cell, const emulation::access_t& access ) {
        // the value of a wide access is not recorded
        if ( !m_on || !access.has_value( ) )
            return;

        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::store_verify };

        // the whole source is evaluated, so that no nodes have to be made for single bytes
        const auto source{ value_of( cell.m_source ) };

        if ( !source )
            return;

        const auto real{ access.byte_at( at ) };

        if ( const auto got{ ( *source >> ( ( cell.m_byte * 8U ) & 63U ) ) & 0xFFU }; got != real ) {
            ++m_found.m_store_divergences;

            m_found.describe(
                std::format(
                    "STORE-DIVERGE @step{} rva0x{:x} addr0x{:x}: model=0x{:x} real=0x{:x}", m_step, m_rva, at, got,
                    real ) );
        }
    }

    void c_run_check::stored_alone( const binary::c_address at ) {
        ++m_found.m_store_divergences;

        m_found.describe( std::format( "STORE-ONLY-MODEL @step{} rva0x{:x} addr0x{:x}", m_step, m_rva, at ) );
    }

    void c_run_check::assumptions( const std::span< const symbolic::id_t > assumed ) {
        if ( !m_on )
            return;

        for ( const auto c : assumed ) {
            const auto value{ value_of( c ) };

            if ( value && ( *value & 1 ) != 0 )
                continue;

            ++m_found.m_path_divergences;

            m_found.describe(
                std::format(
                    "PATH-DIVERGE @step{} rva0x{:x}: {}: {}", m_step, m_rva, value ? "does not hold" : "unknown",
                    m_arena.print( c, 160 ) ) );
        }
    }

    verification_t c_run_check::finish( ) {
        for ( auto& text : m_unknown_since )
            if ( text ) {
                ++m_found.m_lost_to_unknown;

                m_found.describe( std::move( *text ) );
            }

        return std::move( m_found );
    }

    void c_run_check::check_register( const std::size_t r, const symbolic::id_t model, const std::uint64_t real ) {
        accept( r, model, real );

        diagnostics::profile::add( diagnostics::profile::e_counter::verify_evals );

        const auto got{ value_of( model ) };

        if ( got && *got != real ) {
            ++m_found.m_register_divergences;

            m_found.describe(
                std::format(
                    "DIVERGE @step{} rva0x{:x} {}: model=0x{:x} real=0x{:x}", m_step, m_rva, arch::k_gpr_names[ r ],
                    *got, real ) );
        }

        if ( got )
            m_unknown_since[ r ].reset( );
        else if ( m_known[ r ] )
            m_unknown_since[ r ] =
                std::format( "UNKNOWN-REG @step{} rva0x{:x} {}", m_step, m_rva, arch::k_gpr_names[ r ] );

        m_known[ r ] = got.has_value( );
    }

} // namespace devmp::devirt::replay
