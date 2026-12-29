#include "kept_registers.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <set>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/x64/branches.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    using arch::x64::e_control_flow;

    /// @brief whether the program has the address of the function at @p at in its data, and no direct call or jump to
    ///        it
    static bool is_only_pointed_to( const emulation::c_program& image, const binary::c_rva at ) {
        const auto address{
            std::bit_cast< std::array< std::uint8_t, sizeof( std::uint64_t ) > >( image.address_of( at ).value( ) ) };
        const auto leads_there{ [ at ]( const arch::x64::branch_t& b ) { return b.m_target == at; } };

        auto is_in_data{ false };

        for ( const auto& s : image.sections( ) ) {
            const auto bytes{ image.bytes_of( s ) };

            if ( !s.executable( ) )
                is_in_data = is_in_data || !std::ranges::search( bytes, address ).empty( );
            else if ( is_program_code( s )
                      && std::ranges::any_of( arch::x64::direct_branches( bytes, s.m_rva ), leads_there ) )
                return false;
        }

        return is_in_data;
    }

    arch::c_register_set kept_by( const emulation::c_program& image, const binary::c_rva at ) {
        constexpr std::size_t k_max_instructions{ 4096 };

        auto                         out{ arch::k_win64.volatiles( ) };
        std::set< binary::c_rva >    seen{ };
        std::vector< binary::c_rva > to_do{ at };

        while ( !to_do.empty( ) && !out.empty( ) ) {
            const auto rva{ to_do.back( ) };

            to_do.pop_back( );

            if ( !seen.insert( rva ).second )
                continue;

            const auto i{ seen.size( ) <= k_max_instructions ? program_instruction_at( image, rva ) : std::nullopt };

            if ( !i || i->m_flow == e_control_flow::interrupt )
                return { };

            const auto next{ rva + i->m_length };
            const auto to{ target_of( *i, next ) };

            // through a pointer
            if ( !to && i->m_flow != e_control_flow::none && i->m_flow != e_control_flow::ret )
                return { };

            out = out - i->m_writes.m_registers;

            if ( to )
                to_do.push_back( *to );

            if ( goes_on( *i ) )
                to_do.push_back( next );
        }

        return out.empty( ) || is_only_pointed_to( image, at ) ? arch::c_register_set{ } : out;
    }

} // namespace devmp::devirt::vmprotect
