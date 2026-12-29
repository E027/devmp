#include "sections.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <ranges>
#include <string_view>
#include <utility>

#include "arch/x64/branches.hpp"

namespace devmp::devirt::vmprotect {

    bool has_usual_name( const binary::pe::section_t& s ) {
        constexpr std::array< std::string_view, 15 > k_names{ ".text",  ".rdata", ".data",  ".pdata",   ".xdata",
                                                              ".idata", ".edata", ".bss",   ".tls",     ".rsrc",
                                                              ".reloc", ".00cfg", ".gfids", ".fptable", "_RDATA" };

        return std::ranges::contains( k_names, s.m_name );
    }

    bool is_program_code( const binary::pe::section_t& s ) {
        return s.executable( ) && has_usual_name( s );
    }

    bool is_program_code( const emulation::c_program& image, const binary::c_rva at ) {
        const auto* const s{ image.section_at( at ) };
        return s != nullptr && is_program_code( *s );
    }

    bool is_protector_code( const binary::pe::section_t& s ) {
        return s.executable( ) && !has_usual_name( s );
    }

    bool is_protector_code( const emulation::c_program& image, const binary::c_rva at ) {
        const auto* const s{ image.section_at( at ) };
        return s != nullptr && is_protector_code( *s );
    }

    bool holds_variables( const emulation::c_program& image, const binary::pe::section_t& s ) {
        if ( has_usual_name( s ) )
            return s.writable( );

        return s.variable( ) && std::ranges::none_of( image.sections( ), [ & ]( const binary::pe::section_t& other ) {
                   return is_protector_code( other ) && other.m_rva < s.m_rva;
               } );
    }

    const binary::pe::section_t* identify_vm_section( const emulation::c_program& image ) {
        const auto branches_into{ [ &image ]( const binary::pe::section_t& target ) {
            std::size_t n{ };

            for ( const auto& s : image.sections( ) )
                if ( is_program_code( s ) )
                    for ( const auto branch : arch::x64::direct_branches( image.bytes_of( s ), s.m_rva ) )
                        if ( branch.m_target && target.contains( *branch.m_target ) )
                            ++n;

            return n;
        } };

        auto candidates{ image.sections( ) | std::views::filter( []( const binary::pe::section_t& s ) {
                             return is_protector_code( s );
                         } ) };

        // a packed file has a second one for its loader and the packed data, but the program only calls into the VM's
        const auto best{ std::ranges::max_element( candidates, { }, [ & ]( const binary::pe::section_t& s ) {
            return std::pair{ branches_into( s ), s.m_virtual_size };
        } ) };

        return best != candidates.end( ) ? &*best : nullptr;
    }

    std::vector< const binary::pe::section_t* > code_sections(
        const emulation::c_program& image, const binary::pe::section_t* const vm ) {
        std::vector< const binary::pe::section_t* > out{ };

        for ( const auto& s : image.sections( ) ) {
            // a packed file starts in its loader
            const auto is_loader{ !has_usual_name( s ) && s.contains( image.entry( ) ) };

            if ( s.executable( ) && &s != vm && !is_loader )
                out.push_back( &s );
        }

        return out;
    }

} // namespace devmp::devirt::vmprotect
