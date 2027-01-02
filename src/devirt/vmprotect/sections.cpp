#include "sections.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <ranges>
#include <string_view>
#include <tuple>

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

    bool is_of_protector( const emulation::c_program& image, const binary::pe::section_t& s ) {
        return !has_usual_name( s )
            && std::ranges::any_of( image.sections( ), [ & ]( const binary::pe::section_t& other ) {
                   return is_protector_code( other ) && other.m_rva <= s.m_rva;
               } );
    }

    bool is_vm_or_loader(
        const emulation::c_program& image, const binary::pe::section_t& vm, const binary::pe::section_t& s ) {
        return &s == &vm || ( image.loader( ) != nullptr && s.contains( image.entry( ) ) );
    }

    bool holds_variables( const emulation::c_program& image, const binary::pe::section_t& s ) {
        if ( has_usual_name( s ) )
            return s.writable( );

        return s.variable( ) && !is_of_protector( image, s );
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

        // the loader has a section of its own, if there is one, and the file starts there. the program does not call
        // into it, but in many megabytes of code enough bytes look as if it did
        const auto best{ std::ranges::max_element( candidates, { }, [ & ]( const binary::pe::section_t& s ) {
            return std::tuple{ !s.contains( image.entry( ) ), branches_into( s ), s.m_virtual_size };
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
