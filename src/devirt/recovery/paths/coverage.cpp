#include "coverage.hpp"

#include <algorithm>
#include <cstddef>

namespace devmp::devirt::recovery {

    covered_t c_coverage::look( const std::vector< model::path_alt_t >& alts, const symbolic::bindings_t& near ) {
        auto cover{ m_arena.constant( 0, 1 ) };

        for ( const auto& alt : alts )
            cover = symbolic::either( m_arena, cover, alt.m_path );

        const auto uncovered{ symbolic::negation( m_arena, cover ) };

        // to find out again that a path has no diagram would cost as much as the first time
        if ( std::ranges::any_of( alts, [ & ]( const auto& alt ) { return m_unblastable.contains( alt.m_path ); } ) )
            return { };

        auto& bits{ blaster( ) };

        if ( !bits.blast( uncovered ) ) {
            for ( const auto& alt : alts ) {
                if ( bits.bdd( ).overflow( ) )
                    break;

                if ( !bits.blast( m_arena.extract( alt.m_path, 1 ) ) && !bits.bdd( ).overflow( ) )
                    m_unblastable.insert( alt.m_path );
            }

            return { };
        }

        return { .m_decided = true, .m_outside = bits.satisfying( uncovered, near ) };
    }

    symbolic::solver::c_bit_blaster& c_coverage::blaster( ) {
        constexpr std::size_t k_max_nodes{ 1'000'000 }; // a proof that needs more takes too long anyway

        if ( !m_blaster || m_blaster->symbols( ) != m_inputs || m_blaster->bdd( ).overflow( ) )
            m_blaster = std::make_unique< symbolic::solver::c_bit_blaster >( m_arena, m_inputs, k_max_nodes );

        return *m_blaster;
    }

} // namespace devmp::devirt::recovery
