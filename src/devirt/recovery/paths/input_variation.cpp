#include "input_variation.hpp"

#include <cstring>
#include <map>
#include <string>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "random.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using arch::k_word;
        using emulation::c_emulator;

        /// @brief the words that @p effects read from memory
        [[nodiscard]] std::set< binary::c_address > words_read_by( const std::span< const model::effect_t > effects ) {
            std::set< binary::c_address > out{ };

            for ( const auto& e : effects )
                if ( e.m_kind == model::effect_t::e_kind::load )
                    for ( const auto at : binary::bytes_at( e.m_at, e.m_size ) )
                        out.insert( at.align_down( k_word ) );

            return out;
        }

    } // namespace

    scenario_t c_input_variation::varied(
        const recorded_run_t& run, const std::size_t number, const e_magnitude magnitude ) const {
        c_random random{ ( m_rva.value( ) << 16U ) + number };
        auto     out{ run.m_given };

        // sorted, so that the same number means the same input
        for ( const auto& [ name, was ] :
              std::map< std::string, std::uint64_t >{ run.m_values.begin( ), run.m_values.end( ) } ) {
            const auto width{ width_of_input( name ) };

            if ( !width || out.m_pointers.contains( name ) )
                continue;

            if ( m_options.m_keeps_half && ( random( ) >> 63U ) != 0 )
                continue;

            auto value{ random( ) };

            if ( was == 0 && *width == k_word && ( value >> 63U ) != 0 )
                continue;

            if ( magnitude == e_magnitude::digit )
                value &= 0xF;
            else if ( magnitude == e_magnitude::bits_32 )
                value >>= 32U;

            place( m_arena, m_image, run, name, value & symbolic::width_mask( *width ), out );
        }

        if ( m_options.m_varies_junk )
            out.m_junk.m_seed = random( ) | 1U;

        return out;
    }

    void c_input_variation::fill_unfollowed(
        const recorded_run_t& run, const std::size_t number, const e_magnitude magnitude, scenario_t& given ) const {
        constexpr std::uint64_t k_two_digits{ 0x0000'000F'0000'000F }; // one in each half

        const auto followed{ words_read_by( run.m_effects ) };
        const auto mask{ magnitude == e_magnitude::digit ? k_two_digits : ~std::uint64_t{ } };

        c_random random{ ( m_rva.value( ) << 16U ) ^ number };

        for ( std::size_t at{ }; at + k_word <= given.m_scratch.size( ); at += k_word )
            if ( const auto value{ random( ) & mask }; !followed.contains( c_emulator::k_scratch + at ) )
                std::memcpy( &given.m_scratch[ at ], &value, k_word );

        for ( const auto word : run.m_unfollowed_reads )
            for ( auto value{ random( ) & mask }; const auto at : binary::bytes_at( word, k_word ) ) {
                given.m_variables[ at ] = static_cast< std::uint8_t >( value );
                value >>= 8U;
            }
    }

    std::set< binary::c_address > unfollowed_variables(
        const emulation::c_program&                  image,
        const std::span< const emulation::access_t > accesses,
        const std::span< const model::effect_t >     effects ) {
        std::set< binary::c_address > out{ };

        const auto is_variable{ [ &image ]( const emulation::access_t& a ) {
            const auto rva{ image.rva_of( a.m_address ) };

            const auto* const s{ rva ? image.section_at( *rva ) : nullptr };

            return s != nullptr
                && s->variable( )
                && s->contains( *rva, a.m_size )
                && !image.finds_thread_variables( a.m_address, a.m_size );
        } };

        for ( const auto& a : accesses )
            if ( !a.m_write && is_variable( a ) )
                for ( auto at{ a.m_address.align_down( k_word ) }; at < a.m_address + a.m_size; at += k_word )
                    out.insert( at );

        for ( const auto at : words_read_by( effects ) )
            out.erase( at );

        return out;
    }

    std::vector< scenario_t > with_extremes( const scenario_t& given ) {
        constexpr std::uint64_t k_minus_one{ ~std::uint64_t{ } };
        constexpr auto          k_registers{ arch::c_calling_convention::k_registers };

        std::vector< scenario_t > out{ };

        for ( std::size_t k{ }; k < k_registers; ++k ) {
            out.emplace_back( given ).m_arguments[ k ] = 0;
            out.emplace_back( given ).m_arguments[ k ] = k_minus_one;

            for ( std::size_t by{ }; by < k_registers; ++by )
                for ( const auto bits : { 32U, 64U } )
                    if ( by != k ) {
                        auto& arguments{ out.emplace_back( given ).m_arguments };

                        arguments[ k ]  = std::uint64_t{ 1 } << ( bits - 1 );
                        arguments[ by ] = k_minus_one;
                    }
        }

        return out;
    }

} // namespace devmp::devirt::recovery
