#include "throws.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

#include "binary/unwinding.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "emulation/emulator.hpp"
#include "emulation/thrown.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        /// the thrown object lies in the last page of the scratch memory
        constexpr std::uint64_t k_object{ ( c_emulator::k_scratch_pages - 1 ) * c_emulator::k_scratch_stride };
        constexpr std::uint64_t k_functions{ k_object + 0x100 }; ///< its table of virtual functions, if it has one

        /// @brief the first word of the thrown object
        enum class e_object : std::uint8_t {
            number,    ///< a small one
            functions, ///< the address of a table of virtual functions
        };

        /// @brief whether the memory for the thrown object is not in use in @p given
        [[nodiscard]] bool has_room( const recovery::scenario_t& given ) {
            return given.m_scratch.size( ) == c_emulator::k_max_scratch
                && std::ranges::none_of( given.m_pointers | std::views::values, []( const std::uint64_t to ) {
                       const binary::c_address at{ to };

                       return c_emulator::in_scratch( at ) && c_emulator::scratch_offset( at ) >= k_object;
                   } );
        }

        void put_object( recovery::scenario_t& given, const e_object kind ) {
            constexpr std::uint64_t k_number{ 1 };
            constexpr std::size_t   k_max_functions{ 16 };

            const auto put{ [ &given ]( const std::uint64_t at, const std::uint64_t value ) {
                std::memcpy( &given.m_scratch[ at ], &value, sizeof( value ) );
            } };

            put( k_object, kind == e_object::number ? k_number : ( c_emulator::k_scratch + k_functions ).value( ) );

            for ( std::size_t k{ }; k < k_max_functions; ++k )
                put( k_functions + k * sizeof( std::uint64_t ),
                     emulation::lent_function( emulation::k_max_lent_functions - 1 ).value( ) );
        }

        /// @brief the number of ways an exception can end that passes through @p places, the return addresses of the
        ///        functions around the call: one per handler, and one for leaving the last function. 0 if there is no
        ///        handler and no cleanup on its way, or if the tables are not understood
        [[nodiscard]] std::size_t ends_after(
            const emulation::c_program& image, const std::span< const binary::c_address > places ) {
            std::size_t catches{ };
            auto        met{ false };

            for ( const auto place : places ) {
                const auto passage{ vmprotect::passage_at( image, place, binary::e_exception::thrown ) };

                if ( !passage )
                    return 0;

                for ( const auto& step : passage->m_steps )
                    catches += step.m_catches.size( );

                met = met || passage->m_ends || !passage->m_steps.empty( );

                if ( passage->m_ends )
                    break;
            }

            return met ? catches + 1 : 0;
        }

        /// @brief collects inputs with exceptions, a few for every pair of a call and an end of the exception
        class c_throws {
        public:
            using callers_t = std::vector< binary::c_address >;

            explicit c_throws( const emulation::c_program& image ) : m_image{ image } {}

            /// @brief adds copies of @p input in which call @p index throws, see seen_run_t::call_t::m_callers for @p
            ///        callers
            void add( const calling_input_t& input, const std::size_t index, const callers_t& callers ) {
                for ( std::size_t end{ }; end < ends_of( callers ); ++end )
                    for ( const auto kind : { e_object::number, e_object::functions } )
                        if ( m_out.size( ) < k_max && m_made[ { callers, end, kind } ]++ < k_max_of_each )
                            m_out.push_back( thrown_in( input, index, end, kind ) );
            }

            [[nodiscard]] std::vector< calling_input_t > take( ) { return std::move( m_out ); }

        private:
            static constexpr std::size_t k_max_of_each{ 2 };
            static constexpr std::size_t k_max{ 128 };

            [[nodiscard]] static calling_input_t thrown_in(
                calling_input_t input, const std::size_t index, const std::size_t end, const e_object kind ) {
                input.m_calls.resize( std::min( input.m_calls.size( ), index + 1 ) );
                input.m_given.m_throws = { index, end, ( c_emulator::k_scratch + k_object ).value( ) };

                input.m_given.forget_numbered_calls( );

                put_object( input.m_given, kind );

                return input;
            }

            [[nodiscard]] std::size_t ends_of( const callers_t& callers ) {
                const auto [ at, is_new ]{ m_ends.try_emplace( callers, 0 ) };

                if ( is_new )
                    at->second = ends_after( m_image, callers );

                return at->second;
            }

            const emulation::c_program&                                             m_image;
            std::map< callers_t, std::size_t >                                      m_ends{ };
            std::map< std::tuple< callers_t, std::size_t, e_object >, std::size_t > m_made{ };
            std::vector< calling_input_t >                                          m_out{ };
        };

    } // namespace

    std::optional< binary::c_address > undescribed_passage(
        const emulation::c_program& image, const std::span< const known_run_t > runs, const bool passes ) {
        std::set< binary::c_address > seen{ };

        for ( const auto& run : runs )
            for ( const auto& call : run.m_seen.m_calls ) {
                if ( call.m_callers.empty( ) || !seen.insert( call.m_callers.back( ) ).second )
                    continue;

                const auto passage{
                    vmprotect::passage_at( image, call.m_callers.back( ), binary::e_exception::thrown ) };

                if ( !passage || ( passes && !passage->does_nothing( ) ) )
                    return call.m_callers.back( );
            }

        return std::nullopt;
    }

    std::optional< binary::c_address > handling_part(
        const emulation::c_program& image, const std::span< const known_run_t > runs ) {
        std::set< binary::c_address > places{ };

        for ( const auto& run : runs )
            for ( const auto& call : run.m_seen.m_calls )
                if ( !call.m_callers.empty( ) )
                    places.insert( call.m_callers.begin( ), call.m_callers.end( ) - 1 );

        const auto at{ std::ranges::find_if( places, [ &image ]( const auto place ) {
            const auto passage{ vmprotect::passage_at( image, place, binary::e_exception::thrown ) };

            return !passage || !passage->does_nothing( );
        } ) };

        return at != places.end( ) ? std::optional{ *at } : std::nullopt;
    }

    std::vector< calling_input_t > with_throws(
        const emulation::c_program& image, const std::span< const known_run_t > runs ) {
        c_throws out{ image };

        for ( const auto& run : runs ) {
            if ( !has_room( run.m_input.m_given ) )
                continue;

            // exceptions thrown during the cleanup of another one are not modelled
            for ( const auto& [ index, call ] : std::views::enumerate( run.m_seen.m_calls ) )
                if ( !call.m_thrown_at )
                    out.add( run.m_input, static_cast< std::size_t >( index ), call.m_callers );
        }

        return out.take( );
    }

} // namespace devmp::devirt::judge
