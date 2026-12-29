#include "left_code.hpp"

#include <algorithm>
#include <cstddef>
#include <map>
#include <utility>
#include <vector>

#include "binary/pe/scope_table.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using binary::pe::c_scope_table;

        [[nodiscard]] std::vector< c_scope_table > tables_of_free_pascal( const emulation::c_program& image ) {
            std::vector< c_scope_table > out{ };

            for ( const auto& f : image.functions( ) ) {
                const auto handler{ image.handler_of( f ) };
                const auto unwinder{ handler ? unwinder_of( image, f.m_begin ) : std::nullopt };

                if ( !unwinder || unwinder->m_of != unwinder_t::e_of::free_pascal )
                    continue;

                if ( auto table{ c_scope_table::read( image.pe( ), *handler, binary::pe::e_scopes::free_pascal ) } )
                    out.push_back( *std::move( table ) );
            }

            return out;
        }

        [[nodiscard]] bool is_nop( const emulation::c_program& image, const binary::c_rva at ) {
            const auto i{ instruction_at( image, at ) };

            return i && i->m_mnemonic == arch::x64::e_mnemonic::nop && i->m_length == 1;
        }

        /// @brief whether @p code begins and ends in the same function, as it does if it was compiled
        [[nodiscard]] bool is_in_one_function(
            const emulation::c_program& image, const c_scope_table::handling_t& code ) {
            const auto function{ image.whole_function_begin( code.m_begin ) };

            return function && function == image.whole_function_begin( code.m_end );
        }

        /// @brief the function that such code calls last, to destroy what was caught. most of the code in @p tables
        ///        ends with that call and a nop
        [[nodiscard]] std::optional< binary::c_rva > called_last(
            const emulation::c_program& image, const std::vector< c_scope_table >& tables ) {
            std::map< binary::c_rva, std::size_t > times{ };

            for ( const auto& table : tables )
                for ( const auto& code : table.handling( ) ) {
                    if ( !is_in_one_function( image, code ) )
                        continue;

                    const binary::c_rva last{ code.m_end.value( ) - 1U };

                    if ( const auto to{ is_nop( image, last ) ? called_before( image, last ) : std::nullopt } )
                        ++times[ *to ];
                }

            const auto most{ std::ranges::max_element( times, { }, &decltype( times )::value_type::second ) };

            return most != times.end( ) ? std::optional{ most->first } : std::nullopt;
        }

        /// @brief the nop behind the first call of @p last in the code at @p begin. none if some way leaves the code
        ///        before that or goes past it
        [[nodiscard]] std::optional< binary::c_rva > end_of(
            const emulation::c_program& image, const binary::c_rva begin, const binary::c_rva last ) {
            constexpr std::size_t k_max_instructions{ 0x1000 };

            auto at{ begin };
            auto furthest{ begin }; ///< that is branched to

            for ( std::size_t n{ }; n < k_max_instructions && image.section_at( at ) != nullptr; ++n ) {
                const auto i{ instruction_at( image, at ) };

                if ( !i || i->m_undefined || i->m_flow == e_control_flow::ret )
                    return std::nullopt;

                const auto next{ at + i->m_length };
                const auto to{ target_of( *i, next ) };

                if ( i->m_flow == e_control_flow::call ) {
                    if ( to == last && is_nop( image, next ) )
                        return furthest <= next ? std::optional{ next } : std::nullopt;
                }
                else if ( i->m_flow != e_control_flow::none ) {
                    if ( !to || *to < begin )
                        return std::nullopt;

                    furthest = std::max( furthest, *to );

                    if ( !goes_on( *i ) && furthest < next )
                        return std::nullopt;
                }

                at = next;
            }

            return std::nullopt;
        }

    } // namespace

    std::optional< emulation::c_program > with_left_code( const emulation::c_program& image ) {
        const auto tables{ tables_of_free_pascal( image ) };
        const auto last{ called_last( image, tables ) };

        if ( !last )
            return std::nullopt;

        std::vector< emulation::left_code_t > parts{ };

        for ( const auto& table : tables )
            for ( const auto& code : table.handling( ) ) {
                if ( code.m_begin == code.m_end || is_in_one_function( image, code ) )
                    continue;

                const auto end{ end_of( image, code.m_begin, *last ) };

                if ( end && !table.catches_in( code.m_begin, *end ) )
                    parts.push_back( { .m_begin = code.m_begin, .m_end = *end, .m_next = code.m_end } );
            }

        return parts.empty( ) ? std::nullopt : std::optional{ image.with_left_code( std::move( parts ) ) };
    }

} // namespace devmp::devirt::vmprotect
