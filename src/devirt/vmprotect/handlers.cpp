#include "handlers.hpp"

#include <algorithm>
#include <cstdint>
#include <optional>
#include <unordered_set>

#include "arch/x64/decoder.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;

        /// @brief decodes the instructions of a trace, each distinct one only once
        class c_decoder {
        public:
            explicit c_decoder( const emulation::c_steps_view steps )
                : m_steps{ steps },
                  m_decoded( steps.whole( ).codes( ) ) {}

            /// @brief the instruction of step @p i
            [[nodiscard]] const arch::x64::instruction_t& operator( )( const std::size_t i ) {
                const auto k{ m_steps.code( i ) };
                auto&      decoded{ m_decoded[ k ] };

                if ( !decoded )
                    decoded = arch::x64::decode( m_steps.whole( ).code_bytes( k ) ).value_or( { } );

                return *decoded;
            }

        private:
            emulation::c_steps_view                                  m_steps;
            std::vector< std::optional< arch::x64::instruction_t > > m_decoded;
        };

        /// @brief what the instructions of @p piece may add to an address: immediates and the displacements of lea.
        ///        displacements of memory accesses do not change an address
        [[nodiscard]] std::unordered_set< std::uint64_t > constants_of(
            c_decoder& decoded, const handler_run_t& piece ) {
            std::unordered_set< std::uint64_t > out{ };

            for ( std::size_t i{ piece.m_first }; i < piece.m_first + piece.m_count; ++i ) {
                const auto& instruction{ decoded( i ) };

                for ( const auto& op : instruction.operands( ) )
                    if ( op.m_kind == e_operand_kind::immediate && !op.m_is_relative )
                        out.insert( static_cast< std::uint64_t >( op.m_immediate ) );
                    else if ( instruction.m_mnemonic == e_mnemonic::lea
                              && op.m_kind == e_operand_kind::memory
                              && op.m_base.gpr( ) )
                        out.insert( static_cast< std::uint64_t >( op.m_displacement ) );
            }

            return out;
        }

    } // namespace

    std::vector< handler_run_t > split( const emulation::c_steps_view steps ) {
        std::vector< handler_run_t > runs{ };
        std::size_t                  first{ };
        c_decoder                    decoded{ steps };

        for ( std::size_t i{ }; i < steps.size( ); ++i ) {
            if ( !decoded( i ).jumps_to_value( ) && i + 1 != steps.size( ) )
                continue;

            runs.push_back( { .m_first = first, .m_count = i + 1 - first, .m_entry = steps.address( first ) } );

            first = i + 1;
        }

        return runs;
    }

    std::vector< handler_run_t > join(
        const emulation::c_steps_view steps, const std::span< const handler_run_t > pieces ) {
        std::vector< handler_run_t >            runs{ };
        std::unordered_set< binary::c_address > pushed{ }; ///< return addresses, since the handler began
        c_decoder                               decoded{ steps };
        auto                                    goes_on{ false };

        // a pass over the constants, not over the return addresses: checks of the environment push very many of those
        const auto is_inside{ [ & ]( const handler_run_t& piece, const binary::c_address target ) {
            return pushed.contains( target )
                || std::ranges::any_of( constants_of( decoded, piece ), [ & ]( const std::uint64_t constant ) {
                       return pushed.contains( target - constant );
                   } );
        } };

        for ( std::size_t p{ }; p < pieces.size( ); ++p ) {
            const auto& piece{ pieces[ p ] };

            if ( goes_on )
                runs.back( ).m_count += piece.m_count;
            else
                runs.push_back( piece );

            for ( std::size_t i{ piece.m_first }; i < piece.m_first + piece.m_count; ++i )
                if ( const auto& instruction{ decoded( i ) }; instruction.m_flow == e_control_flow::call )
                    pushed.insert( steps.address( i ) + instruction.m_length );

            // the last piece returns to the caller of the function
            goes_on = p + 1 < pieces.size( ) && is_inside( piece, pieces[ p + 1 ].m_entry );

            if ( !goes_on )
                pushed.clear( );
        }

        return runs;
    }

} // namespace devmp::devirt::vmprotect
