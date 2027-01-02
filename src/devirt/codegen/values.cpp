#include "values.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

#include "symbolic/llvm/operation.hpp"

namespace devmp::devirt::codegen {

    namespace {

        /// a function with more instructions is refused
        constexpr std::size_t k_max_instructions{ std::size_t{ 1 } << 20 };

        /// @brief the index of the buffer that contains @p address, none if there is none
        [[nodiscard]] std::optional< std::size_t > buffer_of(
            const buffers_t& buffers, const binary::c_address address ) {
            std::optional< std::size_t > out{ };

            for ( std::size_t k{ }; k < buffers.m_bases.size( ); ++k ) {
                const auto at{ buffers.m_given[ k ].m_address };

                // if several buffers share a page, the closest one that begins before the address
                if ( at.align_down( k_page ) == address.align_down( k_page )
                     && ( !out
                          || ( at <= address && buffers.m_given[ *out ].m_address < at )
                          || ( buffers.m_given[ *out ].m_address > address
                               && at < buffers.m_given[ *out ].m_address ) ) )
                    out = k;
            }

            return out;
        }

        /// @brief the value in the process for constant @p v of the analysis if it is an address in a buffer, null if
        ///        it is just a number
        /// @note the rest of a subtracted address counts as well: x + 1 - address may have been folded into x plus one
        ///       number
        [[nodiscard]] llvm::Value* address_constant( c_code& code, const buffers_t& buffers, const std::uint64_t v ) {
            const auto moved{ [ & ]( const binary::c_address address ) -> llvm::Value* {
                const auto k{ buffer_of( buffers, address ) };
                return k && buffers.m_given[ *k ].m_moves ? buffer_address( code, buffers, address ) : nullptr;
            } };

            if ( auto* const at{ moved( binary::c_address{ v } ) } )
                return at;

            auto* const at{ moved( binary::c_address{ std::uint64_t{ } - v } ) };

            return at != nullptr ? code.b( ).CreateNeg( at ) : nullptr;
        }

    } // namespace

    llvm::Value* buffer_address( c_code& code, const buffers_t& buffers, const binary::c_address address ) {
        const auto k{ buffer_of( buffers, address ) };

        if ( !k )
            return nullptr;

        return code.b( ).CreateAdd(
            buffers.m_bases[ *k ], code.konst( address - buffers.m_given[ *k ].m_address, 64 ) );
    }

    c_values::c_values(
        const symbolic::c_arena&              arena,
        c_code&                               code,
        const e_reads                         reads,
        const std::span< const c_constant_t > constants,
        const image_base_t                    image )
        : m_arena{ arena },
          m_code{ code },
          m_reads{ reads },
          m_constants{ constants },
          m_image{ image } {
        // operands have lower numbers than the nodes that use them
        if ( reads == e_reads::process ) {
            m_touches.resize( arena.size( ) );

            for ( std::size_t i{ }; i < arena.size( ); ++i ) {
                const auto& n{ arena.at( static_cast< symbolic::id_t >( i ) ) };
                bool        touches{ n.m_kind == symbolic::e_kind::load };

                for ( const auto x : operands( n ) )
                    touches = touches || ( x != symbolic::k_none && m_touches[ x ] );

                m_touches[ i ] = touches;
            }
        }
    }

    void c_values::undo( const std::size_t mark ) {
        for ( ; m_made.size( ) > mark; m_made.pop_back( ) )
            m_values.erase( m_made.back( ) );
    }

    void c_values::bind_again( const std::map< std::string, value_t >& values ) {
        for ( const auto& [ symbol, value ] : values )
            bind( symbol, value );

        std::erase_if( m_values, [ & ]( const auto& made ) {
            std::set< std::string > names{ };

            m_arena.collect_symbols( made.first, names );

            return std::ranges::any_of( names, [ & ]( const auto& name ) { return values.contains( name ); } );
        } );
    }

    value_t c_values::value( const symbolic::id_t root ) {
        std::vector< std::pair< symbolic::id_t, bool > > stack{ { root, false } };

        while ( !stack.empty( ) && m_error.empty( ) ) {
            const auto [ x, ready ]{ stack.back( ) };

            stack.pop_back( );

            if ( m_values.contains( x ) )
                continue;

            const auto& n{ m_arena.at( x ) };

            if ( !ready ) {
                stack.emplace_back( x, true );

                if ( one_arm( n ) )
                    stack.emplace_back( n.m_a, false );
                else
                    for ( const auto c : operands( n ) )
                        if ( c != symbolic::k_none )
                            stack.emplace_back( c, false );

                continue;
            }

            const auto v{ one_arm( n ) ? chosen( n ) : made( n ) };

            if ( m_code.count( ) > k_max_instructions )
                m_error = "its code is too long";

            m_values.emplace( x, v );
            m_made.push_back( x );
        }

        const auto bits{ 8U * m_arena.at( root ).m_width };
        return m_error.empty( ) ? m_values.at( root ) : m_code.always( m_code.konst( 0, bits ), bits );
    }

    std::vector< value_t > c_values::known( const std::vector< symbolic::id_t >& roots ) {
        std::vector< value_t > out{ };
        llvm::Value*           valid{ m_code.yes( ) };

        for ( const auto r : roots ) {
            out.push_back( value( r ) );

            valid = m_code.both( valid, out.back( ).m_valid );
        }

        m_code.require( valid );

        return out;
    }

    bool c_values::one_arm( const symbolic::node_t& n ) const {
        return m_reads == e_reads::process
            && n.m_kind == symbolic::e_kind::select
            && ( m_touches[ n.m_b ] || m_touches[ n.m_c ] );
    }

    std::unordered_set< symbolic::id_t > c_values::always( const symbolic::id_t root ) const {
        std::unordered_set< symbolic::id_t > out{ };
        std::vector< symbolic::id_t >        stack{ root };

        while ( !stack.empty( ) ) {
            const auto x{ stack.back( ) };

            stack.pop_back( );

            if ( x == symbolic::k_none || m_values.contains( x ) || !out.insert( x ).second )
                continue;

            const auto& n{ m_arena.at( x ) };

            if ( one_arm( n ) )
                stack.push_back( n.m_a );
            else
                for ( const auto c : operands( n ) )
                    stack.push_back( c );
        }

        return out;
    }

    value_t c_values::chosen( const symbolic::node_t& n ) {
        constexpr std::size_t k_deepest{ 400 };

        const auto bits{ 8U * n.m_width };

        if ( m_depth >= k_deepest ) {
            m_error = "its choices are too deep";
            return m_code.always( m_code.konst( 0, bits ), bits );
        }

        ++m_depth;

        const auto                    first{ always( n.m_b ) };
        const auto                    second{ always( n.m_c ) };
        std::vector< symbolic::id_t > shared{ };

        for ( const auto x : first )
            if ( second.contains( x ) )
                shared.push_back( x );

        std::ranges::sort( shared ); // operands come before the nodes that use them

        for ( const auto x : shared )
            std::ignore = value( x );

        auto* const taken{ m_code.nonzero( value( n.m_a ) ) };
        auto* const yes{ m_code.label( "yes" ) };
        auto* const no{ m_code.label( "no" ) };
        auto* const join{ m_code.label( "join" ) };

        m_code.fork( taken, yes, no );

        const auto a{ arm( yes, n.m_b, bits, join ) };
        const auto b{ arm( no, n.m_c, bits, join ) };

        m_code.start( join );
        --m_depth;

        auto* const phi{ m_code.b( ).CreatePHI( m_code.type( bits ), 2 ) };

        phi->addIncoming( a.first, a.second );
        phi->addIncoming( b.first, b.second );

        return m_code.always( phi, bits );
    }

    std::pair< llvm::Value*, llvm::BasicBlock* > c_values::arm(
        llvm::BasicBlock* const block, const symbolic::id_t x, const unsigned bits, llvm::BasicBlock* const join ) {
        m_code.start( block );

        const auto before{ mark( ) };

        auto* const v{ m_code.as( value( x ), bits ) };

        undo( before );

        auto* const from{ m_code.at( ) };

        m_code.jump( join );

        return { v, from };
    }

    bool c_values::never_traps( const symbolic::node_t& n ) const {
        const auto& by{ m_arena.at( n.m_b ) };
        const auto  is_signed{ n.m_kind == symbolic::e_kind::sdiv || n.m_kind == symbolic::e_kind::smod };

        return by.m_kind == symbolic::e_kind::constant
            && by.m_value != 0
            && !( is_signed && by.m_value == symbolic::width_mask( by.m_width ) );
    }

    value_t c_values::missing( const unsigned bits, const std::string& why ) {
        if ( m_reads == e_reads::process )
            m_error = why;

        return { m_code.konst( 0, bits ), bits, m_code.no( ) };
    }

    value_t c_values::made( const symbolic::node_t& n ) {
        const auto bits{ 8U * n.m_width };
        const auto operand{
            [ this ]( const symbolic::id_t x, const unsigned as ) { return m_code.as( m_values.at( x ), as ); } };

        switch ( n.m_kind ) {
            case symbolic::e_kind::constant:
                if ( n.m_width == 8 )
                    if ( auto* const p{ m_buffers != nullptr ? address_constant( m_code, *m_buffers, n.m_value )
                                                             : nullptr } )
                        return m_code.always( p, bits );

                return m_code.always( m_code.konst( n.m_value & symbolic::width_mask( n.m_width ), bits ), bits );
            case symbolic::e_kind::symbol: {
                const auto it{ m_symbols.find( n.m_symbol ) };

                if ( it == m_symbols.end( ) )
                    return m_reads == e_reads::process ? m_code.unset( n.m_symbol, bits ) : missing( bits, n.m_symbol );

                return { m_code.as( it->second, bits ), bits, it->second.m_valid };
            }
            case symbolic::e_kind::unknown: return missing( bits, "it uses a value the model does not know" );
            case symbolic::e_kind::load:    return read( n );
            case symbolic::e_kind::udiv:
            case symbolic::e_kind::umod:
            case symbolic::e_kind::sdiv:
            case symbolic::e_kind::smod:
                return m_reads == e_reads::process && !m_divides && !never_traps( n ) ? missing( bits, "it divides" )
                                                                                      : divided( n );
            default: break;
        }

        llvm::Value* valid{ m_values.at( n.m_a ).m_valid };

        if ( n.m_kind == symbolic::e_kind::select ) {
            auto* const a{ m_values.at( n.m_b ).m_valid };
            auto* const b{ m_values.at( n.m_c ).m_valid };

            if ( a == b ) {
                valid = m_code.both( valid, a );
            }
            else {
                auto* const taken{ m_code.nonzero( m_values.at( n.m_a ) ) };

                valid = m_code.both( valid, m_code.b( ).CreateSelect( taken, a, b ) );
            }
        }
        else if ( n.m_kind != symbolic::e_kind::extract ) {
            valid = m_code.both( valid, m_values.at( n.m_b ).m_valid );
        }

        return { symbolic::llvm::operation( m_code.b( ), m_arena, n, operand ), bits, valid };
    }

    value_t c_values::divided( const symbolic::node_t& n ) {
        auto&      b{ m_code.b( ) };
        const auto bits{ 8U * n.m_width };

        auto* const x{ m_code.as( m_values.at( n.m_a ), bits ) };
        auto* const y{ m_code.as( m_values.at( n.m_b ), bits ) };

        auto*      trap{ b.CreateICmpEQ( y, m_code.konst( 0, bits ) ) };
        const auto is_signed{ n.m_kind == symbolic::e_kind::sdiv || n.m_kind == symbolic::e_kind::smod };

        if ( is_signed ) {
            auto* const least{ b.CreateICmpEQ( x, m_code.konst( std::uint64_t{ 1 } << ( bits - 1 ), bits ) ) };
            auto* const minus{ b.CreateICmpEQ( y, m_code.konst( ~std::uint64_t{ }, bits ) ) };

            trap = b.CreateOr( trap, m_code.both( least, minus ) );
        }

        auto* const by{ b.CreateSelect( trap, m_code.konst( 1, bits ), y ) };

        llvm::Value* result{ };

        switch ( n.m_kind ) {
            case symbolic::e_kind::udiv: result = b.CreateUDiv( x, by ); break;
            case symbolic::e_kind::umod: result = b.CreateURem( x, by ); break;
            case symbolic::e_kind::sdiv: result = b.CreateSDiv( x, by ); break;
            default:                     result = b.CreateSRem( x, by ); break;
        }

        auto* const fine{ b.CreateNot( trap ) };

        return { result, bits,
                 m_code.both( m_code.both( m_values.at( n.m_a ).m_valid, m_values.at( n.m_b ).m_valid ), fine ) };
    }

    value_t c_values::read( const symbolic::node_t& n ) {
        auto&      b{ m_code.b( ) };
        const auto bits{ 8U * n.m_width };

        auto* const address{ m_code.as( m_values.at( n.m_a ), 64 ) };

        if ( m_reads == e_reads::process )
            return m_code.always( m_code.load( m_code.pointer( address ), bits ), bits );

        value_t out{ m_code.konst( 0, bits ), bits, m_code.no( ) };

        for ( std::size_t k{ }; k < m_constants.size( ); ++k ) {
            const auto& c{ m_constants[ k ] };

            if ( c.m_bytes.size( ) < n.m_width )
                continue;

            auto* const at{ b.CreateSub( address, m_code.konst( c.m_address.value( ), 64 ) ) };
            auto* const in{ b.CreateICmpULE( at, m_code.konst( c.m_bytes.size( ) - n.m_width, 64 ) ) };
            auto* const offset{ b.CreateSelect( in, at, m_code.konst( 0, 64 ) ) };
            auto* const first{
                m_image ? b.CreateGEP( b.getInt8Ty( ), m_code.image( ), m_code.konst( c.m_address - *m_image, 64 ) )
                        : m_code.data( k, c.m_bytes ) };
            auto* const v{ m_code.load( b.CreateGEP( b.getInt8Ty( ), first, offset ), bits ) };

            out.m_value = b.CreateSelect( in, v, out.m_value );
            out.m_valid = b.CreateOr( in, out.m_valid );
        }

        out.m_valid = m_code.both( out.m_valid, m_values.at( n.m_a ).m_valid );

        return out;
    }

    void bind_arguments( c_values& values, c_code& code, const calling_t& calling ) {
        for ( std::size_t k{ }; k < calling.m_arguments.size( ); ++k )
            if ( !calling.m_arguments[ k ].empty( ) )
                values.bind( calling.m_arguments[ k ], code.always( code.argument( k ), 64 ) );
    }

} // namespace devmp::devirt::codegen
