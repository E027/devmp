#include <algorithm>
#include <cstddef>
#include <expected>
#include <format>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "devirt/codegen/code.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/codegen/values.hpp"
#include "devirt/model/native_function.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::codegen {

    namespace {

        class c_native_writer {
        public:
            c_native_writer(
                const symbolic::c_arena&        arena,
                const model::native_function_t& f,
                const std::string&              name,
                const calling_t&                calling )
                : m_arena{ arena },
                  m_f{ f },
                  m_calling{ calling },
                  m_code{ m_module.get( ), name, calling } {}

            std::expected< symbolic::llvm::c_module, std::string > write( const refusal_t refusal ) {
                for ( const auto& b : m_f.m_blocks ) {
                    auto& slots{ m_slots.emplace_back( ) };

                    m_blocks.push_back( m_code.label( std::format( "block{}", m_blocks.size( ) ) ) );

                    for ( const auto& v : b.m_vars )
                        slots.push_back( m_code.slot( 8U * v.m_size ) );
                }

                for ( std::size_t b{ }; b < m_f.m_blocks.size( ); ++b )
                    if ( const auto w{ block( b ) }; !w )
                        return std::unexpected( std::format( "block {}: {}", b, w.error( ) ) );

                if ( m_blocks.empty( ) )
                    return std::unexpected( "it has no blocks" );

                if ( const auto done{ m_code.finish( m_blocks.front( ), refusal, m_calling ) }; !done )
                    return std::unexpected( done.error( ) );

                return std::move( m_module );
            }

        private:
            const symbolic::c_arena&                   m_arena;
            const model::native_function_t&            m_f;
            const calling_t&                           m_calling;
            symbolic::llvm::c_module                   m_module{ }; ///< has to be initialized before m_code
            c_code                                     m_code;
            std::vector< llvm::BasicBlock* >           m_blocks{ };
            std::vector< std::vector< llvm::Value* > > m_slots{ }; ///< the variables of each block

            std::expected< void, std::string > block( const std::size_t index ) {
                const auto& b{ m_f.m_blocks[ index ] };

                m_code.start( m_blocks[ index ] );

                c_values values{ m_arena, m_code, e_reads::process, { } };

                bind_arguments( values, m_code, m_calling );

                for ( std::size_t v{ }; v < b.m_vars.size( ); ++v ) {
                    const auto bits{ 8U * b.m_vars[ v ].m_size };

                    values.bind(
                        b.m_vars[ v ].m_name, m_code.always( m_code.load( m_slots[ index ][ v ], bits ), bits ) );
                }

                for ( std::size_t k{ }; k < b.m_branches.size( ); ++k ) {
                    // it is proven that one of the branches is taken, so the last one needs no test
                    const auto last{ b.m_covered && k + 1 == b.m_branches.size( ) };

                    auto* const other{ m_code.label( "other" ) };

                    const auto& terms{ b.m_branches[ k ].m_terms };
                    auto reached{ values.mark( ) }; // the first term is computed before every later branch as well

                    if ( !last )
                        for ( std::size_t t{ }; t < terms.size( ); ++t ) {
                            auto* const holds{ m_code.label( "holds" ) };
                            auto* const condition{ m_code.bit( values.value( terms[ t ] ) ) };

                            m_code.fork( condition, holds, other );
                            m_code.start( holds );

                            if ( t == 0 )
                                reached = values.mark( );
                        }

                    if ( const auto w{ branch( values, b.m_branches[ k ] ) }; !w )
                        return w;

                    values.undo( reached );

                    if ( !values.error( ).empty( ) )
                        return std::unexpected( values.error( ) );
                    if ( last || terms.empty( ) )
                        return { };

                    m_code.start( other );
                }

                m_code.refuse( ); // no trace has shown this state

                return { };
            }

            /// @brief writes a branch that is taken: first all values that depend on the state at the beginning of the
            ///        block, then the stores, then reads behind the stores and what depends on them, and last the
            ///        variables
            std::expected< void, std::string > branch( c_values& values, const model::native_branch_t& b ) {
                const auto results{ b.m_target ? b.m_next : std::vector{ b.m_result } };

                if ( std::ranges::find( results, symbolic::k_none ) != results.end( ) )
                    return std::unexpected( "a variable read later has no value yet" );

                const auto                                        pointer{ [ & ]( const symbolic::id_t address ) {
                    return m_code.pointer( m_code.as( values.value( address ), 64 ) );
                } };
                std::vector< std::pair< llvm::Value*, value_t > > stores{ };

                for ( const auto& s : b.m_stores ) {
                    auto* const at{ pointer( s.m_address ) };

                    stores.emplace_back( at, values.value( s.m_value ) );
                }

                std::vector< value_t > out( results.size( ) );

                for ( std::size_t r{ }; r < results.size( ); ++r )
                    if ( !reloaded( b, results[ r ] ) )
                        out[ r ] = values.value( results[ r ] );

                std::vector< llvm::Value* > from{ };

                from.reserve( b.m_reloads.size( ) );

                for ( const auto& r : b.m_reloads )
                    from.push_back( pointer( r.m_address ) );

                for ( const auto& [ at, v ] : stores )
                    m_code.store( v.m_value, at );

                for ( std::size_t r{ }; r < from.size( ); ++r ) {
                    const auto bits{ 8U * b.m_reloads[ r ].m_size };

                    values.bind( b.m_reloads[ r ].m_name, m_code.always( m_code.load( from[ r ], bits ), bits ) );
                }

                for ( std::size_t r{ }; r < results.size( ); ++r )
                    if ( reloaded( b, results[ r ] ) )
                        out[ r ] = values.value( results[ r ] );

                if ( !b.m_target ) {
                    m_code.give( { .m_rax = out.front( ) } );
                    return { };
                }

                for ( std::size_t v{ }; v < out.size( ); ++v ) {
                    const auto bits{ 8U * m_f.m_blocks[ *b.m_target ].m_vars[ v ].m_size };

                    m_code.store( m_code.as( out[ v ], bits ), m_slots[ *b.m_target ][ v ] );
                }

                m_code.jump( m_blocks[ *b.m_target ] );

                return { };
            }

            /// @brief whether @p id depends on a read that comes after the stores
            [[nodiscard]] bool reloaded( const model::native_branch_t& b, const symbolic::id_t id ) const {
                if ( b.m_reloads.empty( ) )
                    return false;

                std::set< std::string > names{ };

                m_arena.collect_symbols( id, names );

                return std::ranges::any_of( b.m_reloads, [ &names ]( const auto& r ) {
                    return names.contains( r.m_name );
                } );
            }
        };

    } // namespace

    std::expected< symbolic::llvm::c_module, std::string > write_native_ir(
        const symbolic::c_arena&        arena,
        const model::native_function_t& f,
        const std::string&              name,
        const refusal_t                 refusal,
        const calling_t&                calling ) {
        return c_native_writer{ arena, f, name, calling }.write( refusal );
    }

} // namespace devmp::devirt::codegen
