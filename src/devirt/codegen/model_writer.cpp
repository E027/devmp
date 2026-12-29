#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "devirt/codegen/code.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/codegen/values.hpp"
#include "devirt/model/function_model.hpp"
#include "devirt/model/run.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::codegen {

    namespace {

        /// @brief a variable of the function that may hold no value
        struct variable_t {
            std::string  m_name{ };
            unsigned     m_bits{ };
            llvm::Value* m_slot{ };
            llvm::Value* m_has{ }; ///< an i1, whether it holds one
        };

        class c_model_writer {
        public:
            c_model_writer(
                const symbolic::c_arena&              arena,
                const model::function_model_t&        fm,
                const std::span< const c_constant_t > constants,
                const image_base_t                    image,
                const calling_t&                      calling,
                const std::string&                    name )
                : m_arena{ arena },
                  m_fm{ fm },
                  m_constants{ constants },
                  m_image{ image },
                  m_calling{ calling },
                  m_code{ m_module.get( ), name, calling },
                  m_inputs{ arena, m_code, e_reads::constants, constants, image } {}

            std::expected< symbolic::llvm::c_module, std::string > write(
                const std::span< const buffer_argument_t > buffers, const refusal_t refusal ) {
                if ( !m_fm.m_unmodelled_writes.empty( ) )
                    return std::unexpected( "the traces wrote memory the model does not carry" );

                auto* const begin{ m_code.label( "begin" ) };

                m_code.start( begin );

                bind_arguments( m_inputs, m_code, m_calling );

                m_buffers.m_given = buffers;
                m_inputs.bind_buffers( m_buffers );
                m_cells.resize( m_fm.m_outputs.size( ) );

                if ( const auto all{ hold_cells( ) }; !all )
                    return std::unexpected( all.error( ) );

                for ( std::size_t i{ }; i < m_fm.m_alts.size( ) && m_error.empty( ); ++i )
                    alternative( m_fm.m_alts[ i ] );

                m_code.refuse( );

                if ( m_error.empty( ) )
                    m_error = m_inputs.error( );

                if ( !m_error.empty( ) )
                    return std::unexpected( m_error );

                if ( const auto done{ m_code.finish( begin, refusal, m_calling ) }; !done )
                    return std::unexpected( done.error( ) );

                return std::move( m_module );
            }

        private:
            /// @brief writes one alternative. if its path condition does not hold, or has no value, the next
            ///        alternative is tried. if there is none left, the code refuses
            void alternative( const model::path_alt_t& alt ) {
                auto* const here{ m_code.label( "path" ) };
                auto* const next{ m_code.label( "next" ) };

                const auto path{ m_inputs.value( alt.m_path ) };

                auto* const holds{ m_code.bit( path ) };
                auto* const taken{ m_code.both( path.m_valid, holds ) };

                m_code.fork( taken, here, next );
                m_code.start( here );

                const auto reached{ m_inputs.mark( ) };

                if ( alt.m_machine )
                    machine( m_fm.m_machines[ *alt.m_machine ], next );
                else if ( alt.m_loop )
                    loop( m_fm.m_loops[ *alt.m_loop ], next );
                else
                    leave( m_inputs, alt.m_result, alt.m_memory );

                m_inputs.undo( reached );
                m_code.start( next );
            }

            /// @brief a word of a buffer: where it is and what it held on entry
            struct cell_t {
                llvm::Value* m_pointer{ }; ///< null for an argument on the stack
                value_t      m_held{ };

                /// an i1, whether the function follows the pointer to its buffer. null if it always does
                llvm::Value* m_there{ };
            };

            const symbolic::c_arena&        m_arena;
            const model::function_model_t&  m_fm;
            std::span< const c_constant_t > m_constants;
            image_base_t                    m_image;
            const calling_t&                m_calling;
            buffers_t                       m_buffers{ };
            symbolic::llvm::c_module        m_module{ }; ///< has to be initialized before m_code
            c_code                          m_code;
            c_values                        m_inputs; ///< over the initial registers and buffers
            std::vector< cell_t >           m_cells{ };
            std::string                     m_error{ };

            /// @brief reads the initial value of every cell: first the variables of the image, then one buffer after
            ///        the other
            std::expected< void, std::string > hold_cells( ) {
                std::vector< std::vector< std::size_t > > of_buffer( m_buffers.m_given.size( ) );
                std::vector< std::size_t >                of_image{ };

                for ( std::size_t o{ }; o < m_fm.m_outputs.size( ); ++o ) {
                    const auto& cell{ m_fm.m_outputs[ o ] };
                    const auto  bits{ 8U * cell.m_size };

                    // stack arguments belong to the function, so nobody reads what it writes there
                    if ( std::ranges::contains( m_calling.m_arguments, cell.m_name ) ) {
                        m_cells[ o ].m_held = m_code.always( m_code.konst( 0, bits ), bits );
                        continue;
                    }

                    if ( emulation::c_emulator::in_scratch( cell.m_address )
                         || !m_image
                         || cell.m_address < *m_image ) {
                        const auto page{
                            [ & ]( const buffer_argument_t& b ) { return b.m_address.align_down( k_page ); } };
                        const auto at{
                            std::ranges::find( m_buffers.m_given, cell.m_address.align_down( k_page ), page ) };

                        if ( at == m_buffers.m_given.end( ) )
                            return std::unexpected( std::format( "{} is no word of a buffer argument", cell.m_name ) );

                        of_buffer[ static_cast< std::size_t >( at - m_buffers.m_given.begin( ) ) ].push_back( o );
                        continue;
                    }

                    of_image.push_back( o );
                    m_code.image_changes( );
                    m_cells[ o ].m_pointer = m_code.image_at( cell.m_address - *m_image );
                    m_cells[ o ].m_held    = m_code.always( m_code.load( m_cells[ o ].m_pointer, bits ), bits );
                    m_inputs.bind( cell.m_name, m_cells[ o ].m_held );
                }

                std::vector< llvm::Value* > followed{ };

                for ( std::size_t k{ }; k < of_buffer.size( ); ++k )
                    if ( const auto done{ hold_buffer( k, of_buffer[ k ], followed ) }; !done )
                        return done;

                keep_apart( buffer_extents( of_buffer, followed ), variable_extents( std::move( of_image ) ) );

                for ( std::size_t k{ }; k < followed.size( ); ++k )
                    if ( const auto& b{ m_buffers.m_given[ k ] }; !b.m_followed.empty( ) )
                        m_code.require( m_code.b( ).CreateOr( followed[ k ], any_of( b.m_ignored ) ) );

                return { };
            }

            /// @brief an i1, whether one of @p conditions has a value and holds
            llvm::Value* any_of( const std::vector< symbolic::id_t >& conditions ) {
                llvm::Value* out{ m_code.no( ) };

                for ( const auto c : conditions ) {
                    const auto v{ m_inputs.value( c ) };

                    out = m_code.b( ).CreateOr( out, m_code.both( v.m_valid, m_code.bit( v ) ) );
                }

                return out;
            }

            /// @brief the value that @p make reads. it only runs if @p there holds or @p always is set, otherwise the
            ///        value is 0
            llvm::Value* read_where(
                const bool always, llvm::Value* const there, const unsigned bits, const auto& make ) {
                if ( always )
                    return make( );

                auto* const kept{ m_code.slot( bits ) };
                auto* const in{ m_code.label( "followed" ) };
                auto* const after{ m_code.label( "after" ) };

                m_code.fork( there, in, after );
                m_code.start( in );
                m_code.store( make( ), kept );
                m_code.jump( after );
                m_code.start( after );

                return m_code.load( kept, bits );
            }

            /// @brief reads the @p cells of buffer @p k. if the function does not follow its pointer they are 0 and
            ///        nothing is read
            /// @param followed receives an i1 with that decision
            std::expected< void, std::string > hold_buffer(
                const std::size_t k, const std::vector< std::size_t >& cells, std::vector< llvm::Value* >& followed ) {
                const auto& b{ m_buffers.m_given[ k ] };
                const auto  always{ b.m_followed.empty( ) };

                followed.push_back( always ? m_code.yes( ) : any_of( b.m_followed ) );

                auto* const there{ followed.back( ) };

                llvm::Value* parent{ };

                if ( b.m_cell ) {
                    parent = buffer_address( m_code, m_buffers, *b.m_cell );

                    if ( parent == nullptr )
                        return std::unexpected( std::format( "nothing holds the pointer to {:#x}", b.m_address ) );
                }

                if ( parent != nullptr )
                    m_buffers.m_bases.push_back( read_where( always, there, 64, [ & ] {
                        return m_code.load( m_code.pointer( parent ), 64 );
                    } ) );
                else if ( const auto a{ argument_named( b.m_register ) } )
                    m_buffers.m_bases.push_back( m_code.argument( *a ) );
                else
                    return std::unexpected( std::format( "{} is no argument", b.m_register ) );

                if ( b.m_on_null ) {
                    auto* const null{ m_code.label( "null" ) };
                    auto* const other{ m_code.label( "other" ) };

                    m_code.fork(
                        m_code.both(
                            there, m_code.b( ).CreateICmpEQ( m_buffers.m_bases.back( ), m_code.konst( 0, 64 ) ) ),
                        null, other );
                    m_code.start( null );

                    if ( b.m_on_null->empty( ) )
                        m_code.refuse( );
                    else
                        m_code.hand_over( *b.m_on_null );

                    m_code.start( other );
                }

                m_code.require( m_code.b( ).CreateOr( is_there( b ), m_code.b( ).CreateNot( there ) ) );

                for ( const auto o : cells ) {
                    const auto& cell{ m_fm.m_outputs[ o ] };
                    const auto  bits{ 8U * cell.m_size };

                    auto* const at{ m_code.pointer( buffer_address( m_code, m_buffers, cell.m_address ) ) };

                    m_cells[ o ] = { at,
                                     m_code.always(
                                         read_where( always, there, bits, [ & ] { return m_code.load( at, bits ); } ),
                                         bits ),
                                     always ? nullptr : there };

                    m_inputs.bind( cell.m_name, m_cells[ o ].m_held );
                }

                return { };
            }

            /// @brief an i1, whether the function itself touches every page of @p b, so that reading all of it is safe
            /// @param b has to be the buffer read last
            llvm::Value* is_there( const buffer_argument_t& b ) {
                if ( b.m_size == 0 )
                    return m_code.yes( );

                const auto [ first, past ]{ b.m_always };
                const auto last{ b.m_from + static_cast< std::int64_t >( b.m_size ) - 1 };

                // there is no part that it always touches. all of it has to be in one page then, because it touches
                // that page somewhere
                if ( first == past )
                    return same_page( b.m_from, last );

                return m_code.both(
                    first <= b.m_from ? m_code.yes( ) : same_page( b.m_from, first ),
                    past > last ? m_code.yes( ) : same_page( past - 1, last ) );
            }

            /// @brief an i1, whether bytes @p x and @p y of the buffer read last are in the same page
            llvm::Value* same_page( const std::int64_t x, const std::int64_t y ) {
                constexpr std::uint64_t k_protected{ 0x1000 }; // memory is protected in pages of this size

                auto&      b{ m_code.b( ) };
                const auto at{ [ & ]( const std::int64_t offset ) {
                    return b.CreateAdd(
                        m_buffers.m_bases.back( ), m_code.konst( static_cast< std::uint64_t >( offset ), 64 ) );
                } };

                return b.CreateICmpULT( b.CreateXor( at( x ), at( y ) ), m_code.konst( k_protected, 64 ) );
            }

            /// @brief the number of the argument called @p name
            [[nodiscard]] std::optional< std::size_t > argument_named( const std::string_view name ) const {
                const auto& names{ m_calling.m_arguments };
                const auto  at{ std::ranges::find( names, name ) };

                return at != names.end( ) ? std::optional{ static_cast< std::size_t >( at - names.begin( ) ) }
                                          : std::nullopt;
            }

            /// @brief memory the function uses as one piece
            struct extent_t {
                llvm::Value*  m_begin{ };
                std::uint64_t m_size{ };
                bool          m_written{ };
                llvm::Value*  m_there{ }; ///< an i1, whether this input uses it
            };

            /// @brief the extents of the buffers
            /// @param of_buffer the cells of each
            /// @param followed whether it is used, an i1 per buffer
            [[nodiscard]] std::vector< extent_t > buffer_extents(
                const std::vector< std::vector< std::size_t > >& of_buffer,
                const std::vector< llvm::Value* >&               followed ) {
                std::vector< extent_t > out{ };

                for ( std::size_t k{ }; k < followed.size( ); ++k ) {
                    const auto& given{ m_buffers.m_given[ k ] };
                    const auto  written{ given.m_written || std::ranges::any_of( of_buffer[ k ], [ & ]( const auto o ) {
                                            return m_fm.changes( m_arena, o );
                                         } ) };

                    out.push_back(
                        { m_code.b( ).CreateAdd(
                              m_buffers.m_bases[ k ],
                              m_code.konst( static_cast< std::uint64_t >( given.m_from ), 64 ) ),
                          given.m_size, written, followed[ k ] } );
                }

                return out;
            }

            /// @brief the extents of the variables @p of_image. variables close to each other form one extent
            [[nodiscard]] std::vector< extent_t > variable_extents( std::vector< std::size_t > of_image ) {
                constexpr std::uint64_t k_close{ 0x40 };

                struct piece_t {
                    binary::c_address m_begin{ };
                    binary::c_address m_end{ };
                    bool              m_written{ };
                };

                std::vector< piece_t > pieces{ };

                std::ranges::sort( of_image, { }, [ & ]( const auto o ) { return m_fm.m_outputs[ o ].m_address; } );

                for ( const auto o : of_image ) {
                    const auto& cell{ m_fm.m_outputs[ o ] };

                    if ( pieces.empty( ) || cell.m_address > pieces.back( ).m_end + k_close )
                        pieces.push_back( { cell.m_address, cell.m_address, false } );

                    auto& last{ pieces.back( ) };

                    last.m_end     = std::max( last.m_end, cell.m_address + cell.m_size );
                    last.m_written = last.m_written || m_fm.changes( m_arena, o );
                }

                std::vector< extent_t > out{ };

                out.reserve( pieces.size( ) );

                for ( const auto& p : pieces )
                    out.push_back(
                        { m_code.b( ).CreatePtrToInt(
                              m_code.image_at( p.m_begin - *m_image ), m_code.b( ).getInt64Ty( ) ),
                          p.m_end - p.m_begin, p.m_written, m_code.yes( ) } );

                return out;
            }

            /// @brief refuses inputs on which a buffer overlaps another one or @p variables, and one of the two is
            ///        written. the model treats all cells as independent
            void keep_apart( const std::vector< extent_t >& buffers, const std::vector< extent_t >& variables ) {
                for ( std::size_t i{ }; i < buffers.size( ); ++i ) {
                    for ( const auto& other : buffers | std::views::drop( i + 1 ) )
                        keep_apart( buffers[ i ], other );

                    for ( const auto& v : variables )
                        keep_apart( buffers[ i ], v );
                }
            }

            void keep_apart( const extent_t& x, const extent_t& y ) {
                if ( x.m_size == 0 || y.m_size == 0 || !( x.m_written || y.m_written ) )
                    return;

                auto& b{ m_code.b( ) };

                auto* const ahead{ b.CreateSub( y.m_begin, x.m_begin ) }; // each one begins behind the end of the other
                auto* const behind{ b.CreateSub( x.m_begin, y.m_begin ) };
                auto* const apart{ m_code.both(
                    b.CreateICmpUGE( ahead, m_code.konst( x.m_size, 64 ) ),
                    b.CreateICmpUGE( behind, m_code.konst( y.m_size, 64 ) ) ) };

                m_code.require( b.CreateOr( apart, b.CreateNot( m_code.both( x.m_there, y.m_there ) ) ) );
            }

            /// @brief writes every changed cell back and returns
            void finish( const std::vector< value_t >& answer ) {
                for ( std::size_t o{ }; o < m_cells.size( ); ++o ) {
                    const auto& c{ m_cells[ o ] };

                    if ( c.m_pointer == nullptr )
                        continue;

                    auto* const now{ m_code.as( answer[ o + 1 ], c.m_held.m_bits ) };

                    if ( now == c.m_held.m_value )
                        continue;

                    auto* const changed{ m_code.label( "changed" ) };
                    auto* const after{ m_code.label( "after" ) };

                    auto* const differs{ m_code.b( ).CreateICmpNE( now, c.m_held.m_value ) };

                    m_code.fork( c.m_there != nullptr ? m_code.both( c.m_there, differs ) : differs, changed, after );
                    m_code.start( changed );
                    m_code.store( now, c.m_pointer );
                    m_code.jump( after );
                    m_code.start( after );
                }

                m_code.give( { .m_rax = answer.front( ) } );
            }

            /// @brief computes rax and the cells. the code refuses if one of them has no value
            std::vector< value_t > answer(
                c_values& values, const symbolic::id_t result, const std::vector< symbolic::id_t >& memory ) {
                if ( memory.size( ) != m_cells.size( ) ) {
                    m_error = std::format(
                        "an exit gives {} output cell(s), the model has {}", memory.size( ), m_cells.size( ) );
                    return { };
                }

                std::vector< symbolic::id_t > roots{ result };

                roots.insert( roots.end( ), memory.begin( ), memory.end( ) );

                return values.known( roots );
            }

            void leave( c_values& values, const symbolic::id_t result, const std::vector< symbolic::id_t >& memory ) {
                if ( const auto a{ answer( values, result, memory ) }; !a.empty( ) )
                    finish( a );
            }

            std::vector< variable_t > variables( const std::vector< model::state_var_t >& vars ) {
                std::vector< variable_t > out{ };

                for ( const auto& v : vars )
                    if ( v.m_live ) {
                        const auto bits{ 8U * v.m_size };

                        out.push_back( { v.m_name, bits, m_code.slot( bits ), m_code.slot( 1 ) } );
                    }

                return out;
            }

            void set( const variable_t& to, const value_t& v ) {
                m_code.store( m_code.as( v, to.m_bits ), to.m_slot );
                m_code.store( v.m_valid, to.m_has );
            }

            value_t get( const variable_t& v ) {
                return { m_code.load( v.m_slot, v.m_bits ), v.m_bits, m_code.load( v.m_has, 1 ) };
            }

            /// @brief computes the next value of the live components of @p vars, none for k_none
            /// @note a value may be missing because it was read past the end of an input buffer. the code refuses then,
            ///       because the step has read memory that is no input
            std::vector< value_t > stepped(
                c_values&                                values,
                const std::vector< model::state_var_t >& vars,
                const std::vector< symbolic::id_t >&     next ) {
                std::vector< value_t > out{ };

                for ( std::size_t v{ }; v < vars.size( ); ++v ) {
                    if ( !vars[ v ].m_live )
                        continue;

                    const auto bits{ 8U * vars[ v ].m_size };

                    if ( v >= next.size( ) || next[ v ] == symbolic::k_none ) {
                        out.push_back( { m_code.konst( 0, bits ), bits, m_code.no( ) } );
                        continue;
                    }

                    auto x{ values.value( next[ v ] ) };

                    if ( !is_true( x.m_valid ) && model::may_read_past_buffer( m_arena, next[ v ] ) ) {
                        m_code.require( x.m_valid );

                        x.m_valid = m_code.yes( );
                    }

                    out.push_back( { m_code.as( x, bits ), bits, x.m_valid } );
                }

                return out;
            }

            /// @brief enters a loop or a machine with its initial state if its entry path holds, otherwise continues at
            ///        @p next
            void enter(
                const symbolic::id_t                     path,
                const std::vector< model::state_var_t >& vars,
                const std::vector< variable_t >&         state,
                llvm::BasicBlock* const                  head,
                llvm::BasicBlock* const                  next ) {
                const auto holds{ decided( m_inputs, { path } ) };

                auto* const in{ m_code.label( "enter" ) };

                m_code.fork( holds.front( ), in, next );
                m_code.start( in );

                std::size_t k{ };

                for ( const auto& v : vars )
                    if ( v.m_live )
                        set( state[ k++ ], m_inputs.value( v.m_initial ) );

                m_code.jump( head );
            }

            /// @brief the values of @p conditions, as i1 each. the code refuses if one of them has no value
            std::vector< llvm::Value* > decided( c_values& values, const std::vector< symbolic::id_t >& conditions ) {
                std::vector< llvm::Value* > out{ };

                for ( const auto& v : values.known( conditions ) )
                    out.push_back( m_code.bit( v ) );

                return out;
            }

            /// @brief checks that one more path that holds gives the same values as the ones before it. values may also
            ///        be missing in both. the code refuses otherwise, like model::run_loop_model does
            /// @param now the values of this path
            /// @param kept the values of the ones before
            /// @param some whether there was one before
            void agree(
                const std::vector< value_t >& now, const std::vector< variable_t >& kept, llvm::Value* const some ) {
                auto& b{ m_code.b( ) };

                auto* const seen{ m_code.load( some, 1 ) };

                llvm::Value* clash{ m_code.no( ) };

                for ( std::size_t v{ }; v < now.size( ); ++v ) {
                    const auto old{ get( kept[ v ] ) };

                    auto* const known{ now[ v ].m_valid };
                    auto* const differ{ b.CreateICmpNE( old.m_value, m_code.as( now[ v ], kept[ v ].m_bits ) ) };

                    clash = b.CreateOr( clash, b.CreateICmpNE( old.m_valid, known ) );
                    clash = b.CreateOr( clash, m_code.both( known, differ ) );
                }

                m_code.require( b.CreateNot( m_code.both( seen, clash ) ) );

                for ( std::size_t v{ }; v < now.size( ); ++v )
                    set( kept[ v ], now[ v ] );

                m_code.store( m_code.yes( ), some );
            }

            void loop( const model::loop_model_t& m, llvm::BasicBlock* const next ) {
                const auto state{ variables( m.m_vars ) };

                auto* const head{ m_code.label( "head" ) };

                enter( m.m_entry_path, m.m_vars, state, head, next );

                m_code.start( head );

                c_values values{ m_arena, m_code, e_reads::constants, m_constants, m_image };

                values.bind_buffers( m_buffers );

                for ( const auto& v : state )
                    values.bind( v.m_name, get( v ) );

                body( m, values, state, head );

                // if no body path holds, the loop ends. several exits may hold, but they have to agree on the answer
                const auto exits{ decided(
                    values, m.m_exits
                                | std::views::transform( &model::exit_t::m_condition )
                                | std::ranges::to< std::vector >( ) ) };

                if ( exits.size( ) == 1 ) {
                    auto* const out{ m_code.label( "exit" ) };

                    m_code.fork( exits.front( ), out, next );
                    m_code.start( out );

                    leave( values, m.m_exits.front( ).m_result, m.m_exits.front( ).m_memory );
                }
                else {
                    agreed_exit( m, values, exits, next );
                }

                if ( m_error.empty( ) )
                    m_error = values.error( );
            }

            /// @brief writes one round of the loop. it goes back to @p head if a body path holds
            void body(
                const model::loop_model_t&       m,
                c_values&                        values,
                const std::vector< variable_t >& state,
                llvm::BasicBlock* const          head ) {
                std::vector< symbolic::id_t > conditions{ };

                conditions.reserve( m.m_paths.size( ) );

                for ( const auto& p : m.m_paths )
                    conditions.push_back( p.m_continue );

                const auto paths{ decided( values, conditions ) };

                // every body path is exact where it holds, so several of them have to give the same state
                const auto several{ m.m_paths.size( ) > 1 };

                auto* const some{ several ? m_code.slot( 1 ) : nullptr };

                const auto kept{ several ? variables( m.m_vars ) : state };

                if ( several )
                    m_code.store( m_code.no( ), some );

                for ( std::size_t p{ }; p < m.m_paths.size( ); ++p ) {
                    auto* const step{ m_code.label( "step" ) };
                    auto* const other{ m_code.label( "other" ) };

                    m_code.fork( paths[ p ], step, other );
                    m_code.start( step );

                    const auto before{ values.mark( ) };
                    const auto now{ stepped( values, m.m_vars, m.m_paths[ p ].m_next ) };

                    values.undo( before );

                    if ( several )
                        agree( now, kept, some );
                    else
                        for ( std::size_t v{ }; v < now.size( ); ++v )
                            set( state[ v ], now[ v ] );

                    m_code.jump( several ? other : head );
                    m_code.start( other );
                }

                if ( !several )
                    return;

                auto* const again{ m_code.label( "again" ) };
                auto* const out{ m_code.label( "out" ) };

                m_code.fork( m_code.load( some, 1 ), again, out );
                m_code.start( again );

                for ( std::size_t v{ }; v < state.size( ); ++v )
                    set( state[ v ], get( kept[ v ] ) );

                m_code.jump( head );
                m_code.start( out );
            }

            void agreed_exit(
                const model::loop_model_t&         m,
                c_values&                          values,
                const std::vector< llvm::Value* >& exits,
                llvm::BasicBlock* const            next ) {
                std::vector< variable_t > kept{ };
                const auto                room{ [ & ]( const unsigned bits ) {
                    kept.push_back( { "", bits, m_code.slot( bits ), m_code.slot( 1 ) } );
                } };

                room( 64 );

                for ( const auto& c : m_cells )
                    room( c.m_held.m_bits );

                auto* const some{ m_code.slot( 1 ) };

                m_code.store( m_code.no( ), some );

                for ( std::size_t k{ }; k < exits.size( ) && m_error.empty( ); ++k ) {
                    auto* const out{ m_code.label( "exit" ) };
                    auto* const other{ m_code.label( "other" ) };

                    m_code.fork( exits[ k ], out, other );
                    m_code.start( out );

                    const auto before{ values.mark( ) };
                    const auto now{ answer( values, m.m_exits[ k ].m_result, m.m_exits[ k ].m_memory ) };

                    values.undo( before );

                    agree( now, kept, some );

                    m_code.jump( other );
                    m_code.start( other );
                }

                auto* const done{ m_code.label( "done" ) };

                m_code.fork( m_code.load( some, 1 ), done, next );
                m_code.start( done );

                std::vector< value_t > all{ };

                all.reserve( kept.size( ) );

                for ( const auto& a : kept )
                    all.push_back( get( a ) );

                finish( all );
            }

            void machine( const model::machine_model_t& m, llvm::BasicBlock* const next ) {
                std::vector< std::vector< variable_t > > states{ };
                std::vector< llvm::BasicBlock* >         heads{ };

                for ( const auto& c : m.m_cuts ) {
                    states.push_back( variables( c.m_vars ) );
                    heads.push_back( m_code.label( "head" ) );
                }

                enter( m.m_entry_path, m.m_cuts[ m.m_entry ].m_vars, states[ m.m_entry ], heads[ m.m_entry ], next );

                for ( std::size_t c{ }; c < m.m_cuts.size( ) && m_error.empty( ); ++c ) {
                    m_code.start( heads[ c ] );

                    c_values values{ m_arena, m_code, e_reads::constants, m_constants, m_image };

                    values.bind_buffers( m_buffers );

                    for ( const auto& v : states[ c ] )
                        values.bind( v.m_name, get( v ) );

                    one_of( values, c, m.m_transitions, [ & ]( const model::transition_t& t ) {
                        const auto now{ stepped( values, m.m_cuts[ t.m_to ].m_vars, t.m_next ) };

                        for ( std::size_t v{ }; v < now.size( ); ++v )
                            set( states[ t.m_to ][ v ], now[ v ] );

                        m_code.jump( heads[ t.m_to ] );
                    } );
                    one_of( values, c, m.m_exits, [ & ]( const model::exit_t& x ) {
                        leave( values, x.m_result, x.m_memory );
                    } );

                    m_code.jump( next ); // no trace has shown this state

                    if ( m_error.empty( ) )
                        m_error = values.error( );
                }
            }

            /// @brief continues with the one of @p choices out of cut point @p cut that holds, written by @p take, or
            ///        behind them if none does. the code refuses if two hold
            template < class Choice, class Take >
            void one_of(
                c_values& values, const std::size_t cut, const std::vector< Choice >& choices, const Take& take ) {
                std::vector< const Choice* >  from{ };
                std::vector< symbolic::id_t > conditions{ };

                for ( const auto& w : choices )
                    if ( w.m_from == cut ) {
                        from.push_back( &w );
                        conditions.push_back( w.m_condition );
                    }

                auto&        b{ m_code.b( ) };
                const auto   held{ decided( values, conditions ) };
                llvm::Value* one{ m_code.no( ) };
                llvm::Value* two{ m_code.no( ) };

                for ( auto* const h : held ) {
                    auto* const again{ m_code.both( one, h ) };

                    two = b.CreateOr( two, again );
                    one = b.CreateOr( one, h );
                }

                if ( held.size( ) > 1 )
                    m_code.require( b.CreateNot( two ) );

                for ( std::size_t k{ }; k < held.size( ); ++k ) {
                    auto* const taken{ m_code.label( "taken" ) };
                    auto* const other{ m_code.label( "other" ) };

                    m_code.fork( held[ k ], taken, other );
                    m_code.start( taken );

                    const auto before{ values.mark( ) };
                    take( *from[ k ] );

                    values.undo( before );
                    m_code.start( other );
                }
            }
        };

    } // namespace

    std::expected< symbolic::llvm::c_module, std::string > write_model_ir(
        const symbolic::c_arena&                   arena,
        const model::function_model_t&             model,
        const std::span< const buffer_argument_t > buffers,
        const std::span< const c_constant_t >      constants,
        const std::string&                         name,
        const refusal_t                            refusal,
        const image_base_t                         image,
        const calling_t&                           calling ) {
        return c_model_writer{ arena, model, constants, image, calling, name }.write( buffers, refusal );
    }

} // namespace devmp::devirt::codegen
