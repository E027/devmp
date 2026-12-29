#include "variants.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <memory>
#include <ranges>
#include <set>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/editor.hpp"
#include "devirt/codegen/compile.hpp"
#include "devirt/model/run.hpp"
#include "devirt/recovery/blocks/left_over.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;
        using values_t = std::unordered_map< std::string, std::uint64_t >;

        /// per input
        constexpr std::uint64_t k_model_steps{ 1'000'000 };

        /// other addresses for the page, to see whether an answer depends on it: other alignments, across a 4 GB
        /// boundary, low halves with and without the sign bit
        constexpr std::array< std::uint64_t, 6 > k_other_pages{ 0x7FF0'3000'0010, 0x1F3'4567'8E68, 0xD4'5FFF'F7C0,
                                                                0x1'4000'3004,    0x8765'4321,     0xFFFF'F9A0 };

        /// @brief the reason why code cannot use @p globals at their addresses, empty if it can
        [[nodiscard]] std::string unplaced(
            const emulation::c_program& image, std::vector< model::memory_input_t > globals ) {
            std::ranges::sort( globals, { }, &model::memory_input_t::m_address );

            binary::c_address end{ };

            for ( const auto& g : globals ) {
                const auto rva{ image.rva_of( g.m_address ) };

                const auto* const s{ rva ? image.section_at( *rva ) : nullptr };

                const auto placed{ s != nullptr
                                       ? s->contains( *rva, g.m_size ) && vmprotect::holds_variables( image, *s )
                                       : rva && binary::pe::c_editor::may_change( image.mapped( ), *rva, g.m_size ) };

                if ( !placed )
                    return std::format( "{} is no variable of the program", g.m_name );

                if ( g.m_address < end )
                    return std::format( "{} is read in two ways", g.m_name );

                end = g.m_address + g.m_size;
            }

            return { };
        }

        /// @brief @p arguments by the names of their symbols. arguments without a name are left out
        [[nodiscard]] values_t named( const auto& names, const function::arguments_t& arguments ) {
            values_t out{ };

            for ( const auto& [ name, value ] : std::views::zip( names, arguments ) )
                out[ name ] = value;

            return out;
        }

        /// @brief runs the model that works on memory
        class c_over_memory {
        public:
            c_over_memory( const function::analysis_t& e, std::vector< std::string > arguments )
                : m_e{ e },
                  m_arguments{ std::move( arguments ) },
                  m_runner{ e.m_native_arena, *e.m_native } {}

            [[nodiscard]] answer_t answer( const function::input_t& input ) const {
                auto out{ answer_at( input, c_emulator::k_scratch ) };

                out.m_globals = input.m_globals; // a model over memory does not write variables
                out.m_moved   = std::ranges::any_of( k_other_pages, [ & ]( const std::uint64_t page ) {
                    const binary::c_address base{ page };
                    const auto              there{ answer_at( input, base ) };

                    return there.m_value.has_value( ) != out.m_value.has_value( )
                        || there.m_value.value_or( 0 ) != function::moved_to( out.m_value.value_or( 0 ), base )
                        || there.m_faulted != out.m_faulted
                        || there.m_page != function::moved_to( out.m_page, base );
                } );

                return out;
            }

            [[nodiscard]] std::vector< std::size_t > nodes_per_block( ) const { return m_runner.nodes_per_block( ); }

        private:
            [[nodiscard]] answer_t answer_at( const function::input_t& input, const binary::c_address base ) const {
                auto  call{ function::call_with( m_e, input, base ) };
                auto  in{ named( m_arguments, call.m_arguments ) };
                auto& page{ call.m_page };

                const model::native_memory_t memory{
                    .m_read =
                        [ & ]( const std::uint64_t at, const std::uint8_t size ) {
                            return binary::read_number( page, binary::c_address{ at } - base, size );
                        },
                    .m_write =
                        [ & ]( const std::uint64_t at, const std::uint8_t size, const std::uint64_t value ) {
                            return binary::write_number( page, binary::c_address{ at } - base, value, size );
                        } };

                const auto r{ m_runner.run( in, memory, k_model_steps ) };

                return { .m_value = r.m_value, .m_faulted = r.m_faulted, .m_page = std::move( page ) };
            }

            const function::analysis_t& m_e;
            std::vector< std::string >  m_arguments{ }; ///< their symbols
            model::c_native_runner      m_runner;
        };

        /// @brief runs the model that works on cells, a symbol for every memory location
        class c_over_cells {
        public:
            explicit c_over_cells( const function::analysis_t& e )
                : m_e{ e },
                  m_globals{ function::globals_of( e ) },
                  m_runner{ e.m_arena, *e.m_model } {}

            [[nodiscard]] answer_t answer( const function::input_t& input ) {
                const auto r{ m_runner.run( cells_of( input ), k_model_steps ) };

                using enum model::loop_eval_t::e_status;

                if ( r.m_status != ok )
                    return { .m_stopped = r.m_status == limit };

                answer_t out{ .m_value = r.m_value, .m_page = input.m_page, .m_globals = input.m_globals };

                for ( const auto& [ cell, value ] : std::views::zip( m_e.m_model->m_outputs, r.m_memory ) )
                    if ( c_emulator::in_scratch( cell.m_address ) )
                        function::put_at( out.m_page, cell.m_address, value, cell.m_size );
                    else if ( const auto g{
                                  std::ranges::find( m_globals, cell.m_address, &model::memory_input_t::m_address ) };
                              g != m_globals.end( ) )
                        out.m_globals[ static_cast< std::size_t >( g - m_globals.begin( ) ) ] = value;

                return out;
            }

        private:
            [[nodiscard]] values_t cells_of( const function::input_t& input ) const {
                auto out{ named( arch::k_win64.register_names( ), input.m_arguments ) };

                for ( const auto& m : m_e.m_options.m_memory_inputs )
                    if ( function::on_stack( m ) )
                        out[ m.m_name ] = input.m_arguments[ function::argument_index( m ) ]
                                        & symbolic::width_mask( m.m_size );
                    else if ( c_emulator::in_scratch( m.m_address ) )
                        out[ m.m_name ] =
                            binary::read_number( input.m_page, c_emulator::scratch_offset( m.m_address ), m.m_size )
                                .value_or( 0 );

                for ( const auto& [ g, value ] : std::views::zip( m_globals, input.m_globals ) )
                    out[ g.m_name ] = value;

                return out;
            }

            const function::analysis_t&          m_e;
            std::vector< model::memory_input_t > m_globals{ };
            model::c_function_runner             m_runner;
        };

        /// @brief describes the objects of an analysis to the code generator
        /// @note the code checks one object after the other. the conditions of an object may read earlier ones only,
        ///       hence the order
        class c_buffers {
        public:
            /// @param on_null per object, see codegen::buffer_argument_t::m_on_null
            /// @param always per object the part that every call touching the object touches
            c_buffers(
                const function::analysis_t&                           e,
                const std::span< const std::optional< std::string > > on_null,
                const std::span< const extent_t >                     always )
                : m_e{ e },
                  m_on_null{ on_null },
                  m_always{ always },
                  m_done( e.m_objects.size( ) ) {}

            /// @brief an error if there is no such order
            [[nodiscard]] std::expected< std::vector< codegen::buffer_argument_t >, std::string > in_order( ) {
                std::vector< codegen::buffer_argument_t > out{ };

                while ( some_left( ) ) {
                    const auto before{ out.size( ) };

                    for ( std::size_t k{ }; k < m_done.size( ); ++k )
                        if ( m_e.m_objects[ k ].m_used && !m_done[ k ] && ready( m_e.m_objects[ k ] ) ) {
                            out.push_back( buffer( k ) );

                            m_done[ k ] = true;
                        }

                    if ( out.size( ) == before )
                        return std::unexpected( "which of its pointers it follows depends on what they point to" );
                }

                return out;
            }

        private:
            [[nodiscard]] bool some_left( ) const {
                return std::ranges::any_of( std::views::zip( m_e.m_objects, m_done ), []( const auto& x ) {
                    return std::get< 0 >( x ).m_used && !std::get< 1 >( x );
                } );
            }

            /// @brief whether @p address may be read already: it is outside of all objects, or in one that has been
            ///        checked
            [[nodiscard]] bool known( const binary::c_address address ) const {
                const auto o{ std::ranges::find_if( m_e.m_objects, [ address ]( const function::object_t& one ) {
                    return one.has( address );
                } ) };

                return o == m_e.m_objects.end( ) || m_done[ static_cast< std::size_t >( o - m_e.m_objects.begin( ) ) ];
            }

            [[nodiscard]] bool ready( const function::object_t& o ) const {
                std::set< std::string > read{ };

                for ( const auto c : o.m_followed )
                    m_e.m_arena.collect_symbols( c, read );

                return ( !o.m_cell || known( *o.m_cell ) )
                    && std::ranges::all_of( m_e.m_options.m_memory_inputs, [ & ]( const model::memory_input_t& m ) {
                           return !read.contains( m.m_name ) || known( m.m_address );
                       } );
            }

            [[nodiscard]] codegen::buffer_argument_t buffer( const std::size_t k ) const {
                const auto&                o{ m_e.m_objects[ k ] };
                codegen::buffer_argument_t out{ };

                out.m_address  = o.m_address;
                out.m_cell     = o.m_cell;
                out.m_followed = o.m_followed;
                out.m_ignored  = o.m_ignored;
                out.m_written  = o.m_written;

                if ( !o.m_cell )
                    out.m_register = o.pointer( );
                else
                    out.m_on_null = m_on_null[ k ];

                out.m_always = { m_always[ k ].m_begin, m_always[ k ].m_end };

                reach_all( o, out );

                return out;
            }

            /// @brief sets the extent of @p b to the part of @p o that the analysis has seen: its cells, and pointers
            ///        stored in it
            void reach_all( const function::object_t& o, codegen::buffer_argument_t& b ) const {
                const auto reach{ [ & ]( const binary::c_address address, const std::uint8_t size ) {
                    if ( !o.has( address ) )
                        return;

                    const auto from{ static_cast< std::int64_t >( address - o.m_address ) };
                    const auto end{ std::max( b.m_from + static_cast< std::int64_t >( b.m_size ), from + size ) };

                    b.m_from = b.m_size == 0 ? from : std::min( b.m_from, from );
                    b.m_size = static_cast< std::uint64_t >( end - b.m_from );
                } };

                for ( const auto& m : m_e.m_options.m_memory_inputs )
                    reach( m.m_address, m.m_size );

                for ( const auto& held : m_e.m_objects )
                    if ( held.m_cell )
                        reach( *held.m_cell, sizeof( std::uint64_t ) );
            }

            const function::analysis_t&                     m_e;
            std::span< const std::optional< std::string > > m_on_null{ };
            std::span< const extent_t >                     m_always{ };
            std::vector< bool >                             m_done{ };
        };

        /// @brief wraps @p write: arguments and null cases always come from @p own, and the functions of @p inner are
        ///        linked into the module
        [[nodiscard]] write_t with_nulls( codegen::calling_t own, std::vector< null_code_t > inner, write_t write ) {
            return [ own = std::move( own ), inner = std::move( inner ),
                     write = std::move( write ) ]( const codegen::calling_t& as ) {
                auto how{ as };

                how.m_arguments = own.m_arguments;
                how.m_on_null   = own.m_on_null;

                auto ir{ write( how ) };

                for ( const auto& n : inner )
                    ir = std::move( ir ).and_then( [ & ]( symbolic::llvm::c_module&& into ) {
                        return n.m_ir( as ).and_then( [ & ]( const symbolic::llvm::c_module& other ) {
                            return codegen::link( std::move( into ), other );
                        } );
                    } );

                return ir;
            };
        }

        /// @brief the variant that works on memory, none if there is no such model or if it is not valid
        [[nodiscard]] std::optional< variant_t > over_memory(
            const function::analysis_t& e,
            const std::string&          name,
            const codegen::calling_t&   calling,
            diagnostics::c_journal&     log ) {
            const auto pointers{ std::ranges::count( e.m_objects, true, &function::object_t::m_used ) };

            if ( !e.m_native ) {
                log.debug( "no form over memory: {}", e.m_native.error( ) );
                return std::nullopt;
            }

            // the model assumes that buffers do not overlap, and their sizes are unknown here
            if ( pointers > 1 && e.m_native->m_writes ) {
                log.debug( "no form over memory: it writes, with {} pointers", pointers );
                return std::nullopt;
            }

            const auto model{ std::make_shared< const c_over_memory >( e, calling.m_arguments ) };

            log.debug( "native form: nodes per block {}", model->nodes_per_block( ) );

            return variant_t{ "over memory",
                              [ &e, name ]( const codegen::calling_t& as ) {
                                  return codegen::write_native_ir(
                                      e.m_native_arena, *e.m_native, name, std::nullopt, as );
                              },
                              [ model ]( const function::input_t& input ) { return model->answer( input ); } };
        }

        [[nodiscard]] write_t cells_ir(
            const emulation::c_program&                                   image,
            const function::analysis_t&                                   e,
            const std::string&                                            name,
            std::shared_ptr< const std::vector< codegen::c_constant_t > > constants,
            std::vector< codegen::buffer_argument_t >                     reached ) {
            return [ &e, &image, name, constants = std::move( constants ),
                     reached = std::move( reached ) ]( const codegen::calling_t& as ) {
                return codegen::write_model_ir(
                    e.m_arena, *e.m_model, reached, *constants, name, std::nullopt, image.base( ), as );
            };
        }

        /// @brief the variant made from the blocks of the protected code. it covers every path, null pointers included
        /// @note there is no model to ask, so the compiled code is compared with the protected function on every input
        [[nodiscard]] variant_t by_blocks(
            const emulation::c_program& image, recovery::blocks::lifted_function_t& f, const std::string& name ) {
            return { "by its blocks",
                     [ &image, &f, name,
                       tree = recovery::blocks::with_left_over( f, 0, false ) ]( const codegen::calling_t& as ) {
                         const auto of_tree{ codegen::calling_of( f.m_arena, tree ) };
                         auto       how{ as };

                         how.m_arguments          = of_tree.m_arguments;
                         how.m_arguments_in_place = of_tree.m_arguments_in_place;

                         how.m_on_null.clear( );

                         return codegen::write_effects_ir(
                             f.m_arena, tree, { c_emulator::k_lowest_frame, c_emulator::k_stack_arguments }, image,
                             name, std::nullopt, how );
                     },
                     []( const function::input_t& ) { return answer_t{ .m_unasked = true }; } };
        }

        /// @brief the variants that work on cells. addresses inside of buffers stay the numbers they were in the
        ///        analysis, and if it makes a difference there is a second variant that computes them from the pointers
        ///        of the caller
        [[nodiscard]] std::expected< std::vector< variant_t >, std::string > over_cells(
            const emulation::c_program&                           image,
            const function::analysis_t&                           e,
            const std::string&                                    name,
            const codegen::calling_t&                             calling,
            const std::span< const std::optional< std::string > > on_null,
            const std::span< const extent_t >                     always ) {
            const auto buffers{ c_buffers{ e, on_null, always }.in_order( ) };

            if ( !buffers )
                return std::unexpected( buffers.error( ) );

            const auto constants{
                std::make_shared< const std::vector< codegen::c_constant_t > >( constants_of( image ) ) };
            const auto text{ [ & ]( const write_t& write ) {
                const auto ir{ write( calling ) };
                return ir ? ir->text( ) : ir.error( );
            } };

            auto still{ *buffers };

            for ( auto& b : still )
                b.m_moves = false;

            const auto as_numbers{ cells_ir( image, e, name, constants, still ) };
            const auto as_addresses{ cells_ir( image, e, name, constants, *buffers ) };
            const auto model{ std::make_shared< c_over_cells >( e ) };
            const auto answers{ [ model ]( const function::input_t& input ) { return model->answer( input ); } };

            std::vector< variant_t > out{ { "over the cells", as_numbers, answers } };

            if ( !still.empty( ) && text( as_numbers ) != text( as_addresses ) )
                out.push_back( { "over the cells, addresses moved", as_addresses, answers } );

            return out;
        }

    } // namespace

    std::vector< codegen::c_constant_t > constants_of( const emulation::c_program& image ) {
        std::vector< codegen::c_constant_t > out{ };

        for ( const auto& s : image.sections( ) ) {
            if ( !s.constant( ) || s.m_virtual_size == 0 )
                continue;

            out.push_back( { image.address_of( s.m_rva ), { std::from_range, image.bytes_of( s ) } } );
        }

        return out;
    }

    std::expected< codegen::calling_t, std::string > calling_of( const function::analysis_t& e ) {
        codegen::calling_t out{ };
        const auto         no_argument{ []( const std::string_view name ) {
            return std::unexpected( std::format( "{} on the caller's stack is no argument", name ) );
        } };
        const auto         make_room{ [ & ]( const std::size_t k ) {
            if ( k >= c_emulator::k_max_arguments )
                return false;

            out.m_arguments.resize( std::max( out.m_arguments.size( ), k + 1 ) );

            return true;
        } };

        for ( const auto& m : e.m_options.m_memory_inputs | std::views::filter( function::on_stack ) ) {
            const auto k{ function::argument_index( m ) };

            if ( m.m_address != m.m_address.align_down( sizeof( std::uint64_t ) ) || !make_room( k ) )
                return no_argument( m.m_name );

            if ( !out.m_arguments[ k ].empty( ) )
                return std::unexpected( std::format( "{} is read in two ways", m.m_name ) );

            out.m_arguments[ k ] = m.m_name;
        }

        for ( const auto& o : e.m_objects )
            if ( !o.m_cell ) {
                if ( !make_room( o.m_argument ) )
                    return no_argument( o.pointer( ) );

                out.m_arguments[ o.m_argument ] = o.pointer( );
            }

        return out;
    }

    std::expected< variants_t, std::string > variants_of(
        const emulation::c_program&                 image,
        const function::analysis_t&                 e,
        const std::string&                          name,
        const std::span< const null_code_t* const > nulls,
        const std::span< const extent_t >           always,
        const std::size_t                           taken,
        recovery::blocks::lifted_function_t* const  lifted,
        diagnostics::c_journal&                     log ) {
        if ( lifted != nullptr )
            return variants_t{ .m_variants = { by_blocks( image, *lifted, name ) } };

        auto calling{ calling_of( e ) };

        if ( !calling )
            return std::unexpected( calling.error( ) );

        calling->m_arguments.resize( taken );

        std::vector< null_code_t >                  inner{ }; // the functions for calls with one more null pointer
        std::vector< std::optional< std::string > > on_null( e.m_objects.size( ) );

        for ( std::size_t k{ }; k < nulls.size( ); ++k ) {
            if ( nulls[ k ] == nullptr )
                continue;

            on_null[ k ] = nulls[ k ]->m_ir ? nulls[ k ]->m_name : std::string{ };

            if ( nulls[ k ]->m_ir )
                inner.push_back( *nulls[ k ] );

            if ( !e.m_objects[ k ].m_cell )
                calling->m_on_null.push_back( { e.m_objects[ k ].m_argument, *on_null[ k ] } );
        }

        if ( const auto why{ unplaced( image, function::globals_of( e ) ) }; !why.empty( ) )
            return std::unexpected( why );

        variants_t out{ *std::move( calling ) };

        if ( auto variant{ over_memory( e, name, out.m_calling, log ) } )
            out.m_variants.push_back( *std::move( variant ) );

        if ( e.m_model ) {
            auto cells{ over_cells( image, e, name, out.m_calling, on_null, always ) };

            if ( !cells )
                return std::unexpected( cells.error( ) );

            out.m_variants.append_range( *std::move( cells ) );
        }

        if ( out.m_variants.empty( ) )
            return std::unexpected( std::format( "no model: {}", e.m_model.error( ) ) );

        for ( auto& f : out.m_variants )
            f.m_ir = with_nulls( out.m_calling, inner, std::move( f.m_ir ) );

        return out;
    }

} // namespace devmp::devirt::judge
