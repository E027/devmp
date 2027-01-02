#include "rebuild.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <concepts>
#include <cstring>
#include <format>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/cxx_function.hpp"
#include "binary/pe/editor.hpp"
#include "binary/pe/guard_tables.hpp"
#include "devirt/codegen/ir_writer.hpp"

namespace devmp::devirt {

    namespace {

        using arch::x64::k_int3;

        constexpr auto k_jump_size{ arch::x64::k_branch_size };

        /// @brief the end of the function at @p rva, as far as it is known. without an entry in the exception table
        ///        only the bytes for a jump are safe, another function may follow directly
        [[nodiscard]] binary::c_rva end_of( const emulation::c_program& image, const binary::c_rva rva ) {
            for ( const auto& f : image.functions( ) )
                if ( f.m_begin == rva )
                    return f.m_end;

            return rva + k_jump_size;
        }

        /// @brief turns the call in @p raw, decoded as @p dec, into a jump to the same place. false for unusual forms,
        ///        and if the target is read through rsp
        [[nodiscard]] bool make_jump( const std::span< std::uint8_t > raw, const arch::x64::instruction_t& dec ) {
            constexpr std::uint8_t k_indirect{ 0xFF };
            constexpr std::uint8_t k_operation{
                0x38 }; // the field of the next byte that makes it a call (2) or a jump (4)
            constexpr std::uint8_t k_is_call{ 2U << 3U };
            constexpr std::uint8_t k_is_jump{ 4U << 3U };

            if ( raw[ 0 ] == arch::x64::k_call ) {
                raw[ 0 ] = arch::x64::k_jump;
                return true;
            }

            const auto  at{ ( raw[ 0 ] & 0xF0U ) == 0x40 ? std::size_t{ 1 } : std::size_t{ } }; // behind a REX prefix
            const auto& to{ dec.m_operands.front( ) };

            if ( raw[ at ] != k_indirect
                 || ( raw[ at + 1 ] & k_operation ) != k_is_call
                 || ( to.m_base.gpr( ) && to.m_base.m_index == arch::k_rsp ) )
                return false;

            raw[ at + 1 ] = static_cast< std::uint8_t >( ( raw[ at + 1 ] & ~k_operation ) | k_is_jump );

            return true;
        }

        /// @brief appends the instruction at @p src to @p out so that it does the same at @p dst. returns its length,
        ///        or none if it cannot be moved
        /// @param rva the function it belongs to. the jump there overwrites the first bytes, so an instruction that
        ///        refers to them cannot be moved
        /// @note distances to other places are adjusted. a short one (rel8) has no room for that, such an instruction
        ///       cannot be moved either
        /// @note a call keeps its old return address, because a protected body computes its next place from it
        [[nodiscard]] std::optional< std::uint8_t > copy_instruction(
            const emulation::c_program&  image,
            const binary::c_rva          rva,
            const binary::c_rva          src,
            const binary::c_rva          dst,
            std::vector< std::uint8_t >& out ) {
            std::array< std::uint8_t, 16 > raw{ };

            for ( std::size_t i{ }; i < raw.size( ); ++i )
                raw[ i ] = image.read< std::uint8_t >( src + static_cast< std::uint32_t >( i ) ).value_or( 0 );

            const auto dec{ arch::x64::decode( raw ) };

            if ( !dec )
                return std::nullopt;

            if ( dec->m_flow == arch::x64::e_control_flow::call ) {
                const auto returns_to{ src + dec->m_length };
                const auto pushed{
                    arch::x64::push_address( dst + static_cast< std::uint32_t >( out.size( ) ), returns_to ) };

                if ( returns_to < rva + k_jump_size || !pushed || !make_jump( raw, *dec ) )
                    return std::nullopt;

                out.append_range( *pushed );
            }

            const auto at{ out.size( ) };

            out.append_range( std::span{ raw }.first( dec->m_length ) );

            if ( dec->m_relative.m_size == 0 )
                return dec->m_length;

            if ( dec->m_relative.m_size != sizeof( binary::distance_t ) )
                return std::nullopt;

            // the distance counts from the end of the instruction, and an immediate may follow the field
            const auto field{ dec->m_relative.m_offset };
            const auto rest{ dec->m_length - field - static_cast< std::int64_t >( sizeof( binary::distance_t ) ) };
            const auto target{ src.value( ) + rest + binary::read_target( raw, field ).value_or( 0 ) };

            if ( ( target > rva.value( ) && target < ( rva + k_jump_size ).value( ) )
                 || !binary::write_target( out, at + field, target - dst.value( ) - rest ) )
                return std::nullopt;

            return dec->m_length;
        }

        /// @brief makes a trampoline at @p to that runs the original body of the function at @p rva. the new code jumps
        ///        to it if it does not know an answer
        /// @note the jump at @p rva overwrites the first five bytes of the body. the trampoline has a copy of the
        ///       instructions there and jumps to the rest
        /// @return none if one of these instructions cannot be moved, see copy_instruction. the function has to stay
        ///        virtual then
        [[nodiscard]] std::optional< std::vector< std::uint8_t > > relocate_prologue(
            const emulation::c_program& image, const binary::c_rva rva, const binary::c_rva to ) {
            std::vector< std::uint8_t > out{ };
            std::uint32_t               copied{ };

            while ( copied < k_jump_size ) {
                const auto length{ copy_instruction( image, rva, rva + copied, to, out ) };

                if ( !length )
                    return std::nullopt;

                copied += *length;
            }

            // the rest of the body is still in place
            const auto rest{ arch::x64::jump( to + static_cast< std::uint32_t >( out.size( ) ), rva + copied ) };

            if ( !rest )
                return std::nullopt;

            out.append_range( *rest );

            return out;
        }

        class c_rebuilder {
        public:
            c_rebuilder(
                const binary::pe::c_file&              file,
                const emulation::c_program&            image,
                const std::span< const replacement_t > functions,
                const binary::pe::section_t* const     vm )
                : m_image{ image },
                  m_functions{ functions },
                  m_vm{ vm },
                  m_edit{ file, k_int3 },
                  m_new{ m_edit.next_section( ) } {}

            std::expected< rebuilt_t, std::string > make( ) {
                // one function that can go back to its original body is enough to keep the VM
                const auto wipe{ m_vm != nullptr && std::ranges::none_of( m_functions, &replacement_t::m_can_refuse ) };

                if ( wipe )
                    m_erased.push_back( m_vm );

                if ( const auto* const loader{ m_image.loader( ) }; wipe && loader != nullptr ) {
                    m_erased.push_back( m_image.section_at( m_image.entry( ) ) );

                    for ( const auto& [ which, table ] : loader->m_tables )
                        if ( const auto r{ m_edit.set_directory( which, table ) }; !r )
                            return std::unexpected( r.error( ) );
                }

                if ( !wipe )
                    for ( const auto& hidden : m_image.hidden_references( ) )
                        if ( const auto r{ m_edit.write( hidden.m_rva, hidden.m_bytes ) }; !r )
                            return std::unexpected( r.error( ) );

                for ( const auto& f : m_functions )
                    if ( const auto r{ place( f, wipe ) }; !r )
                        return std::unexpected( r.error( ) );

                const auto size{ m_code.size( ) };

                if ( const auto a{ m_edit.append_section(
                         ".devmp", std::move( m_code ),
                         binary::pe::k_code | binary::pe::k_execute | binary::pe::k_read ) };
                     !a )
                    return std::unexpected( a.error( ) );

                const auto table{ write_exceptions( wipe ) };

                if ( !table )
                    return std::unexpected( table.error( ) );

                if ( const auto imports{ write_imports( wipe ) }; !imports )
                    return std::unexpected( imports.error( ) );

                for ( const auto* const s : m_erased )
                    if ( const auto erased{ erase( *s ) }; s == m_vm )
                        m_out.m_vm_wiped = erased;

                m_out.m_code_size = *table
                                      ? static_cast< std::size_t >( ( *table )->m_rva + ( *table )->m_size - m_new )
                                      : size;
                m_out.m_file      = std::move( m_edit ).finish( );

                return std::move( m_out );
            }

        private:
            const emulation::c_program&                 m_image;
            std::span< const replacement_t >            m_functions;
            const binary::pe::section_t*                m_vm; ///< the section to erase, null if the VM stays
            binary::pe::c_editor                        m_edit;
            std::vector< const binary::pe::section_t* > m_erased{ }; ///< that of the VM and that of its loader
            std::set< binary::c_rva >                   m_slots{ };  ///< of the imports that the new code uses
            binary::c_rva                               m_new;       ///< address of the new section
            std::vector< std::uint8_t >                 m_code{ };
            std::vector< binary::pe::function_t >       m_unwind{ }; ///< entries for the new code, sorted
            rebuilt_t                                   m_out{ };

            /// @brief aligns the next block of the new code to 16 bytes and returns its offset
            std::size_t start_block( ) {
                constexpr std::size_t k_aligned{ 16 };

                m_code.resize( binary::align_up( m_code.size( ), k_aligned ), k_int3 );

                return m_code.size( );
            }

            /// @brief makes the reference @p r of @p code point to @p rva, false if that is not possible
            /// @param block where @p code is in the new section
            [[nodiscard]] bool refer(
                const binary::pe::object::block_t& code,
                const std::size_t                  r,
                const std::size_t                  block,
                const binary::c_rva                rva ) {
                return binary::write_target( m_code, block + r, ( rva - m_new ) + code.addend( r ) );
            }

            /// @brief adds the code of @p f to the new section and puts a jump to it at its old place
            std::expected< void, std::string > place( const replacement_t& f, const bool wipe ) {
                return lay( f ).and_then( [ & ]( const binary::c_rva at ) { return replace( f.m_rva, at, wipe ); } );
            }

            /// @brief adds the filters of @p f, then its code. returns the address of the function
            std::expected< binary::c_rva, std::string > lay( const replacement_t& f ) {
                std::map< binary::c_rva, binary::c_rva > filters{ };

                for ( const auto& filter : f.m_filters ) {
                    const auto at{
                        lay( { .m_rva = filter.m_rva, .m_code = filter.m_code, .m_entry = filter.m_entry }, { } ) };

                    if ( !at )
                        return at;

                    filters.emplace( filter.m_rva, *at );
                    m_out.m_filters.emplace( std::pair{ f.m_rva, filter.m_rva }, *at );
                }

                return lay( f, filters );
            }

            /// @brief adds the code of @p f and resolves its references. returns the address of the function
            /// @param filters the new filters by their old address
            std::expected< binary::c_rva, std::string > lay(
                const replacement_t& f, const std::map< binary::c_rva, binary::c_rva >& filters ) {
                const auto block{ start_block( ) };
                const auto placed{ m_new + static_cast< std::uint32_t >( block ) };

                m_code.append_range( f.m_code.m_bytes );

                for ( const auto& u : f.m_code.m_unwind )
                    m_unwind.push_back( { placed + u.m_begin, placed + u.m_end, placed + u.m_data } );

                for ( const auto r : f.m_code.references_to( codegen::k_image ) ) {
                    if ( !refer( f.m_code, r, block, { } ) )
                        return std::unexpected( std::format( "{:#x}: the image is out of its reach", f.m_rva ) );

                    if ( const auto to{ f.m_code.addend( r ) }; std::in_range< std::uint32_t >( to ) )
                        m_slots.emplace( static_cast< std::uint32_t >( to ) );
                }

                if ( const auto t{ bind_tables( f, block, placed, filters ) }; !t )
                    return std::unexpected( t.error( ) );

                // the code calls a filter itself to pass its frame
                for ( const auto& [ name, r ] : f.m_code.m_references )
                    if ( const auto was{ codegen::filter_of( name ) };
                         was && !refer( f.m_code, r, block, now_at( *was, filters ) ) )
                        return std::unexpected( std::format( "{:#x}: a filter is out of its reach", f.m_rva ) );

                const auto fallback{ f.m_code.references_to( codegen::k_fallback ) };

                if ( f.m_can_refuse ) {
                    if ( const auto t{ place_fallback( f, fallback, block ) }; !t )
                        return std::unexpected( t.error( ) );
                }
                else if ( !fallback.empty( ) ) {
                    return std::unexpected( std::format( "{:#x}: the code refuses but is not marked so", f.m_rva ) );
                }

                return placed + static_cast< std::uint32_t >( f.m_entry );
            }

            /// @brief the current address of the filter that was at @p rva. only those in @p filters have moved
            [[nodiscard]] static binary::c_rva now_at(
                const binary::c_rva rva, const std::map< binary::c_rva, binary::c_rva >& filters ) {
                const auto anew{ filters.find( rva ) };

                return anew != filters.end( ) ? anew->second : rva;
            }

            /// @brief resolves the references in the exception tables of @p f: to the code, to the tables themselves,
            ///        to the handler and to the filters
            /// @param block where the code is in the new section
            /// @param placed its address in the image
            /// @param filters the new filters by their old address
            std::expected< void, std::string > bind_tables(
                const replacement_t&                            f,
                const std::size_t                               block,
                const binary::c_rva                             placed,
                const std::map< binary::c_rva, binary::c_rva >& filters ) {
                const auto named{ [ & ]( const std::string& name ) -> std::optional< binary::c_rva > {
                    if ( codegen::is_handler( name ) )
                        return f.m_handler;

                    return codegen::filter_of( name ).transform(
                        [ & ]( const binary::c_rva was ) { return now_at( was, filters ); } );
                } };

                for ( const auto& [ name, at ] : f.m_code.m_rva_references ) {
                    const auto there{ name.empty( ) ? std::optional{ placed } : named( name ) };
                    const auto further{ binary::read< std::uint32_t >( m_code, block + at ) };

                    if ( !further || !there )
                        return std::unexpected( std::format( "{:#x}: its exception tables need {}", f.m_rva, name ) );

                    const auto rva{ *there + *further };

                    std::memcpy( &m_code[ block + at ], &rva, sizeof( rva ) );
                }

                return { };
            }

            /// @brief puts a jump to @p by at @p rva
            /// @param whole also erase the rest of the old body. only possible together with the VM, because the
            ///        protector keeps parts of the VM in the bodies it has emptied, and other functions use them
            std::expected< void, std::string > replace(
                const binary::c_rva rva, const binary::c_rva by, const bool whole ) {
                const auto size{ whole ? static_cast< std::uint32_t >( end_of( m_image, rva ) - rva ) : k_jump_size };
                const auto jump{ arch::x64::jump( rva, by ) };

                if ( !jump || size < k_jump_size || !m_edit.fill( rva, size, k_int3 ) || !m_edit.write( rva, *jump ) )
                    return std::unexpected( std::format( "no room for a jump at {:#x}", rva ) );

                return { };
            }

            [[nodiscard]] std::optional< binary::pe::c_cxx_function > cxx_function_at(
                const binary::pe::function_t& f ) const {
                const auto handler{ m_image.handler_of( f ) };
                return handler ? binary::pe::c_cxx_function::read( m_image.pe( ), *handler ) : std::nullopt;
            }

            /// @brief writes the exception table behind the new code and returns where it is. none if the table of the
            ///        file can stay as it is
            /// @param wipe leave out the entries of erased functions, and those whose C++ tables name erased code, like
            ///        the ones of their catch blocks. IDA shows no try block in the whole file if it finds that gone
            /// @note the entries of the new code come last, because the table has to be sorted by address
            std::expected< std::optional< binary::pe::directory_t >, std::string > write_exceptions( const bool wipe ) {
                const auto& file{ m_edit.original( ) };
                const auto  table{ file.directory( binary::pe::e_directory::exceptions ) };
                const auto  at{ file.offset_of( table.m_rva, table.m_size ) };
                const auto  stays{ [ & ]( const binary::c_rva rva ) {
                    const auto* const s{ m_image.section_at( rva ) };
                    return s != nullptr && !std::ranges::contains( m_erased, s );
                } };
                const auto  moved{ wipe && table.m_size != 0 && at && !stays( table.m_rva ) };

                if ( !moved && m_unwind.empty( ) )
                    return std::nullopt;

                const auto count{ table.m_size / sizeof( binary::pe::function_t ) };

                std::vector< binary::pe::function_t > entries( at ? count : 0 );

                if ( !entries.empty( ) )
                    std::memcpy(
                        entries.data( ), &file.bytes( )[ *at ], entries.size( ) * sizeof( binary::pe::function_t ) );

                if ( wipe ) {
                    /// of the functions with new code, with their ends
                    std::map< binary::c_rva, binary::c_rva > bodies{ };

                    for ( const auto& f : m_functions )
                        bodies.emplace( f.m_rva, end_of( m_image, f.m_rva ) );

                    const auto is_erased{ [ & ]( const binary::c_rva rva ) {
                        const auto next{ bodies.upper_bound( rva ) };
                        return !stays( rva ) || ( next != bodies.begin( ) && rva < std::prev( next )->second );
                    } };

                    // a function with new code still begins at its old place, with a jump
                    const auto leads_nowhere{
                        [ & ]( const binary::c_rva rva ) { return is_erased( rva ) && !bodies.contains( rva ); } };

                    std::erase_if( entries, [ & ]( const binary::pe::function_t& f ) {
                        const auto cxx{ cxx_function_at( f ) };

                        return is_erased( f.m_begin )
                            || !stays( f.last( ) )
                            || !stays( f.m_unwind )
                            || ( cxx && std::ranges::any_of( cxx->places_in_code( ), leads_nowhere ) );
                    } );
                }

                m_out.m_log.info( "exception table: {} of {} functions", entries.size( ), count );

                if ( !m_unwind.empty( ) )
                    m_out.m_log.info( "exception table: {} function(s) of the new code", m_unwind.size( ) );

                entries.append_range( m_unwind );

                return m_edit.replace_exception_table( entries );
            }

            /// @brief writes the table for the imports that the protector had hidden, if it had
            /// @param alone the protector's loader is left out, which would fill some of the slots itself
            std::expected< void, std::string > write_imports( const bool alone ) {
                const auto* const loader{ m_image.loader( ) };

                if ( loader == nullptr )
                    return { };

                std::vector< binary::pe::import_t >      imports{ };
                std::optional< binary::pe::directory_t > constant{ }; ///< the part that windows has to make writable

                m_slots.insert_range( loader->m_slots );

                for ( const auto at : m_slots ) {
                    const auto* const import{ m_image.import_for( at ) };

                    if ( import == nullptr )
                        continue;

                    if ( !m_image.section_at( at )->writable( ) ) {
                        if ( !alone )
                            continue;

                        constant = constant.value_or( { .m_rva = at } );

                        constant->m_size = static_cast< std::uint32_t >( at - constant->m_rva + arch::k_word );
                    }

                    imports.push_back( *import );
                }

                m_out.m_log.info( "import table: {} functions", imports.size( ) );

                if ( const auto written{ m_edit.write_imports( imports, !alone ) }; !written )
                    return written;

                // there was one slot for everything the new code might need
                if ( const auto& last{ m_edit.original( ).sections( ).back( ) };
                     !imports.empty( ) && last.contains( imports.back( ).m_slot_rva ) )
                    m_edit.shorten_last_section( imports.back( ).m_slot_rva + arch::k_word );

                if ( !alone )
                    return { };

                m_edit.set_entry( loader->m_entry );

                return m_edit.set_directory( binary::pe::e_directory::slots, constant.value_or( { } ) );
            }

            /// @brief names something in @p s that windows reads, none if there is nothing. the load configuration does
            ///        not count
            [[nodiscard]] std::optional< std::string > needed( const binary::pe::section_t& s ) const {
                using enum binary::pe::e_directory;

                if ( s.contains( m_edit.entry( ) ) )
                    return "the entry point";

                for ( std::size_t d{ }; d < m_edit.original( ).directories( ); ++d ) {
                    const auto which{ static_cast< binary::pe::e_directory >( d ) };

                    // the signature has no address in the image
                    if ( which == signature || which == load_config )
                        continue;

                    if ( const auto t{ m_edit.directory( which ) }; t.m_size != 0 && s.contains( t.m_rva ) )
                        return std::format( "data directory {}", d );
                }

                return std::nullopt;
            }

            /// @brief adds the trampoline to the original body of @p f (relocate_prologue) and points @p references to
            ///        it
            /// @param block where the code of @p f is in the new section
            std::expected< void, std::string > place_fallback(
                const replacement_t& f, const std::span< const std::size_t > references, const std::size_t block ) {
                const auto at{ m_new + static_cast< std::uint32_t >( start_block( ) ) };
                const auto body{ relocate_prologue( m_image, f.m_rva, at ) };

                if ( !body )
                    return std::unexpected(
                        std::format( "{:#x}: the start of the body cannot be moved for a fallback", f.m_rva ) );

                m_code.append_range( *body );

                for ( const auto r : references )
                    if ( !refer( f.m_code, r, block, at ) )
                        return std::unexpected( std::format( "{:#x}: the fallback is out of its reach", f.m_rva ) );

                return { };
            }

            /// @brief erases @p s, except for the load configuration and the guard tables in it. false if all of it has
            ///        to stay
            bool erase( const binary::pe::section_t& s ) {
                if ( const auto what{ needed( s ) } ) {
                    m_out.m_log.info( "section {} stays: it holds {}", s.m_name, *what );
                    return false;
                }

                const auto end{ s.m_rva + s.m_raw_size };
                auto       kept{ binary::pe::guard_tables( m_edit.original( ) ) };

                kept.push_back( m_edit.directory( binary::pe::e_directory::load_config ) );

                std::erase_if( kept, [ & ]( const binary::pe::directory_t& t ) {
                    return !s.contains( t.m_rva, t.m_size ) || t.m_rva + t.m_size > end;
                } );
                std::ranges::sort( kept, { }, &binary::pe::directory_t::m_rva );

                kept.emplace_back( end, 0U );

                auto          from{ s.m_rva };
                std::uint32_t erased{ };

                for ( const auto& t : kept ) {
                    if ( t.m_rva > from ) {
                        const auto size{ static_cast< std::uint32_t >( t.m_rva - from ) };

                        if ( !m_edit.fill( from, size, k_int3 ) ) {
                            m_out.m_log.info( "section {} stays: the file does not hold all of it", s.m_name );
                            return false;
                        }

                        erased += size;
                    }

                    from = std::max( from, t.m_rva + t.m_size );
                }

                m_out.m_log.info(
                    "section {} wiped: {} bytes, {} stay for control flow guard", s.m_name, erased,
                    s.m_raw_size - erased );

                return true;
            }
        };

    } // namespace

    std::vector< std::uint8_t > returning(
        const binary::pe::c_file& file, const std::span< const replacement_t > functions ) {
        constexpr std::array< std::uint8_t, 1 > k_return{ arch::x64::k_ret };
        binary::pe::c_editor                    out{ file, k_int3 };

        // a function without bytes in the file is left as it is
        for ( const auto& f : functions ) [[maybe_unused]]
            const auto written{ out.write( f.m_rva, k_return ) };

        return std::move( out ).finish( );
    }

    std::expected< rebuilt_t, std::string > rebuild(
        const binary::pe::c_file&              file,
        const emulation::c_program&            image,
        const std::span< const replacement_t > functions,
        const binary::pe::section_t* const     vm ) {
        return c_rebuilder{ file, image, functions, vm }.make( );
    }

} // namespace devmp::devirt
