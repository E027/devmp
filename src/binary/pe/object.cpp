#include "object.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <format>
#include <optional>
#include <ranges>
#include <string>
#include <tuple>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/pe/unwind.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::binary::pe::object {

    namespace {

        using namespace binary::windows;

        constexpr std::size_t      k_alignment{ 16 }; ///< of the block and of every section in it
        constexpr std::string_view k_exception_table{ ".pdata" };

        // the two types of relocations the code of LLVM needs: an rva and a rel32
        constexpr std::uint16_t k_rva{ 3 };
        constexpr std::uint16_t k_relative{ 4 };

        [[nodiscard]] std::unexpected< error_t > cut_short( ) {
            return std::unexpected( error_t{ "the object file is cut short" } );
        }

        struct section_t {
            pe_section_header_t          m_header{ };
            std::optional< std::size_t > m_place{ }; ///< offset in the block, if it is part of it
        };

        class c_layout {
        public:
            c_layout(
                const std::span< const std::uint8_t >     object,
                const std::uint8_t                        filler,
                const std::span< const std::string_view > external )
                : m_object{ object },
                  m_filler{ filler },
                  m_external{ external } {}

            [[nodiscard]] std::expected< block_t, error_t > make( ) {
                return read_tables( )
                    .and_then( [ this ] { return place( true ); } )
                    .and_then( [ this ] {
                        m_out.m_code_size = m_out.m_bytes.size( );

                        return place( false );
                    } )
                    .and_then( [ this ] { return read_exceptions( ); } )
                    .and_then( [ this ] { return resolve( ); } )
                    .transform( [ this ] {
                        name_functions( );

                        return std::move( m_out );
                    } );
            }

        private:
            std::span< const std::uint8_t >     m_object;
            std::uint8_t                        m_filler;
            std::span< const std::string_view > m_external;
            std::vector< section_t >            m_sections{ };
            std::vector< pe_symbol_t >          m_symbols{ };
            std::span< const std::uint8_t >     m_long_names{ };
            block_t                             m_out{ };

            [[nodiscard]] std::expected< void, error_t > read_tables( ) {
                const auto header{ read< pe_file_header_t >( m_object, 0 ) };

                if ( !header || header->m_machine != k_pe_machine_x64 )
                    return std::unexpected( "not an x64 object file" );

                const auto headers{ read_table< pe_section_header_t >(
                    m_object, sizeof( *header ) + header->m_optional_header_size, header->m_section_count ) };
                auto symbols{ read_table< pe_symbol_t >( m_object, header->m_symbol_table, header->m_symbol_count ) };

                // names of more than eight characters are behind the symbols, after the size of them all
                const auto names_at{ header->m_symbol_table
                                     + std::uint64_t{ header->m_symbol_count } * sizeof( pe_symbol_t ) };
                const auto names_size{ read< std::uint32_t >( m_object, names_at ) };

                if ( !headers || !symbols || !names_size || !fits( names_at, *names_size, m_object.size( ) ) )
                    return cut_short( );

                for ( const auto& h : *headers )
                    m_sections.push_back( { .m_header = h } );

                m_symbols    = std::move( *symbols );
                m_long_names = m_object.subspan( names_at, *names_size );

                return { };
            }

            /// @brief puts the sections with code into the block, or all the others
            [[nodiscard]] std::expected< void, error_t > place( const bool code ) {
                // for the linker, or dropped once the program runs
                constexpr std::uint32_t k_not_loaded{ 0x200 | 0x800 | 0x0200'0000 };

                for ( auto& [ header, at ] : m_sections ) {
                    const auto flags{ header.m_characteristics };

                    if ( header.m_raw_size == 0
                         || header.name( ) == k_exception_table
                         || ( flags & k_not_loaded ) != 0
                         || ( ( flags & k_code ) != 0 ) != code )
                        continue;

                    if ( ( flags & ( k_uninitialized | k_write ) ) != 0 )
                        return std::unexpected( "it has variables of its own" );

                    // the flags have the exponent plus one, and 0 if nothing is asked for
                    const auto alignment{ std::size_t{ 1 } << ( std::max( ( flags >> 20 ) & 0xFU, 1U ) - 1 ) };

                    if ( alignment > k_alignment )
                        return std::unexpected( std::format( "a section must start at a multiple of {}", alignment ) );

                    if ( !fits( header.m_raw_pointer, header.m_raw_size, m_object.size( ) ) )
                        return cut_short( );

                    auto& bytes{ m_out.m_bytes };

                    bytes.resize( align_up( bytes.size( ), k_alignment ), m_filler );

                    at = bytes.size( );

                    bytes.append_range( m_object.subspan( header.m_raw_pointer, header.m_raw_size ) );
                }

                return { };
            }

            /// @brief every field of an exception table is a reference
            [[nodiscard]] std::expected< void, error_t > read_exceptions( ) {
                constexpr std::uint32_t k_field{ sizeof( std::uint32_t ) };

                for ( const auto& s : m_sections ) {
                    const auto& header{ s.m_header };

                    if ( header.name( ) != k_exception_table )
                        continue;

                    auto fields{
                        read_table< std::uint32_t >( m_object, header.m_raw_pointer, header.m_raw_size / k_field ) };
                    const auto references{ references_of( header ) };

                    if ( !fields || !references )
                        return cut_short( );

                    if ( header.m_raw_size % sizeof( unwind_t ) != 0 || references->size( ) != fields->size( ) )
                        return std::unexpected( "an exception table that is not one" );

                    for ( const auto& r : *references ) {
                        const auto target{ r.m_symbol < m_symbols.size( ) ? place_of( m_symbols[ r.m_symbol ] )
                                                                          : std::nullopt };

                        if ( r.m_type != k_rva
                             || !target
                             || r.m_offset % k_field != 0
                             || r.m_offset >= header.m_raw_size )
                            return std::unexpected( "an exception table that refers outside the object file" );

                        ( *fields )[ r.m_offset / k_field ] += static_cast< std::uint32_t >( *target );
                    }

                    for ( const auto entry : *fields | std::views::chunk( sizeof( unwind_t ) / k_field ) )
                        m_out.m_unwind.push_back( { entry[ 0 ], entry[ 1 ], entry[ 2 ] } );
                }

                std::ranges::sort( m_out.m_unwind, { }, &unwind_t::m_begin );

                return { };
            }

            [[nodiscard]] std::expected< void, error_t > resolve( ) {
                for ( const auto& s : m_sections ) {
                    if ( !s.m_place )
                        continue;

                    const auto references{ references_of( s.m_header ) };

                    if ( !references )
                        return cut_short( );

                    for ( const auto& r : *references ) {
                        if ( r.m_symbol >= m_symbols.size( )
                             || !fits( r.m_offset, sizeof( distance_t ), s.m_header.m_raw_size ) )
                            return std::unexpected( "a reference outside the object file" );

                        if ( const auto done{ bind( m_symbols[ r.m_symbol ], r.m_type, *s.m_place + r.m_offset ) };
                             !done )
                            return done;
                    }
                }

                return { };
            }

            /// @brief the reference to @p symbol from the field at @p at of the block
            [[nodiscard]] std::expected< void, error_t > bind(
                const pe_symbol_t& symbol, const std::uint16_t type, const std::size_t at ) {
                auto       name{ name_of( symbol ) };
                const auto target{ place_of( symbol ) };

                if ( !target && !std::ranges::contains( m_external, name ) )
                    return std::unexpected( std::format( "it needs {}", name ) );

                if ( type == k_rva && target ) {
                    const auto past{ read< std::uint32_t >( m_out.m_bytes, at ).value_or( 0 ) };

                    std::ignore = write( m_out.m_bytes, at, past + static_cast< std::uint32_t >( *target ) );

                    m_out.m_rva_references.push_back( { .m_name = { }, .m_at = at } );
                }
                else if ( type == k_rva ) {
                    m_out.m_rva_references.push_back( { .m_name = std::move( name ), .m_at = at } );
                }
                else if ( type != k_relative ) {
                    return std::unexpected( std::format( "a reference to {} that is not relative", name ) );
                }
                else if ( !target ) {
                    m_out.m_references.push_back( { .m_name = std::move( name ), .m_at = at } );
                }
                else if ( !write_target(
                              m_out.m_bytes, at, static_cast< std::int64_t >( *target ) + m_out.addend( at ) ) ) {
                    return std::unexpected( std::format( "{} is too far", name ) );
                }

                return { };
            }

            void name_functions( ) {
                constexpr std::uint8_t k_external{ 2 };

                for ( std::size_t i{ }; i < m_symbols.size( ); i += 1UZ + m_symbols[ i ].m_auxiliary_count )
                    if ( const auto at{ place_of( m_symbols[ i ] ) };
                         at && m_symbols[ i ].m_storage_class == k_external )
                        m_out.m_functions.push_back( { .m_name = name_of( m_symbols[ i ] ), .m_at = *at } );
            }

            /// @brief where it is in the block, none if it is something else
            [[nodiscard]] std::optional< std::size_t > place_of( const pe_symbol_t& symbol ) const {
                if ( symbol.m_section <= 0 || static_cast< std::size_t >( symbol.m_section ) > m_sections.size( ) )
                    return std::nullopt;

                return m_sections[ static_cast< std::size_t >( symbol.m_section ) - 1 ].m_place.transform(
                    [ &symbol ]( const std::size_t place ) { return place + symbol.m_value; } );
            }

            [[nodiscard]] std::string name_of( const pe_symbol_t& symbol ) const {
                const auto short_name{
                    std::bit_cast< std::array< std::uint8_t, sizeof( symbol.m_name ) > >( symbol.m_name ) };
                const auto [ zeros, offset ]{ symbol.m_name };
                const auto text{
                    zeros != 0 ? std::span< const std::uint8_t >{ short_name }
                               : m_long_names.subspan( std::min< std::size_t >( offset, m_long_names.size( ) ) ) };

                return { text.begin( ), std::ranges::find( text, 0 ) };
            }

            [[nodiscard]] std::optional< std::vector< pe_relocation_t > > references_of(
                const pe_section_header_t& section ) const {
                return read_table< pe_relocation_t >( m_object, section.m_relocations, section.m_relocation_count );
            }
        };

    } // namespace

    std::optional< std::size_t > block_t::entry( const std::string_view name ) const {
        const auto found{ std::ranges::find( m_functions, name, &symbol_t::m_name ) };

        return found != m_functions.end( ) ? std::optional{ found->m_at } : std::nullopt;
    }

    std::int64_t block_t::addend( const std::size_t at ) const {
        return read< distance_t >( m_bytes, at ).value_or( 0 );
    }

    std::vector< std::size_t > block_t::references_to( const std::string_view symbol ) const {
        std::vector< std::size_t > out{ };

        for ( const auto& [ name, at ] : m_references )
            if ( name == symbol )
                out.push_back( at );

        return out;
    }

    namespace {

        /// @brief turns "take stack, set the frame register" into one step that takes the stack. it gets the slots of
        ///        both, so that everything behind the codes stays in place. the last step of a prologue comes first
        /// @return false if the prologue is something else
        [[nodiscard]] bool drop_frame_register( const std::span< std::uint8_t > codes ) {
            using enum e_unwind_operation;

            constexpr std::uint32_t k_word{ sizeof( std::uint64_t ) };
            constexpr std::uint32_t k_volatile{ 0x0F07 }; // rax, rcx, rdx and r8 to r11, by number

            for ( std::size_t at{ };; ) {
                const auto last{ read< unwind_code_t >( codes, at ) };
                const auto before{ read< unwind_code_t >( codes, at + k_unwind_slot ) };

                if ( !last || !before )
                    return false;

                // what is saved after that is found from the new value of the register, and rsp has the same
                if ( last->operation( ) == save || last->operation( ) == save_vector ) {
                    at += 2UZ * k_unwind_slot;
                    continue;
                }

                if ( last->operation( ) == save_far || last->operation( ) == save_vector_far ) {
                    at += 3UZ * k_unwind_slot;
                    continue;
                }

                if ( last->operation( ) != set_frame )
                    return false;

                // compilers push a register nobody needs to take one word
                const auto is_word{ before->operation( ) == push && ( k_volatile >> before->info( ) & 1U ) != 0 };

                if ( is_word || before->operation( ) == small ) {
                    const auto words{ static_cast< std::uint16_t >( is_word ? 1U : before->info( ) + 1U ) };

                    return write( codes, at, unwind_code_t{ before->m_end, std::to_underlying( large ) } )
                        && write( codes, at + k_unwind_slot, words );
                }

                // a size in words becomes one in bytes, which is a slot longer
                const auto words{ read< std::uint16_t >( codes, at + 2UZ * k_unwind_slot ) };

                return before->m_what == std::to_underlying( large )
                    && words
                    && write( codes, at, unwind_code_t{ before->m_end, std::to_underlying( large ) | 1U << 4U } )
                    && write( codes, at + k_unwind_slot, std::uint32_t{ *words } * k_word );
            }
        }

    } // namespace

    std::optional< std::size_t > block_t::handler_data( const unwind_t& u ) const {
        const auto head{ read< unwind_head_t >( m_bytes, u.m_data ) };

        if ( !head )
            return std::nullopt;

        const std::size_t handler{ u.m_data + codes_end( *head ) };
        const auto        found{ std::ranges::find( m_rva_references, handler, &symbol_t::m_at ) };

        // a reference without a name is to the block itself, a handler is always somewhere else
        return found != m_rva_references.end( ) && !found->m_name.empty( ) ? std::optional{ handler + sizeof( c_rva ) }
                                                                           : std::nullopt;
    }

    void block_t::drop_frame_registers( ) {
        for ( const auto& u : m_unwind ) {
            auto head{ read< unwind_head_t >( m_bytes, u.m_data ) };

            if ( !head || head->m_frame_register == 0 || !fits( u.m_data, codes_end( *head ), m_bytes.size( ) ) )
                continue;

            const auto codes{ std::span{ m_bytes }.subspan(
                u.m_data + sizeof( *head ), std::size_t{ head->m_codes } * k_unwind_slot ) };

            if ( !drop_frame_register( codes ) )
                continue;

            head->m_frame_register = 0;

            std::ignore = write( m_bytes, u.m_data, *head );
        }
    }

    void block_t::add_handler( const c_rva code, const std::span< const std::uint8_t > data ) {
        for ( auto& u : m_unwind ) {
            const auto head{ read< unwind_head_t >( m_bytes, u.m_data ) };

            if ( !head || !fits( u.m_data, codes_end( *head ), m_bytes.size( ) ) )
                continue;

            // the handler goes behind the codes, where something else is now: the unwind data moves to the end
            const auto old{ std::span{ m_bytes }.subspan( u.m_data, codes_end( *head ) )
                            | std::ranges::to< std::vector >( ) };

            m_bytes.resize( align_up( m_bytes.size( ), sizeof( std::uint32_t ) ) );

            u.m_data = static_cast< std::uint32_t >( m_bytes.size( ) );

            m_bytes.append_range( old );
            m_bytes[ u.m_data ] |= k_has_handler;

            append( m_bytes, code );

            m_bytes.append_range( data );
        }
    }

    std::expected< block_t, error_t > lay_out(
        const std::span< const std::uint8_t >     bytes,
        const std::uint8_t                        filler,
        const std::span< const std::string_view > external ) {
        return c_layout{ bytes, filler, external }.make( );
    }

} // namespace devmp::binary::pe::object
