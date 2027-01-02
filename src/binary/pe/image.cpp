#include "image.hpp"

#include <algorithm>
#include <charconv>
#include <cstring>
#include <format>
#include <iterator>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/pe/unwind.hpp"
#include "binary/windows/pe.hpp"

namespace devmp::binary::pe {

    namespace {

        using namespace binary::windows;

        /// the longest decorated name MSVC makes
        constexpr std::size_t k_max_name_size{ 4096 };

        // tables of a broken file can overlap and hold more entries than the file has bytes. no real one has so many,
        // an ordinal is 16 bits
        constexpr std::size_t k_max_imports{ 0x10000 };
        constexpr std::size_t k_max_exports{ 0x10000 };

        constexpr char k_by_ordinal{ '#' }; ///< begins the name of a function that is known by its number

        [[nodiscard]] std::string name_of( const std::uint64_t ordinal ) {
            return std::format( "{}{}", k_by_ordinal, ordinal );
        }

        /// @brief the number in @p name, none if it is a real name
        [[nodiscard]] std::optional< std::uint32_t > ordinal_in( const std::string_view name ) {
            std::uint32_t out{ };

            const auto* const end{ name.data( ) + name.size( ) };

            return name.starts_with( k_by_ordinal )
                        && std::from_chars( name.data( ) + 1, end, out ).ptr == end
                        && name.size( ) > 1
                     ? std::optional{ out }
                     : std::nullopt;
        }

    } // namespace

    std::optional< std::uint16_t > import_t::ordinal( ) const {
        const auto number{ ordinal_in( m_name ) };

        return number && std::in_range< std::uint16_t >( *number )
                 ? std::optional{ static_cast< std::uint16_t >( *number ) }
                 : std::nullopt;
    }

    c_image c_image::map( const c_file& file ) {
        const std::span< const std::uint8_t > bytes{ file.bytes( ) };
        c_image                               out{ };

        out.m_base       = file.base( );
        out.m_entry      = file.entry( );
        out.m_dll        = file.is_dll( );
        out.m_sections   = file.sections( );
        out.m_exports    = file.directory( e_directory::exports );
        out.m_imports    = file.directory( e_directory::imports );
        out.m_exceptions = file.directory( e_directory::exceptions );
        out.m_tls        = file.directory( e_directory::tls );

        const auto relocations{ file.directory( e_directory::relocations ) };

        // Windows can be told to move images that do not ask for it too
        out.m_may_be_moved = relocations.m_size != 0 && file.has_relocations( );

        if ( file.may_move( ) )
            out.m_relocations = relocations;

        out.m_mapped.resize( file.image_size( ) );

        // what the file does not hold stays zero
        const auto place{ [ & ]( const std::size_t from, const std::size_t to, const std::size_t size ) {
            if ( from < bytes.size( ) )
                std::ranges::copy(
                    bytes.subspan( from, std::min( size, bytes.size( ) - from ) ),
                    out.m_mapped.begin( ) + static_cast< std::ptrdiff_t >( to ) );
        } };

        place( 0, 0, std::min( file.headers_size( ), file.image_size( ) ) );

        for ( const auto& s : out.m_sections )
            place( s.m_raw_offset, s.m_rva.value( ), std::min( s.m_raw_size, s.m_virtual_size ) );

        out.read_functions( );

        return out;
    }

    const section_t* c_image::section_at( const c_rva rva ) const noexcept {
        const auto found{
            std::ranges::find_if( m_sections, [ rva ]( const section_t& one ) { return one.contains( rva ); } ) };

        return found == m_sections.end( ) ? nullptr : &*found;
    }

    std::optional< std::string > c_image::name_at( const c_rva rva, const std::uint64_t skipped ) const {
        const auto at{ rva.value( ) + skipped };

        if ( at >= m_mapped.size( ) )
            return std::nullopt;

        const auto most{ std::min< std::size_t >( m_mapped.size( ) - at, k_max_name_size ) };
        const auto text{ mapped( ).subspan( at, most ) };
        const auto end{ std::ranges::find( text, 0 ) };

        return end == text.end( ) ? std::nullopt : std::optional{ std::string{ text.begin( ), end } };
    }

    std::expected< void, error_t > c_image::read_imports(
        const std::string& dll, const c_rva lookup, const c_rva slots, std::vector< import_t >& out ) const {
        constexpr std::uint32_t k_hint{ 2 }; // in front of the name

        for ( std::uint32_t i{ };; ++i ) {
            const auto entry{ read_entry< std::uint64_t >( lookup, i ) };

            if ( !entry || !read_entry< std::uint64_t >( slots, i ) )
                return std::unexpected( std::format( "imports of {}: a table runs past the end of the image", dll ) );

            if ( *entry == 0 )
                return { };

            if ( out.size( ) >= k_max_imports )
                return std::unexpected( std::format( "more than {} imports", k_max_imports ) );

            // by ordinal or by name
            const auto name{ ( *entry >> 63 ) != 0
                                 ? std::optional{ name_of( *entry & 0xFFFF ) }
                                 : name_at( c_rva{ static_cast< std::uint32_t >( *entry ) }, k_hint ) };

            if ( !name )
                return std::unexpected(
                    std::format( "imports of {}: entry {} names a function outside the image", dll, i ) );

            out.push_back( { dll, *name, slots + i * std::uint32_t{ sizeof( std::uint64_t ) } } );
        }
    }

    std::expected< std::vector< import_t >, error_t > c_image::imports( ) const {
        constexpr std::uint32_t k_descriptor{ sizeof( pe_import_descriptor_t ) };
        std::vector< import_t > out{ };

        if ( !m_imports )
            return out;

        for ( std::uint32_t i{ }; i < m_imports.m_size / k_descriptor; ++i ) {
            const auto one{ read_entry< pe_import_descriptor_t >( m_imports.m_rva, i ) };

            if ( !one || ( one->m_name == 0 && one->m_address_table == 0 ) )
                break;

            const auto dll{ name_at( c_rva{ one->m_name } ) };

            if ( !dll )
                return std::unexpected(
                    std::format(
                        "import descriptor at RVA 0x{:X}: the DLL name lies outside the image",
                        m_imports.m_rva + i * k_descriptor ) );

            const auto lookup{ one->m_lookup != 0 ? one->m_lookup : one->m_address_table };

            if ( const auto r{ read_imports( *dll, c_rva{ lookup }, c_rva{ one->m_address_table }, out ) }; !r )
                return std::unexpected( r.error( ) );
        }

        return out;
    }

    std::optional< std::uint32_t > c_image::exported( const std::uint32_t index ) const {
        const auto exports{ read_directory< pe_export_directory_t >( m_exports ) };

        return exports ? read_entry< std::uint16_t >( c_rva{ exports->m_name_ordinals }, index ) : std::nullopt;
    }

    std::optional< c_rva > c_image::exported_as( const std::uint32_t index ) const {
        const auto exports{ read_directory< pe_export_directory_t >( m_exports ) };

        if ( !exports || index >= exports->m_function_count )
            return std::nullopt;

        const auto rva{ read_entry< c_rva >( c_rva{ exports->m_functions }, index ) };

        // a zero is a number that no function has, and an address inside the export directory is the text of a
        // forwarder
        if ( !rva || *rva == c_rva{ } || ( *rva >= m_exports.m_rva && *rva - m_exports.m_rva < m_exports.m_size ) )
            return std::nullopt;

        return rva;
    }

    std::vector< c_rva > c_image::exported_functions( ) const {
        std::vector< c_rva > out{ };
        const auto           exports{ read_directory< pe_export_directory_t >( m_exports ) };

        if ( !exports )
            return out;

        const auto count{ std::min< std::size_t >( exports->m_function_count, k_max_exports ) };

        for ( std::uint32_t i{ }; i < count; ++i )
            if ( const auto at{ exported_as( i ) } )
                out.push_back( *at );

        return out;
    }

    std::optional< thread_variables_t > c_image::thread_variables( ) const {
        const auto tls{ read_directory< pe_thread_directory64_t >( m_tls ) };

        if ( !tls )
            return std::nullopt;

        const auto begin{ rva_of( c_address{ tls->m_begin } ) };
        const auto index{ rva_of( c_address{ tls->m_index } ) };
        const auto which{ index ? read< std::uint32_t >( *index ) : std::nullopt };
        const auto size{ tls->m_end
                         - tls->m_begin }; // wraps around if the end is before the start, and fits nowhere then

        if ( !which || tls->m_zeroes > k_max_thread_variables )
            return std::nullopt;

        thread_variables_t out{ .m_index_at = *index, .m_index = *which };

        if ( size != 0 ) {
            if ( !begin || !fits( begin->value( ), size, m_mapped.size( ) ) )
                return std::nullopt;

            out.m_bytes.append_range( mapped( ).subspan( begin->value( ), size ) );
        }

        out.m_bytes.resize( size + tls->m_zeroes );

        return out;
    }

    std::vector< export_t > c_image::exports( ) const {
        std::vector< export_t > out{ };
        const auto              exports{ read_directory< pe_export_directory_t >( m_exports ) };

        if ( !exports )
            return out;

        const auto          names{ std::min< std::size_t >( exports->m_name_count, k_max_exports ) };
        const auto          functions{ std::min< std::size_t >( exports->m_function_count, k_max_exports ) };
        std::vector< bool > has_name( functions );

        for ( std::uint32_t i{ }; i < names; ++i ) {
            const auto at{ read_entry< c_rva >( c_rva{ exports->m_names }, i ) };
            const auto index{ exported( i ) };
            auto       name{ at ? name_at( *at ) : std::nullopt };

            if ( !name || !index )
                break;

            if ( *index < functions )
                has_name[ *index ] = true;

            out.push_back( { std::move( *name ), exports->m_ordinal_base + *index, exported_as( *index ) } );
        }

        for ( std::uint32_t i{ }; i < functions; ++i ) {
            // a zero is a number that no function has
            if ( has_name[ i ] || read_entry< std::uint32_t >( c_rva{ exports->m_functions }, i ).value_or( 0 ) == 0 )
                continue;

            const auto ordinal{ exports->m_ordinal_base + i };

            out.push_back( { name_of( ordinal ), ordinal, exported_as( i ) } );
        }

        return out;
    }

    std::optional< c_rva > c_image::export_rva( const std::string_view name ) const {
        const auto exports{ read_directory< pe_export_directory_t >( m_exports ) };

        if ( !exports )
            return std::nullopt;

        if ( const auto ordinal{ ordinal_in( name ) } )
            return exported_as( *ordinal - exports->m_ordinal_base );

        // one after another: the names of a rebuilt directory need not be sorted
        for ( std::uint32_t i{ }; i < exports->m_name_count; ++i ) {
            const auto at{ read_entry< c_rva >( c_rva{ exports->m_names }, i ) };

            if ( !at || at->value( ) >= m_mapped.size( ) )
                return std::nullopt;

            const auto rest{ mapped( ).subspan( at->value( ) ) };

            if ( rest.size( ) > name.size( )
                 && std::memcmp( rest.data( ), name.data( ), name.size( ) ) == 0
                 && rest[ name.size( ) ] == 0 )
                return exported( i ).and_then( [ & ]( const auto index ) { return exported_as( index ); } );
        }

        return std::nullopt;
    }

    std::expected< std::vector< c_rva >, error_t > c_image::relocations( ) const {
        constexpr std::uint64_t k_block{ 8 };    // its page and its size
        constexpr std::uint16_t k_address{ 10 }; // IMAGE_REL_BASED_DIR64
        std::vector< c_rva >    out{ };
        const std::uint64_t     begin{ m_relocations.m_rva.value( ) };
        const auto              end{ begin + m_relocations.m_size };

        for ( auto at{ begin }; at + k_block <= end; ) {
            const auto page{ binary::read< std::uint32_t >( m_mapped, at ) };
            const auto size{ binary::read< std::uint32_t >( m_mapped, at + 4 ) };

            if ( !page || !size || *size < k_block || at + *size > end )
                break;

            for ( auto entry{ at + k_block }; entry + 2 <= at + *size; entry += 2 ) {
                const auto what{ binary::read< std::uint16_t >( m_mapped, entry ).value_or( 0 ) };

                if ( what >> 12 != k_address )
                    continue; // padding, x64 has no other kind

                const auto field{ std::uint64_t{ *page } + ( what & 0xFFFU ) };

                if ( !fits( field, sizeof( std::uint64_t ), m_mapped.size( ) ) )
                    return std::unexpected( std::format( "a relocation of 0x{:X}, outside the image", field ) );

                out.emplace_back( static_cast< std::uint32_t >( field ) );
            }

            at += *size;
        }

        return out;
    }

    std::optional< c_image > c_image::moved_by( const std::uint64_t distance ) const {
        if ( !m_relocations )
            return std::nullopt;

        const auto fields{ relocations( ) };

        if ( !fields )
            return std::nullopt;

        auto out{ *this };

        for ( const auto rva : *fields )
            if ( const auto address{ read< std::uint64_t >( rva ) };
                 !address || !out.write( rva, *address + distance ) )
                return std::nullopt;

        out.m_base = m_base + distance;

        return out;
    }

    std::span< const std::uint8_t > c_image::exception_table( ) const noexcept {
        if ( m_exceptions.m_rva == c_rva{ }
             || !fits( m_exceptions.m_rva.value( ), m_exceptions.m_size, m_mapped.size( ) ) )
            return { };

        return mapped( ).subspan( m_exceptions.m_rva.value( ), m_exceptions.m_size );
    }

    void c_image::read_functions( ) {
        const auto table{ exception_table( ) };

        m_functions.clear( );

        for ( std::size_t at{ }; const auto f{ binary::read< function_t >( table, at ) }; at += sizeof( function_t ) )
            if ( f->m_begin != c_rva{ } && f->m_end > f->m_begin && f->m_end.value( ) <= m_mapped.size( ) )
                m_functions.push_back( *f );

        m_functions_in_order = std::ranges::is_sorted( m_functions, { }, &function_t::m_begin );

        if ( m_functions_in_order )
            correct_functions( );
    }

    void c_image::correct_functions( ) {
        for ( auto& f : m_functions ) {
            if ( section_at( f.m_begin ) == section_at( f.last( ) ) )
                continue;

            for ( const auto& other : m_functions )
                if ( other.m_begin >= f.m_begin && other.m_end < f.m_end )
                    f.m_begin = other.m_end;
        }

        std::ranges::stable_sort( m_functions, { }, &function_t::m_begin );
    }

    const function_t* c_image::function_at( const c_rva rva ) const noexcept {
        const auto has{ [ rva ]( const function_t& f ) { return f.m_begin <= rva && rva < f.m_end; } };

        if ( !m_functions_in_order ) {
            const auto found{ std::ranges::find_if( m_functions, has ) };

            return found != m_functions.end( ) ? &*found : nullptr;
        }

        const auto behind{ std::ranges::upper_bound( m_functions, rva, { }, &function_t::m_begin ) };

        return behind != m_functions.begin( ) && has( *std::prev( behind ) ) ? &*std::prev( behind ) : nullptr;
    }

    const function_t* c_image::function_from( const c_rva begin ) const noexcept {
        const auto found{ m_functions_in_order
                              ? std::ranges::lower_bound( m_functions, begin, { }, &function_t::m_begin )
                              : std::ranges::find( m_functions, begin, &function_t::m_begin ) };

        return found != m_functions.end( ) && found->m_begin == begin ? &*found : nullptr;
    }

    std::vector< bool > c_image::unwind_bytes( ) const {
        std::vector< bool > out( m_mapped.size( ) );
        const auto          mark{ [ & ]( const c_rva at, const std::uint64_t size ) {
            const auto first{ std::min< std::uint64_t >( at.value( ), out.size( ) ) };

            std::ranges::fill_n(
                out.begin( ) + static_cast< std::ptrdiff_t >( first ),
                static_cast< std::ptrdiff_t >( std::min( size, out.size( ) - first ) ), true );
        } };

        mark( m_exceptions.m_rva, exception_table( ).size( ) );

        for ( const auto& f : functions( ) )
            if ( const auto head{ read< unwind_head_t >( f.m_unwind ) } )
                mark( f.m_unwind, codes_end( *head ) + ( head->is_chained( ) ? sizeof( function_t ) : 0 ) );

        return out;
    }

    std::optional< c_rva > c_image::function_begin( const c_rva rva ) const {
        const auto* const f{ function_at( rva ) };

        return f != nullptr ? std::optional{ f->m_begin } : std::nullopt;
    }

    std::vector< function_t > c_image::parts_of( const function_t& listed ) const {
        constexpr std::size_t k_longest_chain{ 32 }; ///< like Windows

        std::vector out{ listed };

        while ( out.size( ) <= k_longest_chain ) {
            const auto unwind{ out.back( ).m_unwind };
            const auto head{ read< unwind_head_t >( unwind ) };
            const auto whole{ head && head->is_chained( ) ? read< function_t >( unwind + codes_end( *head ) )
                                                          : std::nullopt };

            if ( !whole )
                break;

            out.push_back( *whole );
        }

        return out;
    }

    std::optional< c_rva > c_image::whole_function_begin( const c_rva rva ) const {
        const auto* const f{ function_at( rva ) };

        return f != nullptr ? std::optional{ parts_of( *f ).back( ).m_begin } : std::nullopt;
    }

    std::optional< handler_t > c_image::handler_of( const c_rva rva ) const {
        const auto* const f{ function_from( rva ) };

        return f != nullptr ? handler_of( *f ) : std::nullopt;
    }

    std::optional< handler_t > c_image::handler_of( const function_t& listed ) const {
        const auto head{ read< unwind_head_t >( listed.m_unwind ) };

        if ( !head || !head->has_handler( ) )
            return std::nullopt;

        // the handler and its data follow the codes
        const auto after{ listed.m_unwind + codes_end( *head ) };

        return handler_t{ .m_function = listed,
                          .m_code     = read< c_rva >( after ).value_or( c_rva{ } ),
                          .m_data     = after + static_cast< std::uint32_t >( sizeof( std::uint32_t ) ) };
    }

    bool c_image::is_called_at( const c_rva rva ) const {
        const auto* const f{ function_from( rva ) };

        const auto head{ f != nullptr ? read< unwind_head_t >( f->m_unwind ) : std::nullopt };

        // registers saved without a prologue were saved by the function before it came here
        return head && !head->is_chained( ) && ( head->m_codes == 0 || head->m_prologue_size != 0 );
    }

    void c_image::make_constant( const c_rva rva ) noexcept {
        for ( auto& s : m_sections )
            if ( s.contains( rva ) )
                s.m_characteristics &= ~k_write;
    }

    std::expected< void, error_t > c_image::set_memory( std::vector< std::uint8_t > mapped ) {
        if ( mapped.size( ) != m_mapped.size( ) )
            return std::unexpected(
                std::format( "the memory is 0x{:X} bytes, the image 0x{:X}", mapped.size( ), m_mapped.size( ) ) );

        m_mapped = std::move( mapped );

        read_functions( );

        return { };
    }

} // namespace devmp::binary::pe
