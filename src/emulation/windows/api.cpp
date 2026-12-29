#include "api.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <format>
#include <memory>
#include <tuple>
#include <vector>

#include "arch/calling_convention.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/windows/process.hpp"

namespace devmp::emulation::windows {

    namespace {

        // error codes
        constexpr std::uint64_t k_no_more_files{ 18 };
        constexpr std::uint64_t k_insufficient_buffer{ 0x7A };
        constexpr std::uint64_t k_invalid_address{ 487 };

        // NTSTATUS
        constexpr std::uint64_t k_length_mismatch{ 0xC000'0004 };
        constexpr std::uint64_t k_access_violation{ 0xC000'0005 };
        constexpr std::uint64_t k_invalid_handle{ 0xC000'0008 };
        constexpr std::uint64_t k_name_not_found{ 0xC000'0034 };
        constexpr std::uint64_t k_port_not_set{ 0xC000'0353 };

        constexpr std::uint64_t k_this_process{ ~std::uint64_t{ 0 } }; ///< pseudo handles
        constexpr std::uint64_t k_this_thread{ ~std::uint64_t{ 1 } };
        constexpr std::uint64_t k_process_id{ 0x1000 };
        constexpr std::uint64_t k_thread_id{ 0x1004 };
        constexpr std::uint64_t k_granularity{ 0x10000 }; ///< of address space
        constexpr std::uint64_t k_last_address{ 0x7FFF'FFFE'FFFF };
        constexpr std::uint32_t k_execute_read{ 0x20 }; ///< PAGE_EXECUTE_READ

        constexpr binary::c_address k_null{ };

        using text_t = std::vector< std::uint16_t >;

        [[nodiscard]] constexpr std::uint64_t low( const std::uint64_t value ) noexcept {
            return value & 0xFFFF'FFFF;
        }

        /// @brief writes the low @p size bytes of @p value. false if nothing is mapped there
        bool put( c_process& p, const binary::c_address at, const std::uint64_t value, const std::size_t size = 8 ) {
            return p.machine( ).write( at, { reinterpret_cast< const std::uint8_t* >( &value ), size } );
        }

        bool put( c_process& p, const binary::c_address at, const binary::c_address value ) {
            return put( p, at, value.value( ) );
        }

        /// @brief @p count characters of @p width bytes at @p at. a negative count means everything up to the
        ///        terminating zero, which is included. none if some of it is not mapped
        [[nodiscard]] std::optional< text_t > read_text(
            const c_machine& machine, const binary::c_address at, const std::uint64_t count, const std::size_t width ) {
            const auto n{ static_cast< std::int32_t >( low( count ) ) };
            text_t     out{ };

            for ( std::uint64_t i{ }; n < 0 || i < static_cast< std::uint64_t >( n ); ++i ) {
                std::array< std::uint8_t, 2 > c{ };

                if ( !machine.read( at + ( i * width ), std::span{ c }.first( width ) ) )
                    return std::nullopt;

                out.push_back( static_cast< std::uint16_t >( c[ 0 ] | c[ 1 ] << 8 ) );

                if ( n < 0 && out.back( ) == 0 )
                    break;
            }

            return out;
        }

        void write_text( c_process& p, const binary::c_address at, const text_t& text, const std::size_t width ) {
            for ( std::size_t i{ }; i < text.size( ); ++i )
                if ( !put( p, at + ( i * width ), text[ i ], width ) )
                    return;
        }

        /// @brief a zero-terminated name or path of up to 260 characters, with '?' for what is not ASCII
        [[nodiscard]] std::optional< std::string > read_name(
            const c_machine& machine, const binary::c_address at, const bool wide ) {
            constexpr std::uint64_t k_longest{ 260 };
            std::string             out{ };

            for ( std::uint64_t i{ }; i < k_longest; ++i ) {
                const auto c{ wide ? machine.get< std::uint16_t >( at + i * 2 )
                                   : machine.get< std::uint8_t >( at + i ).transform(
                                         []( const std::uint8_t b ) { return std::uint16_t{ b }; } ) };

                if ( !c )
                    return std::nullopt;

                if ( *c == 0 )
                    return out;

                out.push_back( *c < 0x80 ? static_cast< char >( *c ) : '?' );
            }

            return std::nullopt;
        }

        /// @brief text of the UNICODE_STRING at @p at
        [[nodiscard]] std::optional< std::string > read_unicode(
            const c_machine& machine, const binary::c_address at ) {
            const auto buffer{ machine.get< binary::c_address >( at + 8 ) };

            return buffer ? read_name( machine, *buffer, true ) : std::nullopt;
        }

        /// @brief ObjectName of the OBJECT_ATTRIBUTES at @p at
        [[nodiscard]] std::optional< std::string > object_name( const c_machine& machine, const binary::c_address at ) {
            const auto name{ at == k_null ? std::nullopt : machine.get< binary::c_address >( at + 0x10 ) };

            return name.value_or( k_null ) == k_null ? std::nullopt : read_unicode( machine, *name );
        }

        /// @brief whether the program may write there. here that means it is mapped
        [[nodiscard]] bool writable( const c_machine& m, const binary::c_address at, const std::uint64_t size ) {
            return size != 0 && m.get< std::uint8_t >( at ) && m.get< std::uint8_t >( at + ( size - 1 ) );
        }

        /// @brief a function that returns @p value for anything
        [[nodiscard]] handler_t always( const std::uint64_t value ) {
            return [ value ]( c_process&, const call_t& ) { return answer_t{ value }; };
        }

        /// GetModuleHandle only finds what every process has, what the image imports from and what has been loaded. a
        /// program that asks for something else is looking for a tool (sbiedll.dll belongs to Sandboxie). LoadLibrary
        /// loads any DLL of this computer
        std::optional< answer_t > load( c_process& p, const call_t& c ) {
            if ( c[ 0 ] == 0 )
                return answer_t{ p.image( ).base( ).value( ), "NULL" };

            const auto text{ read_name( c.m_machine, c.address( 0 ), c.wide( ) ) };

            if ( !text )
                return std::nullopt;

            const auto key{ module_key( *text ) };

            if ( !p.has_module( key ) && ( c.m_name.starts_with( "GetModuleHandle" ) || !system_dll( key ) ) )
                return answer_t{ 0, std::format( "\"{}\": not loaded", *text ) };

            return answer_t{ p.module_handle( *text ), std::format( "\"{}\"", *text ) };
        }

        std::optional< answer_t > find_function( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_max_ordinals{ 0x10000 };

            const auto function{ c[ 1 ] < k_max_ordinals ? std::optional{ std::format( "#{}", c[ 1 ] ) }
                                                         : read_name( c.m_machine, c.address( 1 ), false ) };

            if ( !function )
                return std::nullopt;

            if ( const auto base{ p.image( ).base( ) }; c.address( 0 ) == base ) {
                const auto rva{ p.image( ).export_rva( *function ) };

                return answer_t{ rva ? ( base + *rva ).value( ) : 0, std::format( "self, \"{}\"", *function ) };
            }

            return p.module_at( c[ 0 ] ).transform( [ & ]( const std::string& dll ) {
                return answer_t{ p.address_of( dll, *function ).value( ), std::format( "{}, \"{}\"", dll, *function ) };
            } );
        }

        std::optional< answer_t > open_file( c_process& p, const call_t& c ) {
            const auto object{ object_name( c.m_machine, c.address( 2 ) ) };

            if ( !object || !put( p, c.address( 0 ), p.open( module_key( *object ) ) ) )
                return std::nullopt;

            return answer_t{ 0, std::format( "\"{}\"", *object ) };
        }

        std::optional< answer_t > create_section( c_process& p, const call_t& c ) {
            const auto* const file{ p.opened( c[ 6 ] ) };

            if ( file == nullptr || !put( p, c.address( 0 ), p.open( *file ) ) )
                return std::nullopt;

            return answer_t{ 0, *file };
        }

        std::optional< answer_t > map_section( c_process& p, const call_t& c ) {
            const auto* const section{ p.opened( c[ 0 ] ) };

            if ( section == nullptr )
                return std::nullopt;

            const auto view{ p.map_view( *section ) };

            if ( !view )
                return answer_t{ k_name_not_found, std::format( "{}: {}", *section, view.error( ) ) };

            const auto size{ c.address( 6 ) };

            if ( !put( p, c.address( 2 ), view->m_address ) || ( size != k_null && !put( p, size, view->m_size ) ) )
                return answer_t{ k_access_violation, "bad pointer" };

            return answer_t{ 0, std::format( "{} at 0x{:X}", *section, view->m_address ) };
        }

        /// @brief blocks of the heap. a freed one keeps its contents
        struct heap_t {
            std::map< binary::c_address, std::uint64_t > m_sizes{ };

            [[nodiscard]] binary::c_address take( c_process& p, const std::uint64_t size ) {
                const auto at{ p.allocate( size, 16 ) }; // zeroed, some callers ask for that

                if ( at != k_null )
                    m_sizes[ at ] = size;

                return at;
            }

            std::optional< answer_t > resize( c_process& p, const call_t& c ) {
                const auto old{ m_sizes.find( c.address( 2 ) ) };
                const auto keep{ old != m_sizes.end( ) ? std::min( old->second, c[ 3 ] ) : 0 };
                const auto at{ take( p, c[ 3 ] ) };

                if ( at != k_null && keep != 0 ) {
                    std::vector< std::uint8_t > bytes( static_cast< std::size_t >( keep ) );

                    if ( !p.machine( ).read( c.address( 2 ), bytes ) || !p.machine( ).write( at, bytes ) )
                        return std::nullopt;
                }

                return answer_t{ at.value( ), std::format( "0x{:X}, 0x{:X} bytes", c[ 2 ], c[ 3 ] ) };
            }
        };

        /// @brief VirtualAlloc. without an address it takes a piece of the heap. at an address it commits pages of
        ///        memory reserved earlier, or reserves new memory from the 64 KiB boundary below, or fails if something
        ///        else is there
        std::optional< answer_t > reserve( std::vector< range_t >& reserved, c_process& p, const call_t& c ) {
            const auto at{ c.address( 0 ) };
            const auto size{ c[ 1 ] };
            auto       detail{ std::format( "0x{:X}, 0x{:X} bytes", at, size ) };

            if ( at == k_null )
                return answer_t{ p.allocate( page_up( size ), k_page ).value( ), std::move( detail ) };

            if ( std::ranges::any_of( reserved, [ & ]( const range_t& r ) { return r.contains( at, size ); } ) )
                return answer_t{ at.align_down( k_page ).value( ), std::move( detail ) };

            const auto    base{ at.align_down( k_granularity ) };
            const range_t range{ base, page_up( at + size - base ) };

            if ( size == 0 || !p.machine( ).map( base, range.m_size, k_read | k_write | k_execute ) ) {
                p.set_last_error( k_invalid_address );
                return answer_t{ 0, detail + ": in use" };
            }

            reserved.push_back( range );

            return answer_t{ base.value( ), std::move( detail ) };
        }

        /// @brief WriteProcessMemory into the process itself. like in Windows, the protection of the page does not
        ///        matter
        std::optional< answer_t > write_memory( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_max{ 0x100000 };

            const auto                  to{ c.address( 1 ) };
            const auto                  size{ c[ 3 ] };
            std::vector< std::uint8_t > bytes( static_cast< std::size_t >( std::min( size, k_max ) ) );
            const auto                  done{ c[ 0 ] == k_this_process
                                              && size == bytes.size( )
                                              && p.machine( ).read( c.address( 2 ), bytes )
                                              && p.machine( ).write( to, bytes )
                                              && ( c[ 4 ] == 0 || put( p, c.address( 4 ), size ) ) };

            const auto* const function{ p.function_at( to ) };

            return answer_t{ done ? 1U : 0U,
                             std::format(
                                 "0x{:X}, 0x{:X} bytes{}{}", to, size,
                                 function != nullptr
                                     ? std::format( " (the stub of {}!{})", function->m_module, function->m_name )
                                     : "",
                                 done ? "" : ": failed" ) };
        }

        /// @brief a call of NtQuery..., whatever it asks about
        struct query_t {
            std::uint64_t     m_class{ };
            binary::c_address m_buffer{ };
            std::uint64_t     m_length{ };
            binary::c_address m_returned{ }; ///< where the length goes, may be null
            std::string       m_detail{ };

            query_t( const call_t& c, const std::size_t first )
                : m_class{ c[ first ] },
                  m_buffer{ c.address( first + 1 ) },
                  m_length{ std::min< std::uint64_t >( c[ first + 2 ], 0x10000 ) },
                  m_returned{ c.address( first + 3 ) },
                  m_detail{ std::format(
                      "0x{:X}, class 0x{:X}, 0x{:X} bytes at 0x{:X}, returned 0x{:X}",
                      first == 0 ? 0 : c[ 0 ],
                      m_class,
                      m_length,
                      m_buffer,
                      m_returned ) } {}

            [[nodiscard]] answer_t refuse( const std::uint64_t status, const char* why ) const {
                return { status, m_detail + why };
            }

            /// @brief the kernel checks the pointers before anything else
            [[nodiscard]] bool bad_pointers( const c_machine& m ) const {
                return ( m_returned != k_null && !writable( m, m_returned, 4 ) )
                    || ( m_length != 0 && !writable( m, m_buffer, m_length ) );
            }

            /// @brief zeroes, which mean "nothing there" for every class, and the length
            void answer_nothing( c_process& p ) const {
                if ( m_buffer != k_null && m_length != 0 )
                    std::ignore = p.machine( ).write(
                        m_buffer, std::vector< std::uint8_t >( static_cast< std::size_t >( m_length ) ) );

                if ( m_returned != k_null )
                    put( p, m_returned, m_length, 4 );
            }
        };

        /// @brief a process without a debugger. for a class of fixed size any other length is refused: VMProtect asks
        ///        with wrong lengths to find hooks that answer anyway
        std::optional< answer_t > query_process( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_basic{ 0 };
            constexpr std::uint64_t k_debug_port{ 0x7 };
            constexpr std::uint64_t k_debug_object{ 0x1E };
            constexpr std::uint64_t k_debug_flags{ 0x1F };

            const query_t q{ c, 1 };

            if ( q.bad_pointers( c.m_machine ) )
                return q.refuse( k_access_violation, ": bad pointer" );

            const auto pointer{ q.m_class == k_debug_port || q.m_class == k_debug_object };

            if ( ( pointer && q.m_length != 8 ) || ( q.m_class == k_debug_flags && q.m_length != 4 ) )
                return q.refuse( k_length_mismatch, ": wrong length" );

            if ( c[ 0 ] != k_this_process )
                return q.refuse( k_invalid_handle, ": not a handle" );

            q.answer_nothing( p );

            if ( q.m_class == k_debug_flags )
                put( p, q.m_buffer, 1, 4 ); // NoDebugInherit
            else if ( q.m_class == k_basic && q.m_length >= 0x30 )
                put( p, q.m_buffer + 8, c_process::peb( ) );

            return answer_t{ q.m_class == k_debug_object ? k_port_not_set : 0, q.m_detail };
        }

        std::optional< answer_t > query_thread( c_process& p, const call_t& c ) {
            const query_t q{ c, 1 };

            if ( q.bad_pointers( c.m_machine ) )
                return q.refuse( k_access_violation, ": bad pointer" );

            if ( c[ 0 ] != k_this_thread )
                return q.refuse( k_invalid_handle, ": not a handle" );

            q.answer_nothing( p );

            return answer_t{ 0, q.m_detail };
        }

        /// @brief one processor, no kernel debugger
        std::optional< answer_t > query_system( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_basic{ 0 };
            constexpr std::uint64_t k_kernel_debugger{ 0x23 };

            const query_t q{ c, 0 };

            if ( q.bad_pointers( c.m_machine ) )
                return q.refuse( k_access_violation, ": bad pointer" );

            q.answer_nothing( p );

            if ( q.m_class == k_basic && q.m_length >= 0x40 ) {
                put( p, q.m_buffer + 0x08, k_page, 4 );
                put( p, q.m_buffer + 0x18, k_granularity, 4 );
                put( p, q.m_buffer + 0x20, k_granularity );
                put( p, q.m_buffer + 0x28, k_last_address );
                put( p, q.m_buffer + 0x30, 1 );
                put( p, q.m_buffer + 0x38, 1, 1 );
            }
            else if ( q.m_class == k_kernel_debugger && q.m_length >= 2 ) {
                put( p, q.m_buffer, 0x0100, 2 ); // not enabled, not present
            }

            return answer_t{ 0, q.m_detail };
        }

        /// @brief ThreadHideFromDebugger takes no data. Windows refuses it with some, and a hook that does not is found
        ///        that way
        std::optional< answer_t > set_thread( c_process&, const call_t& c ) {
            constexpr std::uint64_t k_hide_from_debugger{ 0x11 };
            auto detail{ std::format( "0x{:X}, class 0x{:X}, 0x{:X} bytes", c[ 0 ], c[ 1 ], c[ 3 ] ) };

            if ( c[ 0 ] != k_this_thread )
                return answer_t{ k_invalid_handle, detail + ": not a handle" };
            if ( c[ 1 ] == k_hide_from_debugger && c[ 3 ] != 0 )
                return answer_t{ k_length_mismatch, detail + ": wrong length" };

            return answer_t{ 0, std::move( detail ) };
        }

        /// @brief NtRaiseHardError( status, count, mask of the strings among the parameters, parameters, ... ), whose
        ///        strings are the message
        std::optional< answer_t > hard_error( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_max{ 4 };
            std::string             text{ };

            for ( std::uint64_t i{ }; i < std::min( c[ 1 ], k_max ); ++i ) {
                const auto parameter{ c.m_machine.get< binary::c_address >( c.address( 3 ) + ( i * 8 ) ) };

                if ( ( c[ 2 ] >> i & 1U ) == 0 || !parameter )
                    continue;

                if ( const auto part{ read_unicode( c.m_machine, *parameter ) } )
                    text += std::format( " \"{}\"", *part );
            }

            p.fail(
                std::format(
                    "the program raised a hard error 0x{:X}:{}", c[ 0 ], text.empty( ) ? " (no message)" : text ) );

            return answer_t{ };
        }

        /// @brief stores @p text at @p out, or returns the size it needs if @p capacity is 0
        answer_t give_text(
            c_process&              p,
            const binary::c_address out,
            const std::uint64_t     capacity,
            const text_t&           text,
            const std::size_t       width ) {
            if ( capacity == 0 )
                return { text.size( ) };

            if ( capacity < text.size( ) ) {
                p.set_last_error( k_insufficient_buffer );
                return { };
            }

            write_text( p, out, text, width );

            return { text.size( ) };
        }

        /// @brief ( page, flags, text, count, out, capacity, ... ). code page 1252 is treated as ASCII, with '?' for
        ///        anything else
        std::optional< answer_t > convert( c_process& p, const call_t& c ) {
            const auto from{ c.m_name.starts_with( "Wide" ) ? 2U : 1U };
            auto       text{ read_text( c.m_machine, c.address( 2 ), c[ 3 ], from ) };

            if ( !text )
                return answer_t{ };

            std::ranges::replace_if( *text, []( const std::uint16_t x ) { return x >= 0x80; }, std::uint16_t{ '?' } );

            return give_text( p, c.address( 4 ), low( c[ 5 ] ), *text, 3 - from );
        }

        [[nodiscard]] bool within( const std::uint16_t c, const char first, const char last ) noexcept {
            return c >= static_cast< std::uint16_t >( first ) && c <= static_cast< std::uint16_t >( last );
        }

        /// @brief CT_CTYPE1 bits of an ASCII character. others are defined, and that is all
        [[nodiscard]] std::uint16_t type_of( const std::uint16_t c ) noexcept {
            constexpr std::uint16_t k_upper{ 0x1 };
            constexpr std::uint16_t k_lower{ 0x2 };
            constexpr std::uint16_t k_digit{ 0x4 };
            constexpr std::uint16_t k_space{ 0x8 };
            constexpr std::uint16_t k_punctuation{ 0x10 };
            constexpr std::uint16_t k_control{ 0x20 };
            constexpr std::uint16_t k_blank{ 0x40 };
            constexpr std::uint16_t k_hexadecimal{ 0x80 };
            constexpr std::uint16_t k_letter{ 0x100 };
            constexpr std::uint16_t k_defined{ 0x200 };

            struct class_t {
                char          m_first;
                char          m_last;
                std::uint16_t m_type;
            };

            // the first match counts
            constexpr std::array k_classes{
                class_t{ 'A', 'F', k_upper | k_letter | k_hexadecimal },
                class_t{ 'G', 'Z', k_upper | k_letter },
                class_t{ 'a', 'f', k_lower | k_letter | k_hexadecimal },
                class_t{ 'g', 'z', k_lower | k_letter },
                class_t{ '0', '9', k_digit | k_hexadecimal },
                class_t{ ' ', ' ', k_space | k_blank },
                class_t{ '\t', '\t', k_space | k_blank },
                class_t{ '\n', '\r', k_space },
                class_t{ '\0', '\x1F', k_control },
                class_t{ '\x7F', '\x7F', k_control },
                class_t{ '!', '~', k_punctuation },
            };

            const auto at{ std::ranges::find_if( k_classes, [ & ]( const class_t& x ) {
                return within( c, x.m_first, x.m_last );
            } ) };

            return static_cast< std::uint16_t >( k_defined | ( at != k_classes.end( ) ? at->m_type : 0 ) );
        }

        /// @brief ( CT_CTYPE1, text, count, types )
        std::optional< answer_t > classify( c_process& p, const call_t& c ) {
            auto text{ read_text( c.m_machine, c.address( 1 ), c[ 2 ], 2 ) };

            if ( !text )
                return answer_t{ };

            std::ranges::transform( *text, text->begin( ), &type_of );
            write_text( p, c.address( 3 ), *text, 2 );

            return answer_t{ 1 };
        }

        /// @brief ( locale, flags, text, count, out, capacity ). only changes ASCII letters
        std::optional< answer_t > map_case( c_process& p, const call_t& c ) {
            constexpr std::uint64_t k_to_lower{ 0x100 };
            constexpr std::uint64_t k_to_upper{ 0x200 };

            auto text{ read_text( c.m_machine, c.address( 2 ), c[ 3 ], 2 ) };

            if ( !text )
                return answer_t{ };

            for ( auto& x : *text )
                if ( ( ( c[ 1 ] & k_to_lower ) != 0 && within( x, 'A', 'Z' ) )
                     || ( ( c[ 1 ] & k_to_upper ) != 0 && within( x, 'a', 'z' ) ) )
                    x ^= 0x20;

            return give_text( p, c.address( 4 ), low( c[ 5 ] ), *text, 2 );
        }

        /// @brief texts like the command line, allocated when a function first asks for one
        struct texts_t {
            std::map< std::string, binary::c_address, std::less<> > m_at{ };

            answer_t give( c_process& p, const call_t& c, const std::string_view text ) {
                if ( const auto it{ m_at.find( c.m_name ) }; it != m_at.end( ) )
                    return { it->second.value( ) };

                // the terminating zero, and the empty string an environment ends with
                const std::size_t width{ c.wide( ) ? 2U : 1U };
                const auto        at{ p.allocate( ( text.size( ) + 2 ) * width, 16 ) };

                for ( std::size_t i{ }; i < text.size( ); ++i )
                    put( p, at + ( i * width ), static_cast< std::uint8_t >( text[ i ] ), width );

                m_at.emplace( c.m_name, at );

                return { at.value( ) };
            }
        };

        std::optional< answer_t > startup_info( c_process& p, const call_t& c ) {
            constexpr std::size_t       k_size{ 0x68 };
            std::vector< std::uint8_t > info( k_size );

            info[ 0 ] = k_size; // its size, the rest stays 0

            if ( !p.machine( ).write( c.address( 0 ), info ) )
                return std::nullopt;

            return answer_t{ };
        }

        /// @brief an x64 computer with one processor and pages of 4 KiB
        std::optional< answer_t > system_info( c_process& p, const call_t& c ) {
            constexpr std::size_t k_size{ 48 };
            const auto            info{ c.address( 0 ) };

            if ( !p.machine( ).write( info, std::vector< std::uint8_t >( k_size ) ) )
                return std::nullopt;

            put( p, info, 9, 2 ); // PROCESSOR_ARCHITECTURE_AMD64
            put( p, info + 4, k_page, 4 );
            put( p, info + 8, k_granularity );   // lowest address
            put( p, info + 16, k_last_address ); // highest address
            put( p, info + 24, 1 );              // processors as a mask
            put( p, info + 32, 1, 4 );           // number of processors
            put( p, info + 36, 8664, 4 );        // PROCESSOR_AMD_X8664
            put( p, info + 40, k_granularity, 4 );
            put( p, info + 44, 6, 2 ); // level of the processor

            return answer_t{ };
        }

        std::optional< answer_t > module_file_name( c_process& p, const call_t& c ) {
            constexpr std::string_view k_path{ "C:\\image.exe" };
            const std::size_t          width{ c.wide( ) ? 2U : 1U };
            const auto                 capacity{ c[ 2 ] };

            if ( capacity == 0 )
                return answer_t{ };

            text_t text(
                k_path.begin( ),
                k_path.begin( )
                    + static_cast< std::ptrdiff_t >( std::min< std::uint64_t >( k_path.size( ), capacity - 1 ) ) );
            const auto n{ text.size( ) };

            text.push_back( 0 );

            write_text( p, c.address( 1 ), text, width );

            return answer_t{ n };
        }

        /// @brief a ToolHelp snapshot has the one thread of this process
        std::optional< answer_t > next_thread( c_process& p, const call_t& c ) {
            if ( p.opened( c[ 0 ] ) == nullptr || c.m_name == "Thread32Next" ) {
                p.set_last_error( k_no_more_files );
                return answer_t{ };
            }

            // THREADENTRY32: size, usage, thread, process, base priority, delta, flags
            const std::array< std::uint32_t, 7 > entry{
                28, 0, static_cast< std::uint32_t >( k_thread_id ), static_cast< std::uint32_t >( k_process_id ), 8,
                0,  0 };

            return answer_t{ p.machine( ).put( c.address( 1 ), entry ) ? 1U : 0U };
        }

        void add_console( c_api& api ) {
            constexpr std::uint64_t k_first{ 0x50 }; ///< of the standard handles, which belong to a console
            constexpr std::uint64_t k_character_device{ 2 };

            api.on( "GetStdHandle", []( c_process&, const call_t& c ) {
                const auto which{ static_cast< std::int32_t >( low( c[ 0 ] ) ) }; // -10, -11, -12

                return answer_t{ which >= -12 && which <= -10
                                     ? k_first + ( static_cast< std::uint64_t >( -10 - which ) * 4 )
                                     : k_this_process }; // INVALID_HANDLE_VALUE
            } );
            api.on( "GetFileType", []( c_process&, const call_t& c ) {
                return answer_t{ c[ 0 ] >= k_first && c[ 0 ] < k_first + 12 ? k_character_device : 0 };
            } );
        }

        /// @brief fiber-local and thread-local storage in one table. slot 0 is taken
        void add_storage( c_api& api ) {
            const auto slots{ std::make_shared< std::vector< std::uint64_t > >( 1 ) };

            api.on( { "FlsAlloc", "TlsAlloc" }, [ slots ]( c_process&, const call_t& ) {
                slots->push_back( 0 );
                return answer_t{ slots->size( ) - 1 };
            } );
            api.on( { "FlsSetValue", "TlsSetValue" }, [ slots ]( c_process&, const call_t& c ) {
                if ( c[ 0 ] >= slots->size( ) )
                    return answer_t{ 0 };

                ( *slots )[ static_cast< std::size_t >( c[ 0 ] ) ] = c[ 1 ];

                return answer_t{ 1 };
            } );
            api.on( { "FlsGetValue", "TlsGetValue" }, [ slots ]( c_process&, const call_t& c ) {
                return answer_t{ c[ 0 ] < slots->size( ) ? ( *slots )[ static_cast< std::size_t >( c[ 0 ] ) ] : 0 };
            } );
            api.on( { "FlsFree", "TlsFree" }, [ slots ]( c_process&, const call_t& c ) {
                return answer_t{ c[ 0 ] < slots->size( ) ? 1U : 0U };
            } );
        }

    } // namespace

    std::uint64_t call_t::operator[]( const std::size_t i ) const {
        if ( i < m_registers.size( ) )
            return m_registers[ i ];

        const auto place{ arch::k_win64.stack_place( i ) };

        return m_machine.get< std::uint64_t >( m_machine.address_in( e_register::rsp ) + place ).value_or( 0 );
    }

    std::optional< answer_t > c_api::answer( c_process& process, const call_t& call ) const {
        const auto of_nt{ call.m_name.starts_with( "Zw" ) };
        const auto it{
            m_handlers.find( of_nt ? "Nt" + std::string{ call.m_name.substr( 2 ) } : std::string{ call.m_name } ) };

        if ( it != m_handlers.end( ) )
            if ( auto a{ it->second( process, call ) } ) {
                process.log( ).debug( "{}!{}({}) = 0x{:X}", call.m_module, call.m_name, a->m_detail, a->m_rax );
                return a;
            }

        if ( m_unknown )
            if ( auto a{ m_unknown( process, call ) } )
                return a;

        process.fail( std::format( "a call to {}!{}, which nothing answers", call.m_module, call.m_name ) );

        return std::nullopt;
    }

    void add_modules( c_api& api ) {
        api.on(
            { "GetModuleHandleA", "GetModuleHandleW", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
              "LoadLibraryExW" },
            &load );
        api.on( "GetProcAddress", &find_function );
    }

    void add_memory( c_api& api ) {
        const auto heap{ std::make_shared< heap_t >( ) };
        const auto reserved{ std::make_shared< std::vector< range_t > >( ) };

        api.on( "GetProcessHeap", always( layout::k_heap_handle ) );
        api.on( { "HeapAlloc", "RtlAllocateHeap" }, [ heap ]( c_process& p, const call_t& c ) {
            return answer_t{ heap->take( p, c[ 2 ] ).value( ), std::format( "0x{:X} bytes", c[ 2 ] ) };
        } );
        api.on( { "HeapSize", "RtlSizeHeap" }, [ heap ]( c_process&, const call_t& c ) {
            const auto it{ heap->m_sizes.find( c.address( 2 ) ) };

            return answer_t{ it != heap->m_sizes.end( ) ? it->second : ~std::uint64_t{ 0 },
                             std::format( "0x{:X}", c[ 2 ] ) };
        } );
        api.on( { "HeapReAlloc", "RtlReAllocateHeap" }, [ heap ]( c_process& p, const call_t& c ) {
            return heap->resize( p, c );
        } );
        api.on( { "HeapFree", "RtlFreeHeap", "VirtualFree" }, always( 1 ) );
        api.on( "VirtualAlloc", [ reserved ]( c_process& p, const call_t& c ) { return reserve( *reserved, p, c ); } );
        api.on( "WriteProcessMemory", &write_memory );
        api.on( "VirtualProtect", []( c_process& p, const call_t& c ) {
            if ( c[ 3 ] != 0 )
                put( p, c.address( 3 ), k_execute_read, 4 );

            return answer_t{ 1, std::format( "0x{:X}, 0x{:X} bytes, 0x{:X}", c[ 0 ], c[ 1 ], c[ 2 ] ) };
        } );
        api.on( "NtProtectVirtualMemory", []( c_process& p, const call_t& c ) {
            if ( c[ 4 ] != 0 )
                put( p, c.address( 4 ), k_execute_read, 4 );

            return answer_t{ 0, std::format( "0x{:X}", c[ 3 ] ) };
        } );
    }

    void add_files( c_api& api ) {
        api.on( { "NtOpenFile", "NtOpenSection", "NtCreateFile" }, &open_file );
        api.on( "NtCreateSection", &create_section );
        api.on( "NtMapViewOfSection", &map_section );
        api.on( "NtUnmapViewOfSection", []( c_process&, const call_t& c ) {
            return answer_t{ 0, std::format( "0x{:X}", c[ 0 ] ) };
        } );

        // only handles given out by this run can be closed. VMProtect closes an invented one and expects that to fail,
        // which it does without a debugger
        const auto close{ []( const std::uint64_t closed, const std::uint64_t invalid ) {
            return [ = ]( c_process& p, const call_t& c ) {
                const auto known{ p.close( c[ 0 ] ) };

                return answer_t{ known ? closed : invalid,
                                 std::format( "0x{:X}{}", c[ 0 ], known ? "" : ": not a handle" ) };
            };
        } };

        api.on( "CloseHandle", close( 1, 0 ) );
        api.on( "NtClose", close( 0, k_invalid_handle ) );
    }

    void add_queries( c_api& api ) {
        api.on( "NtQueryInformationProcess", &query_process );
        api.on( "NtQueryInformationThread", &query_thread );
        api.on( "NtQuerySystemInformation", &query_system );
        api.on( "NtSetInformationThread", &set_thread );
        api.on( "NtRaiseHardError", &hard_error );
        api.on( "ExitProcess", []( c_process& p, const call_t& c ) {
            p.fail( std::format( "the program called ExitProcess({})", c[ 0 ] ) );
            return answer_t{ };
        } );
    }

    void add_text( c_api& api ) {
        api.on( { "WideCharToMultiByte", "MultiByteToWideChar" }, &convert );
        api.on( "GetStringTypeW", &classify );
        api.on( { "LCMapStringW", "LCMapStringEx" }, &map_case );
        api.on( { "GetACP", "GetOEMCP" }, always( 1252 ) );
        api.on( "IsValidCodePage", always( 1 ) );
        api.on( "GetCPInfo", []( c_process& p, const call_t& c ) {
            // CPINFO: MaxCharSize 1, DefaultChar '?', no lead bytes
            std::array< std::uint8_t, 20 > info{ };

            info[ 0 ] = 1;
            info[ 4 ] = '?';

            return answer_t{ p.machine( ).put( c.address( 1 ), info ) ? 1U : 0U };
        } );
    }

    void add_environment( c_api& api ) {
        const auto texts{ std::make_shared< texts_t >( ) };

        api.on( { "GetCommandLineA", "GetCommandLineW" }, [ texts ]( c_process& p, const call_t& c ) {
            return texts->give( p, c, "\"image.exe\"" );
        } );
        api.on(
            { "GetEnvironmentStrings", "GetEnvironmentStringsA", "GetEnvironmentStringsW" },
            [ texts ]( c_process& p, const call_t& c ) { return texts->give( p, c, "" ); } );
        api.on(
            { "FreeEnvironmentStringsA", "FreeEnvironmentStringsW", "InitializeCriticalSectionAndSpinCount",
              "InitializeCriticalSectionEx" },
            always( 1 ) );
        api.on(
            { "InitializeCriticalSection", "EnterCriticalSection", "LeaveCriticalSection", "DeleteCriticalSection",
              "InitializeSListHead" },
            always( 0 ) );
        api.on( { "GetStartupInfoA", "GetStartupInfoW" }, &startup_info );
        api.on( { "GetSystemInfo", "GetNativeSystemInfo" }, &system_info );
        api.on( { "GetModuleFileNameA", "GetModuleFileNameW" }, &module_file_name );
        api.on( "CreateToolhelp32Snapshot", []( c_process& p, const call_t& ) {
            return answer_t{ p.open( "toolhelp" ) };
        } );
        api.on( { "Thread32First", "Thread32Next" }, &next_thread );
        api.on( "GetCurrentThreadId", always( k_thread_id ) );
        api.on( "GetCurrentProcessId", always( k_process_id ) );
        api.on( "GetCurrentProcess", always( k_this_process ) );
        api.on( "GetCurrentThread", always( k_this_thread ) );
        api.on( "GetLastError", []( c_process& p, const call_t& ) { return answer_t{ p.last_error( ) }; } );
        api.on( "SetLastError", []( c_process& p, const call_t& c ) {
            p.set_last_error( low( c[ 0 ] ) );
            return answer_t{ };
        } );

        // a fixed cookie, so decoding is the inverse of encoding
        api.on(
            { "EncodePointer", "DecodePointer", "RtlEncodePointer", "RtlDecodePointer" },
            []( c_process&, const call_t& c ) { return answer_t{ c[ 0 ] ^ 0x5A5A'1234'C0DE'F00D }; } );

        add_console( api );
        add_storage( api );
    }

} // namespace devmp::emulation::windows
