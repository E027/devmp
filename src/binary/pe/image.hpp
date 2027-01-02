#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "binary/address.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/file.hpp"

namespace devmp::binary::pe {

    struct import_t {
        std::string m_dll{ };      ///< as the import directory spells it
        std::string m_name{ };     ///< or "#<ordinal>"
        c_rva       m_slot_rva{ }; ///< its slot in the import address table

        /// @brief the number if it is imported by one
        [[nodiscard]] std::optional< std::uint16_t > ordinal( ) const;

        bool operator==( const import_t& ) const = default;
    };

    struct export_t {
        std::string            m_name{ }; ///< or "#<ordinal>", like the one of an import
        std::uint32_t          m_ordinal{ };
        std::optional< c_rva > m_rva{ }; ///< none for a forwarder or a broken entry
    };

    /// @brief an entry of the exception table. a function that calls nothing need not have one
    struct function_t {
        c_rva m_begin{ };
        c_rva m_end{ }; ///< one past the last byte
        c_rva m_unwind{ };

        [[nodiscard]] c_rva last( ) const noexcept { return c_rva{ m_end.value( ) - 1 }; }

        bool operator==( const function_t& ) const = default;
    };

    /// @brief the exception handler of a function, from its unwind data
    struct handler_t {
        function_t m_function{ };
        c_rva      m_code{ };
        c_rva      m_data{ }; ///< what the handler is told about the function
    };

    /// @brief thread-local storage
    struct thread_variables_t {
        c_rva                       m_index_at{ }; ///< where the image reads its index
        std::uint32_t               m_index{ };    ///< which of a thread's copies belongs to this image
        std::vector< std::uint8_t > m_bytes{ };    ///< the initial contents
    };

    inline constexpr std::uint64_t k_max_thread_variables{ 16U << 20 }; ///< bytes, a limit for broken files

    /// @brief a PE32+ file mapped the way the loader does it, and the tables found there
    class c_image {
    public:
        /// @brief maps the headers too. raw data past the end of the file becomes zeros
        [[nodiscard]] static c_image map( const c_file& file );

        [[nodiscard]] c_address base( ) const noexcept { return m_base; }

        [[nodiscard]] c_rva entry( ) const noexcept { return m_entry; }

        [[nodiscard]] std::uint32_t size( ) const noexcept { return static_cast< std::uint32_t >( m_mapped.size( ) ); }

        [[nodiscard]] bool is_dll( ) const noexcept { return m_dll; }

        [[nodiscard]] std::span< const std::uint8_t > mapped( ) const noexcept { return m_mapped; }

        [[nodiscard]] const std::vector< section_t >& sections( ) const noexcept { return m_sections; }

        /// @brief null for the headers and the gaps
        [[nodiscard]] const section_t* section_at( c_rva rva ) const noexcept;

        [[nodiscard]] bool contains( const c_address address ) const noexcept { return rva_of( address ).has_value( ); }

        [[nodiscard]] c_address address_of( const c_rva rva ) const noexcept { return m_base + rva; }

        /// @brief none outside of the image
        [[nodiscard]] std::optional< c_rva > rva_of( const c_address address ) const noexcept {
            return address >= m_base && address - m_base < m_mapped.size( )
                     ? std::optional{ c_rva{ static_cast< std::uint32_t >( address - m_base ) } }
                     : std::nullopt;
        }

        [[nodiscard]] const section_t* section_of( const c_address address ) const noexcept {
            const auto rva{ rva_of( address ) };
            return rva ? section_at( *rva ) : nullptr;
        }

        /// @brief everything before the first section
        [[nodiscard]] std::span< const std::uint8_t > headers( ) const noexcept {
            auto size{ this->size( ) };

            for ( const auto& s : m_sections )
                size = std::min( size, s.m_rva.value( ) );

            return mapped( ).first( size );
        }

        [[nodiscard]] bool is_code( const c_rva rva ) const noexcept {
            const auto* const section{ section_at( rva ) };

            return section != nullptr && section->executable( );
        }

        [[nodiscard]] std::span< const std::uint8_t > bytes_of( const section_t& section ) const noexcept {
            return mapped( ).subspan( section.m_rva.value( ), section.m_virtual_size );
        }

        template < class T >
        [[nodiscard]] std::optional< T > read( const c_rva rva ) const noexcept {
            return binary::read< T >( m_mapped, rva.value( ) );
        }

        template < class T >
        [[nodiscard]] std::optional< std::vector< T > > read_table( const c_rva rva, const std::uint32_t count ) const {
            return binary::read_table< T >( m_mapped, rva.value( ), count );
        }

        /// @brief little-endian, none unless all the bytes are inside
        [[nodiscard]] std::optional< std::uint64_t > read_number(
            const c_address address, const std::uint8_t bytes ) const noexcept {
            return address < m_base ? std::nullopt : binary::read_number( m_mapped, address - m_base, bytes );
        }

        /// @brief in the order of the import directory. names come from the lookup tables, so this is for memory no
        ///        loader has bound yet. the error says which table is broken
        [[nodiscard]] std::expected< std::vector< import_t >, error_t > imports( ) const;

        /// @brief the named ones in order, then those that only have a number
        [[nodiscard]] std::vector< export_t > exports( ) const;

        /// @brief where they all are, without forwarders
        [[nodiscard]] std::vector< c_rva > exported_functions( ) const;

        /// @brief none for an unknown name or a forwarder
        /// @param name or "#<ordinal>"
        [[nodiscard]] std::optional< c_rva > export_rva( std::string_view name ) const;

        /// @brief the rva of every address the loader corrects when it moves the image
        [[nodiscard]] std::expected< std::vector< c_rva >, error_t > relocations( ) const;

        /// @brief the exception table without entries that lie outside of the image
        [[nodiscard]] const std::vector< function_t >& functions( ) const noexcept { return m_functions; }

        /// @brief marks the bytes of the exception table and of unwind data, but not what exception handlers are told
        [[nodiscard]] std::vector< bool > unwind_bytes( ) const;

        /// @brief the entry @p rva is in, or null. like Windows it only looks at the last one that begins at or before
        ///        it: entries may overlap
        [[nodiscard]] const function_t* function_at( c_rva rva ) const noexcept;

        /// @brief @p listed and the entries it is chained to, the last one being the function itself
        [[nodiscard]] std::vector< function_t > parts_of( const function_t& listed ) const;

        /// @brief where the entry begins that @p rva is in
        [[nodiscard]] std::optional< c_rva > function_begin( c_rva rva ) const;

        /// @brief the same, but chained parts count as one function
        [[nodiscard]] std::optional< c_rva > whole_function_begin( c_rva rva ) const;

        /// @brief whether a function at @p rva is entered by a call. a part split off by the compiler has an entry of
        ///        its own, and its unwind data names registers the function saved before it got there
        [[nodiscard]] bool is_called_at( c_rva rva ) const;

        /// @brief for the entry that begins at @p rva
        [[nodiscard]] std::optional< handler_t > handler_of( c_rva rva ) const;

        [[nodiscard]] std::optional< handler_t > handler_of( const function_t& listed ) const;

        /// @brief none if there is none or the directory is broken
        [[nodiscard]] std::optional< thread_variables_t > thread_variables( ) const;

        /// @brief whether it has the relocations to be loaded elsewhere
        [[nodiscard]] bool may_be_moved( ) const noexcept { return m_may_be_moved; }

        /// @brief the image as loaded @p distance bytes further on, with every address corrected. none if its headers
        ///        do not allow that or it has no relocations
        [[nodiscard]] std::optional< c_image > moved_by( std::uint64_t distance ) const;

        /// @brief false if it does not fit
        template < class T >
        [[nodiscard]] bool write( const c_rva rva, const T& value ) {
            if ( !binary::write( std::span{ m_mapped }, rva.value( ), value ) )
                return false;

            if ( rva + static_cast< std::uint32_t >( sizeof( value ) ) > m_exceptions.m_rva
                 && rva < m_exceptions.m_rva + m_exceptions.m_size )
                read_functions( );

            return true;
        }

        /// @brief takes the section at @p rva for one that nobody writes to, whatever its header says
        void make_constant( c_rva rva ) noexcept;

        /// @brief replaces the contents, the size has to be the same
        [[nodiscard]] std::expected< void, error_t > set_memory( std::vector< std::uint8_t > mapped );

    private:
        c_image( ) = default;

        std::vector< std::uint8_t > m_mapped{ };
        std::vector< section_t >    m_sections{ };
        c_address                   m_base{ };
        c_rva                       m_entry{ };
        bool                        m_dll{ };
        directory_t                 m_exports{ };
        directory_t                 m_imports{ };
        directory_t                 m_exceptions{ };
        directory_t                 m_tls{ };
        directory_t                 m_relocations{ }; ///< empty if the headers do not let it move
        bool                        m_may_be_moved{ };
        std::vector< function_t >   m_functions{ };
        bool                        m_functions_in_order{ }; ///< by m_begin; entries may still overlap

        /// @brief entry @p index of a table, none if it is not in the image
        template < class T >
        [[nodiscard]] std::optional< T > read_entry( const c_rva table, const std::uint64_t index ) const noexcept {
            return binary::read< T >( m_mapped, table.value( ) + index * sizeof( T ) );
        }

        /// @brief what a directory of the header points at
        template < class T >
        [[nodiscard]] std::optional< T > read_directory( const directory_t& directory ) const noexcept {
            return directory.m_rva != c_rva{ } ? read< T >( directory.m_rva ) : std::nullopt;
        }

        /// @brief empty if it is not in the image
        [[nodiscard]] std::span< const std::uint8_t > exception_table( ) const noexcept;

        void read_functions( );

        /// @brief gives entries that reach from one section into another the beginning they should have. of several
        ///        exception handlers VMProtect lists the first that way: only the end is right, and the code begins
        ///        where the entry before it ends
        void correct_functions( );

        /// @brief the first entry that begins there, or null
        [[nodiscard]] const function_t* function_from( c_rva begin ) const noexcept;

        /// @brief the zero-terminated text @p skipped bytes after @p rva, none if it is longer than k_max_name_size
        [[nodiscard]] std::optional< std::string > name_at( c_rva rva, std::uint64_t skipped = 0 ) const;

        /// @brief adds the functions of @p dll to @p out, with names from @p lookup and addresses in @p slots
        [[nodiscard]] std::expected< void, error_t > read_imports(
            const std::string& dll, c_rva lookup, c_rva slots, std::vector< import_t >& out ) const;

        /// @brief which function name @p index belongs to, counted from 0
        [[nodiscard]] std::optional< std::uint32_t > exported( std::uint32_t index ) const;

        /// @brief where exported function @p index is, none for a forwarder and for an unused number
        [[nodiscard]] std::optional< c_rva > exported_as( std::uint32_t index ) const;
    };

} // namespace devmp::binary::pe
