#include "arguments.hpp"

#include <algorithm>
#include <format>
#include <optional>
#include <ranges>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"

namespace devmp::devirt::function {

    namespace {

        using emulation::c_emulator;

        constexpr auto k_registers{ arch::c_calling_convention::k_registers };

        /// @brief enlarges the scratch @p page to @p size bytes, the new ones filled as @p fill says
        void grow( std::vector< std::uint8_t >& page, const std::size_t size, const e_fill fill ) {
            for ( auto i{ page.size( ) }; i < size; ++i )
                switch ( fill ) {
                    case e_fill::words: page.push_back( static_cast< std::uint8_t >( i * 37 + 11 ) ); break;
                    case e_fill::zeros: page.push_back( 0 ); break;
                    case e_fill::ones:  page.push_back( i % 8 == 0 ? 1 : 0 ); break;
                }
        }

        /// @brief finds the pointer that a call followed into nowhere: a value less than a page below the failing
        ///        address, which moves when the value does
        class c_followed {
        public:
            c_followed( const first_call_t& first, const c_emulator::partial_t& run )
                : m_first{ first },
                  m_run{ run } {}

            [[nodiscard]] std::optional< object_t > find( c_emulator& emulator, const binary::c_rva rva ) {
                constexpr std::uint64_t k_moved{ 0x10 };
                constexpr std::size_t   k_tries{ 32 };

                look_in_reads( );
                look_in_registers( );

                for ( const auto& [ from, value ] : m_candidates | std::views::take( k_tries ) ) {
                    auto moved{ m_first };

                    moved.point( from, value + k_moved );

                    const auto again{
                        emulator.call_partial( rva, moved.m_arguments, first_call_t::k_steps, moved.m_page ) };

                    if ( emulation::unmapped( again.m_fault )
                         && emulation::past( again.m_fault, binary::c_address{ value + k_moved } ) == past( value ) )
                        return from;
                }

                return std::nullopt;
            }

        private:
            [[nodiscard]] std::uint64_t past( const std::uint64_t value ) const {
                return emulation::past( m_run.m_fault, binary::c_address{ value } );
            }

            [[nodiscard]] bool near( const std::uint64_t value ) const {
                return past( value ) < c_emulator::k_scratch_size;
            }

            /// @brief whether @p a read a word that may be a pointer without memory yet
            [[nodiscard]] bool reads_pointer( const emulation::access_t& a ) const {
                const auto placed{ c_emulator::is_stack_argument( a.m_address )
                                       ? a.m_address == a.m_address.align_down( arch::c_calling_convention::k_slot )
                                       : c_emulator::in_scratch( a.m_address ) };

                return !a.m_write
                    && a.m_size == sizeof( std::uint64_t )
                    && placed
                    && near( a.m_value )
                    && !holds_pointer( m_first.m_objects, a.m_address, a.m_size );
            }

            /// @brief collects the words the call read, the latest first: a pointer is usually followed soon after it
            ///        is read
            void look_in_reads( ) {
                for ( const auto& a : m_run.m_result.m_accesses | std::views::reverse ) {
                    if ( !reads_pointer( a ) )
                        continue;

                    object_t o{ };

                    if ( c_emulator::is_stack_argument( a.m_address ) )
                        o.m_argument = c_emulator::stack_argument( a.m_address );
                    else
                        o.m_cell = a.m_address;

                    const auto known{ std::ranges::any_of( m_candidates, [ & ]( const auto& c ) {
                        return c.first.m_argument == o.m_argument && c.first.m_cell == o.m_cell;
                    } ) };

                    if ( o.m_argument < c_emulator::k_max_arguments && !known )
                        m_candidates.emplace_back( o, a.m_value );
                }
            }

            void look_in_registers( ) {
                for ( std::size_t a{ }; a < k_registers; ++a ) {
                    const auto is_pointer{ std::ranges::any_of( m_first.m_objects, [ a ]( const object_t& o ) {
                        return o.is_argument( a );
                    } ) };

                    if ( near( m_first.m_arguments[ a ] ) && !is_pointer )
                        m_candidates.emplace_back( object_t{ .m_argument = a }, m_first.m_arguments[ a ] );
                }
            }

            const first_call_t&                                 m_first;
            const c_emulator::partial_t&                        m_run;
            std::vector< std::pair< object_t, std::uint64_t > > m_candidates{ }; ///< and the value each has
        };

    } // namespace

    bool object_t::has( const binary::c_address address ) const noexcept {
        return !m_null
            && address.align_down( c_emulator::k_scratch_size ) == m_address.align_down( c_emulator::k_scratch_size );
    }

    std::string object_t::pointer( ) const {
        if ( m_cell )
            return std::format( "the word at {:#x}", c_emulator::scratch_offset( *m_cell ) );

        return arch::k_win64.name_of( m_argument );
    }

    bool holds_pointer(
        const std::span< const object_t > objects, const binary::c_address address, const std::uint8_t size ) noexcept {
        return std::ranges::any_of( objects, [ & ]( const object_t& o ) {
            const auto on_stack{ !o.m_cell && o.m_argument >= k_registers };
            const auto at{ on_stack ? c_emulator::stack_argument_address( o.m_argument ) : o.m_cell };

            return at && address < *at + sizeof( std::uint64_t ) && *at < address + size;
        } );
    }

    void put_at(
        const std::span< std::uint8_t > page,
        const binary::c_address         address,
        const std::uint64_t             value,
        const std::size_t               size ) {
        std::ignore = binary::write_number( page, c_emulator::scratch_offset( address ), value, size );
    }

    first_call_t first_call_t::with( std::vector< std::uint64_t > arguments, const e_fill fill ) {
        first_call_t out{ std::move( arguments ), { }, { }, fill };

        grow( out.m_page, c_emulator::k_scratch_size, fill );

        out.m_arguments.resize( std::max( out.m_arguments.size( ), k_registers ) );

        for ( std::size_t a{ }; a < out.m_arguments.size( ); ++a )
            if ( c_emulator::in_scratch( binary::c_address{ out.m_arguments[ a ] } ) )
                out.m_arguments[ a ] = 0x105 + 0x202 * a;
            else if ( fill != e_fill::words )
                out.m_arguments[ a ] = small_value( a );

        return out;
    }

    bool first_call_t::some_null( ) const {
        return std::ranges::contains( m_objects, true, &object_t::m_null );
    }

    void first_call_t::point( const object_t& from, const std::uint64_t value ) {
        if ( from.m_cell ) {
            put_at( m_page, *from.m_cell, value );
            return;
        }

        m_arguments.resize( std::max( m_arguments.size( ), from.m_argument + 1 ) );

        m_arguments[ from.m_argument ] = value;
    }

    std::size_t first_call_t::next_page( ) const {
        return m_objects.empty( )
                 ? 0
                 : c_emulator::scratch_offset( m_objects.back( ).m_address ) / c_emulator::k_scratch_stride + 1;
    }

    void first_call_t::add( object_t o ) {
        // an object does not begin at the start of its page, because a function may read in front of its pointer
        constexpr std::uint64_t k_in_page{ 0x100 };
        const auto              page{ next_page( ) * c_emulator::k_scratch_stride };
        const auto in{ !o.m_cell && o.m_argument < k_registers ? k_in_page * ( o.m_argument + 1 ) : k_in_page };

        grow( m_page, page + c_emulator::k_scratch_size, m_fill );

        o.m_address = c_emulator::k_scratch + page + in;

        point( o, o.m_address.value( ) );

        m_objects.push_back( std::move( o ) );
    }

    bool first_call_t::drop_unused( const std::vector< bool >& used ) {
        constexpr std::uint64_t k_number{ 3 };
        std::vector< object_t > kept{ };

        for ( const auto& [ o, is_used ] : std::views::zip( m_objects, used ) )
            if ( o.m_null || is_used )
                kept.push_back( o );
            else
                point( o, k_number );

        const auto dropped{ kept.size( ) != m_objects.size( ) };

        m_objects = std::move( kept );

        return dropped;
    }

    std::expected< first_call_t, std::string > returning(
        c_emulator& emulator, const binary::c_rva rva, first_call_t first, diagnostics::c_journal& log ) {
        for ( ;; ) {
            auto       page{ first.m_page };
            const auto run{ emulator.call_partial( rva, first.m_arguments, first_call_t::k_steps, page ) };

            if ( run.m_error.empty( ) )
                return first;

            const auto from{ emulation::unmapped( run.m_fault ) && !first.full( )
                                 ? c_followed{ first, run }.find( emulator, rva )
                                 : std::nullopt };

            if ( !from )
                return std::unexpected( run.m_error );

            first.add( *from );
            log.debug( "the first call follows {}: memory for it", from->pointer( ) );
        }
    }

} // namespace devmp::devirt::function
