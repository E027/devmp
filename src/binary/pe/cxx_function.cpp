#include "cxx_function.hpp"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <map>
#include <ranges>
#include <span>
#include <string>
#include <tuple>
#include <utility>

#include "binary/bytes.hpp"
#include "binary/pe/unwind.hpp"

namespace devmp::binary::pe {

    namespace {

        constexpr std::uint32_t k_max_entries{ 0x10000 }; ///< a limit for broken files

        // const, volatile, unaligned, by reference, resumable, anything
        constexpr std::uint32_t k_known_flags{ 0x5F };

        /// @brief FuncInfo of version 3. older ones end before the last two fields
        struct function_info_t {
            std::uint32_t m_magic{ };
            std::int32_t  m_states{ };
            c_rva         m_state_table{ };
            std::uint32_t m_tries{ };
            c_rva         m_try_table{ };
            std::uint32_t m_places{ };
            c_rva         m_place_table{ };
            std::int32_t  m_state_in_frame{ };
            c_rva         m_specification{ }; ///< the types that may come out, from k_with_specification on
            std::uint32_t m_flags{ };         ///< from k_with_flags on
        };

        constexpr std::uint32_t k_magic_mask{ 0x1FFF'FFFF }; ///< the bits above belong to a profile
        constexpr std::uint32_t k_plain{ 0x1993'0520 };
        constexpr std::uint32_t k_with_specification{ 0x1993'0521 };
        constexpr std::uint32_t k_with_flags{ 0x1993'0522 };

        constexpr std::uint32_t k_synchronous{ 1 };
        constexpr std::uint32_t k_noexcept{ 4 };

        struct state_entry_t {
            std::int32_t m_next{ };
            c_rva        m_code{ };
        };

        struct place_entry_t {
            c_rva        m_begin{ };
            std::int32_t m_state{ };
        };

        struct try_entry_t {
            std::int32_t  m_low{ };
            std::int32_t  m_high{ };
            std::int32_t  m_last{ };
            std::uint32_t m_catches{ };
            c_rva         m_catch_table{ };
        };

        struct catch_entry_t {
            std::uint32_t m_how{ };
            c_rva         m_type{ };
            std::uint32_t m_object{ };
            c_rva         m_code{ };
            std::uint32_t m_frame{ }; ///< where the handler keeps the function's frame in its own
        };

        /// @brief the first byte of version 4
        struct header_t {
            static constexpr std::uint32_t k_of_handler{ 0x01 };
            static constexpr std::uint32_t k_in_segments{ 0x02 };
            static constexpr std::uint32_t k_profiled{ 0x04 };
            static constexpr std::uint32_t k_has_states{ 0x08 };
            static constexpr std::uint32_t k_has_tries{ 0x10 };
            static constexpr std::uint32_t k_synchronous{ 0x20 };
            static constexpr std::uint32_t k_noexcept{ 0x40 };
            static constexpr std::uint32_t k_unused{ 0x80 };
        };

        /// @brief the first byte of a handler of version 4
        struct catch_header_t {
            static constexpr std::uint32_t k_has_how{ 0x01 };
            static constexpr std::uint32_t k_has_type{ 0x02 };
            static constexpr std::uint32_t k_has_object{ 0x04 };
            static constexpr std::uint32_t k_rvas{ 0x08 }; ///< places are not counted from the function
            static constexpr std::uint32_t k_unused{ 0xC0 };

            /// @brief how many places follow where the function may go on
            [[nodiscard]] static constexpr std::size_t places( const std::uint32_t header ) noexcept {
                return ( header >> 4U ) & 3U;
            }
        };

        /// @brief what has to be destroyed in a state, in the low bits of its first number
        enum class e_action : std::uint8_t {
            nothing,
            object,
            pointer,
            frame,
        };

        constexpr unsigned k_action_bits{ 2 };

        constexpr std::uint32_t k_max_number_size{ 4 }; ///< of a packed one, a larger one follows the first byte whole

        /// @brief version 4 packs its numbers: the low bits of the first byte tell how many bytes follow, one 1 for
        ///        each
        [[nodiscard]] std::uint32_t read_packed( c_cursor& in ) {
            const auto first{ in.take< std::uint8_t >( ) };
            const auto more{ static_cast< std::uint32_t >( std::countr_one( first ) ) };

            if ( more >= k_max_number_size )
                return in.take< std::uint32_t >( );

            std::uint32_t out{ first };

            for ( std::uint32_t k{ 1 }; k <= more; ++k )
                out |= std::uint32_t{ in.take< std::uint8_t >( ) } << ( 8 * k );

            return out >> ( more + 1 );
        }

        void append_packed( std::vector< std::uint8_t >& to, const std::uint32_t value ) {
            constexpr std::uint32_t k_bits_per_byte{ 7 };

            for ( std::uint32_t more{ }; more < k_max_number_size; ++more )
                if ( value >> ( k_bits_per_byte * ( more + 1 ) ) == 0 ) {
                    const auto packed{ ( value << ( more + 1 ) ) | ( ( 1U << more ) - 1U ) };

                    for ( std::uint32_t k{ }; k <= more; ++k )
                        to.push_back( static_cast< std::uint8_t >( packed >> ( 8 * k ) ) );

                    return;
                }

            to.push_back( ( 1U << k_max_number_size ) - 1U );

            append( to, value );
        }

        /// @brief the tables of version 3 a compiler wrote into a block. their rvas are offsets in it
        struct block_tables_t {
            std::size_t                     m_field{ }; ///< refers to m_info
            std::size_t                     m_info_at{ };
            function_info_t                 m_info{ };
            object::unwind_t                m_function{ };
            std::vector< object::unwind_t > m_handlers{ }; ///< catch handlers, functions with the same tables

            std::vector< state_entry_t > m_states{ };
            std::vector< place_entry_t > m_places{ };
            std::vector< try_entry_t >   m_tries{ };
        };

        [[nodiscard]] std::optional< block_tables_t > tables_of( const object::block_t& block ) {
            std::optional< block_tables_t > out{ };

            // the function comes before its handlers
            for ( const auto& u : block.m_unwind ) {
                const auto field{ block.handler_data( u ) };

                if ( !field )
                    continue;

                if ( out ) {
                    out->m_handlers.push_back( u );
                    continue;
                }

                const auto at{ read< std::uint32_t >( block.m_bytes, *field ) };
                const auto info{ at ? read< function_info_t >( block.m_bytes, *at ) : std::nullopt };

                if ( !info || ( info->m_magic & k_magic_mask ) != k_with_flags )
                    return std::nullopt;

                auto states{ read_table< state_entry_t >(
                    block.m_bytes, info->m_state_table.value( ), static_cast< std::uint32_t >( info->m_states ) ) };
                auto places{
                    read_table< place_entry_t >( block.m_bytes, info->m_place_table.value( ), info->m_places ) };
                auto tries{ read_table< try_entry_t >( block.m_bytes, info->m_try_table.value( ), info->m_tries ) };

                if ( !states || !places || !tries )
                    return std::nullopt;

                out = block_tables_t{ .m_field    = *field,
                                      .m_info_at  = *at,
                                      .m_info     = *info,
                                      .m_function = u,
                                      .m_states   = *std::move( states ),
                                      .m_places   = *std::move( places ),
                                      .m_tries    = *std::move( tries ) };
            }

            return out;
        }

        /// @brief appends tables of version 4 to a block. every function returns where its table is
        class c_packed_writer {
        public:
            explicit c_packed_writer( object::block_t& block ) : m_block{ block }, m_to{ block.m_bytes } {}

            [[nodiscard]] std::uint32_t end( ) const { return static_cast< std::uint32_t >( m_to.size( ) ); }

            void header( const std::uint32_t bits ) { m_to.push_back( static_cast< std::uint8_t >( bits ) ); }

            /// @brief appends the rva of @p offset in the block
            void refer( const std::uint32_t offset ) {
                m_block.m_rva_references.push_back( { .m_name = { }, .m_at = m_to.size( ) } );

                append( m_to, offset );
            }

            std::uint32_t states( const std::span< const state_entry_t > states ) {
                const auto out{ begin_table( states.size( ) ) };
                const auto first{ end( ) };

                std::vector< std::uint32_t > begins{ };

                for ( const auto& [ next, code ] : states ) {
                    const auto begin{ end( ) };
                    const auto action{ code != c_rva{ } ? e_action::frame : e_action::nothing };

                    // the distance back to the next state, or to before the first one if there is none
                    const auto back{ std::cmp_less( next, begins.size( ) ) && next >= 0
                                         ? begin - begins[ static_cast< std::size_t >( next ) ]
                                         : begin - first + 1U };

                    append_packed( m_to, ( back << k_action_bits ) | std::to_underlying( action ) );

                    if ( action == e_action::frame )
                        refer( code.value( ) );

                    begins.push_back( begin );
                }

                return out;
            }

            std::uint32_t places( const std::span< const place_entry_t > places, c_rva before ) {
                const auto out{ begin_table( places.size( ) ) };

                for ( const auto& [ begin, state ] : places ) {
                    append_packed( m_to, static_cast< std::uint32_t >( begin - before ) );
                    append_packed( m_to, static_cast< std::uint32_t >( state + 1 ) );

                    before = begin;
                }

                return out;
            }

            /// @param catches the handlers of each
            std::uint32_t tries(
                const std::span< const try_entry_t >                  tries,
                const std::span< const std::vector< catch_entry_t > > catches ) {
                std::vector< std::uint32_t > catch_tables{ };

                for ( const auto& handlers : catches )
                    catch_tables.push_back( handler_table( handlers ) );

                const auto out{ begin_table( tries.size( ) ) };

                for ( const auto& [ t, table ] : std::views::zip( tries, catch_tables ) ) {
                    for ( const auto state : { t.m_low, t.m_high, t.m_last } )
                        append_packed( m_to, static_cast< std::uint32_t >( state ) );

                    refer( table );
                }

                return out;
            }

        private:
            std::uint32_t begin_table( const std::size_t count ) {
                const auto out{ end( ) };

                append_packed( m_to, static_cast< std::uint32_t >( count ) );

                return out;
            }

            std::uint32_t handler_table( const std::span< const catch_entry_t > handlers ) {
                const auto out{ begin_table( handlers.size( ) ) };

                for ( const auto& c : handlers ) {
                    header(
                        ( c.m_how != 0 ? catch_header_t::k_has_how : 0U )
                        | ( c.m_type != c_rva{ } ? catch_header_t::k_has_type : 0U )
                        | ( c.m_object != 0 ? catch_header_t::k_has_object : 0U ) );

                    if ( c.m_how != 0 )
                        append_packed( m_to, c.m_how );

                    // the type is not in the block, it is an rva of the image already
                    if ( c.m_type != c_rva{ } )
                        append( m_to, c.m_type );

                    if ( c.m_object != 0 )
                        append_packed( m_to, c.m_object );

                    refer( c.m_code.value( ) );
                }

                return out;
            }

            object::block_t&             m_block;
            std::vector< std::uint8_t >& m_to;
        };

    } // namespace

    std::optional< c_cxx_function > c_cxx_function::read( const c_image& image, const handler_t& handler ) {
        const auto at{ image.read< c_rva >( handler.m_data ) };

        return at && image.section_at( *at ) != nullptr ? read_any( image, *at, handler.m_function ) : std::nullopt;
    }

    std::optional< c_cxx_function > c_cxx_function::read_table( const c_image& image, const try_t& tried ) {
        return read_any( image, tried.m_table, { tried.m_function, tried.m_function } );
    }

    std::optional< c_cxx_function > c_cxx_function::read_any(
        const c_image& image, const c_rva at, const function_t& function ) {
        auto out{ read_third( image, at ) };

        if ( !out )
            out = read_fourth( image, at, function );

        return out && out->is_sound( image ) ? out : std::nullopt;
    }

    std::optional< c_cxx_function > c_cxx_function::read_third( const c_image& image, const c_rva at ) {
        const auto info{ image.read< function_info_t >( at ) };

        if ( !info )
            return std::nullopt;

        const auto magic{ info->m_magic & k_magic_mask };
        const auto state_count{ static_cast< std::uint32_t >( info->m_states ) };

        if ( magic < k_plain
             || magic > k_with_flags
             || std::max( { state_count, info->m_places, info->m_tries } ) > k_max_entries )
            return std::nullopt;

        const auto states{ image.read_table< state_entry_t >( info->m_state_table, state_count ) };
        const auto places{ image.read_table< place_entry_t >( info->m_place_table, info->m_places ) };
        const auto tries{ image.read_table< try_entry_t >( info->m_try_table, info->m_tries ) };

        if ( !states || !places || !tries )
            return std::nullopt;

        c_cxx_function out{ };

        for ( const auto& s : *states )
            out.m_states.push_back( { .m_next = s.m_next, .m_destructor = { .m_code = s.m_code } } );

        for ( const auto& p : *places )
            out.m_places.push_back( { .m_begin = p.m_begin, .m_state = p.m_state } );

        for ( const auto& t : *tries ) {
            const auto catches{ t.m_catches <= k_max_entries
                                    ? image.read_table< catch_entry_t >( t.m_catch_table, t.m_catches )
                                    : std::nullopt };

            if ( !catches )
                return std::nullopt;

            auto& block{ out.m_tries.emplace_back( t.m_low, t.m_high, t.m_last ) };

            for ( const auto& c : *catches )
                block.m_catches.push_back(
                    { .m_code = c.m_code, .m_type = c.m_type, .m_how = c.m_how, .m_object = c.m_object } );
        }

        const auto flags{ magic >= k_with_flags ? info->m_flags : 0 };

        out.m_table        = at;
        out.m_version      = e_version::third;
        out.m_noexcept     = ( flags & k_noexcept ) != 0;
        out.m_asynchronous = ( flags & k_synchronous ) == 0;
        out.m_supported    = magic < k_with_specification || info->m_specification == c_rva{ };

        return out;
    }

    std::optional< c_cxx_function > c_cxx_function::read_fourth(
        const c_image& image, const c_rva at, const function_t& function ) {
        c_cursor   in{ image.mapped( ), at.value( ) };
        const auto header{ in.take< std::uint8_t >( ) };
        const auto has{ [ header ]( const std::uint32_t bit ) { return ( header & bit ) != 0; } };

        // a function that neither destroys anything nor is noexcept needs no such handler
        if ( has( header_t::k_unused ) || !has( header_t::k_has_states | header_t::k_noexcept ) )
            return std::nullopt;

        if ( has( header_t::k_profiled ) )
            std::ignore = read_packed( in );

        const auto states{ has( header_t::k_has_states ) ? in.take< c_rva >( ) : c_rva{ } };
        const auto tries{ has( header_t::k_has_tries ) ? in.take< c_rva >( ) : c_rva{ } };
        auto       places{ in.take< c_rva >( ) };

        // a function in several parts has a table for each
        if ( has( header_t::k_in_segments ) ) {
            c_cursor segments{ image.mapped( ), places.value( ) };

            places = c_rva{ };

            for ( auto left{ read_packed( segments ) }; left != 0 && !segments.failed( ); --left ) {
                const auto begin{ segments.take< c_rva >( ) };
                const auto table{ segments.take< c_rva >( ) };

                if ( begin == function.m_begin )
                    places = table;
            }
        }

        c_cxx_function out{ };

        out.m_table             = at;
        out.m_function          = function.m_begin;
        out.m_version           = e_version::fourth;
        out.m_noexcept          = has( header_t::k_noexcept );
        out.m_asynchronous      = !has( header_t::k_synchronous );
        out.m_describes_handler = has( header_t::k_of_handler );
        out.m_supported         = true;

        // read_table knows no code range, and nobody asks it for places
        if ( function.m_begin == function.m_end )
            places = c_rva{ };

        if ( in.failed( )
             || ( states != c_rva{ } && !out.read_packed_states( image, states ) )
             || ( tries != c_rva{ } && !out.read_packed_tries( image, tries ) )
             || ( places != c_rva{ } && !out.read_packed_places( image, places, function ) ) )
            return std::nullopt;

        return out;
    }

    bool c_cxx_function::read_packed_states( const c_image& image, const c_rva at ) {
        c_cursor   in{ image.mapped( ), at.value( ) };
        const auto count{ read_packed( in ) };

        if ( count == 0 || count > k_max_entries )
            return false;

        std::map< std::uint64_t, std::int32_t > known{ }; ///< states by the offset of their entry
        const auto                              first{ in.at( ) };

        for ( std::uint32_t k{ }; k < count && !in.failed( ); ++k ) {
            const auto begin{ in.at( ) - first };
            const auto what{ read_packed( in ) };
            const auto back{ what >> k_action_bits };
            const auto action{ static_cast< e_action >( what & ( ( 1U << k_action_bits ) - 1U ) ) };

            state_t s{ .m_next = k_nothing };

            // further back than the first entry means that there is no next state
            if ( back <= begin ) {
                const auto next{ known.find( begin - back ) };

                if ( next == known.end( ) )
                    return false;

                s.m_next = next->second;
            }

            if ( action != e_action::nothing )
                s.m_destructor.m_code = in.take< c_rva >( );

            if ( action == e_action::object || action == e_action::pointer ) {
                s.m_destructor.m_given  = action == e_action::object ? destructor_t::e_given::object
                                                                     : destructor_t::e_given::pointer;
                s.m_destructor.m_offset = read_packed( in );
            }

            known.emplace( begin, static_cast< std::int32_t >( k ) );
            m_states.push_back( s );
        }

        return !in.failed( );
    }

    bool c_cxx_function::read_packed_tries( const c_image& image, const c_rva at ) {
        c_cursor   in{ image.mapped( ), at.value( ) };
        const auto count{ read_packed( in ) };

        if ( count > k_max_entries )
            return false;

        const auto state{ [ &in ] { return static_cast< std::int32_t >( read_packed( in ) ); } };

        for ( std::uint32_t k{ }; k < count && !in.failed( ); ++k ) {
            auto& block{ m_tries.emplace_back( ) };

            block.m_low  = state( );
            block.m_high = state( );
            block.m_last = state( );

            if ( !read_packed_catches( image, in.take< c_rva >( ), block.m_catches ) )
                return false;
        }

        return !in.failed( );
    }

    bool c_cxx_function::read_packed_catches(
        const c_image& image, const c_rva at, std::vector< catch_t >& out ) const {
        c_cursor   in{ image.mapped( ), at.value( ) };
        const auto count{ read_packed( in ) };

        if ( count > k_max_entries )
            return false;

        for ( std::uint32_t k{ }; k < count && !in.failed( ); ++k ) {
            const auto header{ in.take< std::uint8_t >( ) };
            const auto has{ [ header ]( const std::uint32_t bit ) { return ( header & bit ) != 0; } };
            const auto places{ catch_header_t::places( header ) };

            auto& made{ out.emplace_back( ) };

            if ( has( catch_header_t::k_unused ) || places > made.m_places.size( ) )
                return false;

            if ( has( catch_header_t::k_has_how ) )
                made.m_how = read_packed( in );

            if ( has( catch_header_t::k_has_type ) )
                made.m_type = in.take< c_rva >( );

            if ( has( catch_header_t::k_has_object ) )
                made.m_object = read_packed( in );

            made.m_code = in.take< c_rva >( );

            for ( auto& place : made.m_places | std::views::take( places ) )
                place = has( catch_header_t::k_rvas ) ? in.take< c_rva >( ) : m_function + read_packed( in );
        }

        return !in.failed( );
    }

    bool c_cxx_function::read_packed_places( const c_image& image, const c_rva at, const function_t& function ) {
        c_cursor   in{ image.mapped( ), at.value( ) };
        const auto count{ read_packed( in ) };
        auto       place{ function.m_begin };

        if ( count > k_max_entries )
            return false;

        for ( std::uint32_t k{ }; k < count && !in.failed( ); ++k ) {
            place += read_packed( in );

            const auto state{ static_cast< std::int32_t >( read_packed( in ) ) - 1 }; // stored plus one

            // a protector that makes the function shorter leaves the places of the rest in the table
            if ( place <= function.m_end )
                m_places.push_back( { .m_begin = place, .m_state = state } );
        }

        return !in.failed( ) && ( count == 0 || !m_places.empty( ) );
    }

    bool c_cxx_function::is_sound( const c_image& image ) const {
        const auto states{ static_cast< std::int32_t >( m_states.size( ) ) };

        for ( std::int32_t k{ }; k < states; ++k ) {
            const auto& s{ m_states[ static_cast< std::size_t >( k ) ] };

            // outer states have lower numbers, so every way through them comes to an end
            if ( s.m_next < k_nothing
                 || s.m_next >= k
                 || ( s.m_destructor.m_code != c_rva{ } && !image.is_code( s.m_destructor.m_code ) ) )
                return false;
        }

        const auto is_known{ [ states ]( const place_t& p ) { return p.m_state >= k_nothing && p.m_state < states; } };

        return std::ranges::is_sorted( m_places, { }, &place_t::m_begin )
            && std::ranges::all_of( m_places, is_known )
            && has_sound_tries( image );
    }

    bool c_cxx_function::has_sound_tries( const c_image& image ) const {
        const auto states{ static_cast< std::int32_t >( m_states.size( ) ) };

        const auto is_place{ [ &image ]( const c_rva at ) { return at == c_rva{ } || image.is_code( at ); } };
        const auto is_sound{ [ & ]( const catch_t& by ) {
            return image.is_code( by.m_code )
                && ( by.m_how & ~k_known_flags ) == 0
                && ( by.m_type == c_rva{ } || image.section_at( by.m_type ) != nullptr )
                && std::ranges::all_of( by.m_places, is_place );
        } };

        return std::ranges::all_of( m_tries, [ & ]( const try_block_t& t ) {
            return t.m_low >= 0
                && t.m_low <= t.m_high
                && t.m_high < t.m_last
                && t.m_last < states
                && std::ranges::all_of( t.m_catches, is_sound );
        } );
    }

    std::int32_t c_cxx_function::state_at( const c_rva at ) const {
        const auto next{ std::ranges::upper_bound( m_places, at, { }, &place_t::m_begin ) };

        return next != m_places.begin( ) ? std::prev( next )->m_state : k_nothing;
    }

    std::size_t c_cxx_function::depth_of( const std::int32_t state ) const {
        return static_cast< std::size_t >( std::ranges::count_if( m_tries, [ state ]( const try_block_t& t ) {
            return state > t.m_high && state <= t.m_last;
        } ) );
    }

    bool c_cxx_function::has_try_code( const function_t& part ) const {
        return std::ranges::any_of( m_places, [ & ]( const place_t& place ) {
            const auto is_tried{
                [ &place ]( const try_block_t& t ) { return place.m_state >= t.m_low && place.m_state <= t.m_high; } };

            return place.m_begin >= part.m_begin
                && place.m_begin < part.m_end
                && depth_of( place.m_state ) == 0
                && std::ranges::any_of( m_tries, is_tried );
        } );
    }

    bool c_cxx_function::has_handler_code( const function_t& part ) const {
        return std::ranges::any_of( m_places, [ & ]( const place_t& place ) {
            return place.m_begin >= part.m_begin && place.m_begin < part.m_end && depth_of( place.m_state ) != 0;
        } );
    }

    std::vector< destructor_t > c_cxx_function::destructors( ) const {
        return m_states
             | std::views::transform( &state_t::m_destructor )
             | std::views::filter( []( const destructor_t& d ) { return d.m_code != c_rva{ }; } )
             | std::ranges::to< std::vector >( );
    }

    std::vector< c_rva > c_cxx_function::handlers( ) const {
        return m_tries
             | std::views::transform( &try_block_t::m_catches )
             | std::views::join
             | std::views::transform( &catch_t::m_code )
             | std::ranges::to< std::vector >( );
    }

    std::vector< c_rva > c_cxx_function::places_in_code( ) const {
        auto out{ handlers( ) };

        out.append_range( destructors( ) | std::views::transform( &destructor_t::m_code ) );
        out.append_range( m_places | std::views::transform( &place_t::m_begin ) );

        return out;
    }

    std::size_t c_cxx_function::depth_at( const c_rva at ) const {
        return depth_of( state_at( at ) );
    }

    std::vector< unwinding_t > c_cxx_function::steps_from( std::int32_t state ) const {
        std::vector< unwinding_t > out{ };

        while ( state != k_nothing ) {
            const auto& [ next, destructor ]{ m_states[ static_cast< std::size_t >( state ) ] };
            const auto depth{ depth_of( state ) };

            if ( destructor.m_code != c_rva{ } )
                out.push_back( { .m_destructor = destructor, .m_depth = depth } );

            for ( std::uint32_t k{ }; k < m_tries.size( ); ++k )
                if ( m_tries[ k ].m_low == state )
                    out.push_back(
                        { .m_try     = { m_table, m_function, k },
                          .m_catches = m_tries[ k ].m_catches,
                          .m_depth   = depth } );

            state = next;
        }

        return out;
    }

    std::vector< unwinding_t > c_cxx_function::steps_after( const c_rva at ) const {
        return steps_from( state_at( at ) );
    }

    std::vector< unwinding_t > c_cxx_function::steps_out_of( const std::uint32_t index ) const {
        return index < m_tries.size( )
                 ? steps_from( m_states[ static_cast< std::size_t >( m_tries[ index ].m_low ) ].m_next )
                 : std::vector< unwinding_t >{ };
    }

    bool make_noexcept( object::block_t& block ) {
        const auto tables{ tables_of( block ) };

        return tables
            && write(
                   block.m_bytes, tables->m_info_at + offsetof( function_info_t, m_flags ),
                   tables->m_info.m_flags | k_noexcept );
    }

    bool fill_in_catches( object::block_t& block, const std::span< const catch_t > catches ) {
        const auto tables{ tables_of( block ) };

        if ( !tables )
            return false;

        for ( const auto& t : tables->m_tries )
            for ( std::uint32_t k{ }; k < t.m_catches; ++k ) {
                const auto at{ ( t.m_catch_table + k * sizeof( catch_entry_t ) ).value( ) };
                auto       entry{ read< catch_entry_t >( block.m_bytes, at ) };

                if ( !entry || entry->m_how >= catches.size( ) )
                    return false;

                const auto& by{ catches[ entry->m_how ] };

                entry->m_how    = by.m_how;
                entry->m_type   = by.m_type;
                entry->m_object = by.m_object != 0 ? entry->m_object + by.m_object : 0;

                std::ignore = write( block.m_bytes, at, *entry );
            }

        return true;
    }

    bool convert_to_fourth_version( object::block_t& block ) {
        auto tables{ tables_of( block ) };

        if ( !tables )
            return false;

        auto& [ field, info_at, info, function, handlers, states, places, tries ]{ *tables };

        // version 4 describes every catch handler with a table of its own. one that lets everything out needs none, and
        // no other is supported
        const auto of_handlers{ std::ranges::subrange(
            std::ranges::lower_bound( places, c_rva{ function.m_end }, { }, &place_entry_t::m_begin ),
            places.end( ) ) };

        if ( std::ranges::any_of( of_handlers, [ &tries ]( const place_entry_t& p ) {
                 return p.m_state >= 0 && !std::ranges::contains( tries, p.m_state - 1, &try_entry_t::m_high );
             } ) )
            return false;

        std::vector< std::vector< catch_entry_t > > catches{ };

        for ( const auto& t : tries ) {
            auto table{ read_table< catch_entry_t >( block.m_bytes, t.m_catch_table.value( ), t.m_catches ) };

            if ( !table )
                return false;

            catches.push_back( *std::move( table ) );
        }

        places.erase( of_handlers.begin( ), of_handlers.end( ) );

        for ( const auto& u : handlers )
            block.m_bytes[ u.m_data ] &= static_cast< std::uint8_t >( ~k_has_handler );

        c_packed_writer to{ block };

        const auto state_table{ to.states( states ) };
        const auto place_table{ to.places( places, c_rva{ function.m_begin } ) };
        const auto try_table{ tries.empty( ) ? 0U : to.tries( tries, catches ) };
        const auto header{ to.end( ) };

        to.header(
            header_t::k_has_states
            | ( !tries.empty( ) ? header_t::k_has_tries : 0U )
            | ( ( info.m_flags & k_synchronous ) != 0 ? header_t::k_synchronous : 0U )
            | ( ( info.m_flags & k_noexcept ) != 0 ? header_t::k_noexcept : 0U ) );
        to.refer( state_table );

        if ( !tries.empty( ) )
            to.refer( try_table );

        to.refer( place_table );

        return write( block.m_bytes, field, header );
    }

} // namespace devmp::binary::pe
