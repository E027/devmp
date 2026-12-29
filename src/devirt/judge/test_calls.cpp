#include "test_calls.hpp"

#include <algorithm>
#include <format>
#include <random>
#include <ranges>
#include <string_view>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/call_spec.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        constexpr std::array< std::uint64_t, 18 > k_edges{ 0,           1,          2,           3,
                                                           0x7F,        0x80,       0xFF,        0x7FFF,
                                                           0x8000,      0xFFFF,     0x7FFF'FFFF, 0x8000'0000,
                                                           0xFFFF'FFFF, 1ULL << 32, 1ULL << 63,  ~0ULL >> 1,
                                                           ~0ULL - 1,   ~0ULL };

        /// @brief the register arguments of made-up input @p i: first edge cases, then numbers of every size
        [[nodiscard]] arch::register_arguments_t< std::uint64_t > judged_registers(
            std::mt19937_64& random, const std::size_t i ) {
            arch::register_arguments_t< std::uint64_t > out{ };

            for ( std::size_t a{ }; a < out.size( ); ++a ) {
                const auto x{ random( ) };

                switch ( i < 60 ? 6 : x % 6 ) {
                    case 0:  out[ a ] = k_edges[ ( x >> 8 ) % k_edges.size( ) ]; break;
                    case 1:  out[ a ] = ( x >> 8 ) % 16; break;
                    case 2:  out[ a ] = ( x >> 8 ) & 0xFF; break;
                    case 3:  out[ a ] = ( x >> 8 ) % 1500; break;
                    case 4:  out[ a ] = x >> 32; break;
                    case 5:  out[ a ] = x ^ ( x << 7 ); break;
                    default: out[ a ] = k_edges[ ( i * ( a + 1 ) + a * 3 ) % k_edges.size( ) ];
                }
            }

            return out;
        }

        /// @brief fills the buffer of made-up input @p i: left as it is, with random bytes, or with a string
        void fill_page( std::vector< std::uint8_t >& page, std::mt19937_64& random, const std::size_t i ) {
            if ( i % 3 == 0 )
                return;

            const auto end{ 0x400 + random( ) % 0x600 };

            for ( std::size_t b{ }; b < page.size( ); ++b ) {
                const auto ends{ b + 1 == page.size( ) || ( i % 3 == 2 && b == end ) };

                if ( ends )
                    page[ b ] = 0;
                else
                    page[ b ] = static_cast< std::uint8_t >( i % 3 == 1 ? random( ) : 1 + random( ) % 255 );
            }
        }

        /// @brief the variables of made-up input @p i: their initial values in every fourth input, otherwise numbers of
        ///        every size
        [[nodiscard]] std::vector< std::uint64_t > judged_variables(
            const emulation::c_program&                    image,
            const std::span< const model::memory_input_t > globals,
            std::mt19937_64&                               random,
            const std::size_t                              i ) {
            std::vector< std::uint64_t > out{ };

            for ( const auto& g : globals ) {
                const auto x{ random( ) };
                auto       value{ x ^ ( x << 7 ) };

                switch ( i % 4 == 0 ? 4 : ( x >> 32 ) % 4 ) {
                    case 0:  value = k_edges[ x % k_edges.size( ) ]; break;
                    case 1:  value = x % 256; break;
                    case 4:  value = image.read_number( g.m_address, g.m_size ).value_or( 0 ); break;
                    default: break;
                }

                out.push_back( value & symbolic::width_mask( g.m_size ) );
            }

            return out;
        }

        /// @brief the argument registers that hold numbers, not pointers
        [[nodiscard]] std::vector< std::size_t > numbers_of( const function::analysis_t& e ) {
            return std::views::iota( 0UZ, arch::c_calling_convention::k_registers )
                 | std::views::filter( [ & ]( const std::size_t a ) {
                       return std::ranges::none_of( e.m_objects, [ a ]( const auto& o ) {
                           return o.is_argument( a );
                       } );
                   } )
                 | std::ranges::to< std::vector >( );
        }

        /// the most calls each of add_neighbours and add_crossed adds
        constexpr std::size_t k_max_added{ 256 };

        /// @brief adds copies of the traced calls with one number changed by one, to test both sides of a comparison
        void add_neighbours(
            const std::span< const function::input_t >     traced,
            const std::span< const std::size_t >           numbers,
            const std::span< const model::memory_input_t > globals,
            std::vector< function::input_t >&              inputs ) {
            const auto most{ inputs.size( ) + k_max_added };

            for ( const auto& in : traced )
                for ( const auto by : { std::uint64_t{ 1 }, ~0ULL } ) {
                    if ( inputs.size( ) >= most )
                        return;

                    for ( const auto a : numbers )
                        inputs.emplace_back( in ).m_arguments[ a ] += by;

                    for ( const auto& [ g, cell ] : std::views::zip( std::views::iota( 0UZ ), globals ) )
                        if ( g < in.m_globals.size( ) ) {
                            auto& value{ inputs.emplace_back( in ).m_globals[ g ] };

                            value = ( value + by ) & symbolic::width_mask( cell.m_size );
                        }
                }
        }

        /// @brief adds copies of @p one, each with one thing taken from @p other. numbers that are equal in both are
        ///        changed by one
        void add_crossed(
            const function::input_t&             one,
            const function::input_t&             other,
            const std::span< const std::size_t > numbers,
            std::vector< function::input_t >&    inputs ) {
            auto base{ one };

            for ( const auto a : numbers )
                if ( one.m_arguments[ a ] == other.m_arguments[ a ] )
                    ++base.m_arguments[ a ];

            for ( const auto a : numbers )
                if ( one.m_arguments[ a ] != other.m_arguments[ a ] )
                    inputs.emplace_back( base ).m_arguments[ a ] = other.m_arguments[ a ];

            for ( std::size_t g{ }; g < one.m_globals.size( ); ++g )
                if ( one.m_globals[ g ] != other.m_globals[ g ] )
                    inputs.emplace_back( base ).m_globals[ g ] = other.m_globals[ g ];

            if ( one.m_page != other.m_page )
                inputs.emplace_back( base ).m_page = other.m_page;
        }

        /// @brief the same for pairs of traced calls
        /// @note a merged model has paths that no single trace took. if such a path uses a wrong value, it only shows
        ///       when that value differs from the traces
        void add_crossed(
            const std::span< const function::input_t > traced,
            const std::span< const std::size_t >       numbers,
            std::vector< function::input_t >&          inputs ) {
            const auto most{ inputs.size( ) + k_max_added };

            for ( std::size_t apart{ 1 }; apart < traced.size( ); ++apart )
                for ( std::size_t i{ }; i < traced.size( ); ++i ) {
                    if ( inputs.size( ) >= most )
                        return;

                    add_crossed( traced[ i ], traced[ ( i + apart ) % traced.size( ) ], numbers, inputs );
                }
        }

        /// @brief adds copies of traced calls, and of a few made-up ones, in which one pointer is unusual: null,
        ///        invalid, into the first object, to a variable, or to a moved object. no trace has shown what the
        ///        function does then
        void add_unusual_pointers( const function::analysis_t& e, std::vector< function::input_t >& inputs ) {
            constexpr std::array k_places{ function::e_points::null,  function::e_points::nowhere,
                                           function::e_points::first, function::e_points::beside,
                                           function::e_points::moved, function::e_points::variable };
            const auto           objects{ e.m_objects.size( ) };
            const auto           variables{ function::globals_of( e ).size( ) };
            const auto           first{ function::first_pointer( e ) };
            const auto           own{ std::min( std::max( 24 / objects, 4UZ ), inputs.size( ) ) };

            const auto varied{
                std::views::iota( 0UZ, inputs.size( ) )
                | std::views::filter( [ own ]( const std::size_t i ) { return i < own || i >= k_own_inputs; } )
                | std::views::take( std::max( 64 / objects, 8UZ ) )
                | std::ranges::to< std::vector >( ) };

            for ( std::size_t k{ first }; k < objects; ++k )
                for ( const auto points : k_places ) {
                    const auto into_first{ points == function::e_points::first
                                           || points == function::e_points::beside };

                    if ( !e.m_objects[ k ].m_used
                         || ( k == first && into_first )
                         || ( points == function::e_points::variable && variables == 0 ) )
                        continue;

                    for ( const auto i : varied ) {
                        auto in{ inputs[ i ] };

                        in.m_points.resize( objects );
                        in.m_points[ k ] = points;
                        in.m_variable    = variables != 0 ? i % variables : 0;
                        inputs.push_back( std::move( in ) );
                    }
                }
        }

    } // namespace

    function::data_t changed_variables( const emulation::c_program& image, const c_emulator& emulator ) {
        auto out{ emulator.changed_data( ) };

        std::erase_if( out, [ & ]( const auto& byte ) {
            const auto* const s{ image.section_of( byte.first ) };
            return s != nullptr && !vmprotect::holds_variables( image, *s );
        } );

        return out;
    }

    arch::c_register_set kept_by( const std::span< const known_call_t > calls ) {
        auto out{ arch::k_win64.volatiles( ) };

        for ( const auto& c : calls )
            out &= c.m_kept;

        return out;
    }

    std::vector< function::input_t > judged_inputs(
        const emulation::c_program&                    image,
        const binary::c_rva                            rva,
        const function::analysis_t&                    e,
        const std::span< const model::memory_input_t > globals ) {
        const auto      points{ std::ranges::contains( e.m_objects, true, &function::object_t::m_used ) };
        std::mt19937_64 random{ 0xDE51ULL ^ rva.value( ) };
        std::mt19937_64 of_globals{ 0x610BULL ^ rva.value( ) };
        std::vector< function::input_t > inputs{ };

        for ( std::size_t i{ }; i < k_own_inputs; ++i ) {
            const auto registers{ judged_registers( random, i ) };
            auto       page{ e.m_scratch };

            if ( points )
                fill_page( page, random, i );

            const auto junk{ ( std::uint64_t{ rva.value( ) } << 32U ) + i + 1 };

            function::input_t in{ function::arguments_of( registers, junk ), std::move( page ),
                                  judged_variables( image, globals, of_globals, i ), junk };

            in.m_page = function::call_with( e, in ).m_page; // the filling has overwritten the pointers in it
            inputs.push_back( std::move( in ) );
        }

        const auto traced{ function::traced_inputs( e ) };
        const auto numbers{ numbers_of( e ) };

        inputs.append_range( traced );

        add_neighbours( traced, numbers, globals, inputs );
        add_crossed( traced, numbers, inputs );

        // the alignments of a page, a heap block, a local variable and the middle of a string
        constexpr std::array< std::size_t, 4 > k_shifts{ 0, 0x10, 0x28, 0x3 };

        for ( std::size_t i{ }; i < inputs.size( ); ++i )
            inputs[ i ].m_shift = k_shifts[ i % k_shifts.size( ) ];

        if ( points )
            add_unusual_pointers( e, inputs );

        return inputs;
    }

    std::string describe_pointers(
        const std::span< const function::object_t > objects, const std::span< const function::e_points > points ) {
        constexpr std::array< std::string_view, 7 > k_names{ "",
                                                             "null",
                                                             "nowhere",
                                                             "where the first one points",
                                                             "just past where the first one points",
                                                             "moved",
                                                             "at a variable the function uses" };
        std::string                                 out{ };

        for ( const auto& [ o, at ] : std::views::zip( objects, points ) )
            if ( at != function::e_points::page )
                out += std::format(
                    "{}{} {}", out.empty( ) ? "" : ", ", o.pointer( ), k_names[ static_cast< std::size_t >( at ) ] );

        return out;
    }

} // namespace devmp::devirt::judge
