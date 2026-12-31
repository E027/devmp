#include "call_inputs.hpp"

#include <algorithm>
#include <charconv>
#include <limits>
#include <memory>
#include <ranges>
#include <span>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/fault_frame.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using emulation::c_emulator;
        using model::effect_t;

        using arch::k_word;

        /// @brief describes @p at, which the last of the first @p calls called functions writes. a place in the
        ///        caller's frame is described by the argument that leads there, so that it moves with the frame
        /// @note the nearest argument wins. among equals it is the last call's, and its first one: registers past the
        ///       real arguments may still hold the same number. a stack word written only in part is no pointer, the
        ///       rest of it is what the VM left
        [[nodiscard]] emulation::place_t place_of(
            const symbolic::c_arena& arena,
            const recorded_run_t&    run,
            const std::size_t        calls,
            const binary::c_address  at ) {
            constexpr std::uint64_t k_farthest{ 0x10000 };

            emulation::place_t out{ .m_address = at };

            if ( at + k_farthest < c_emulator::k_entry_rsp || at >= c_emulator::k_stack_end )
                return out;

            auto        nearest{ k_farthest - 1 };
            std::size_t call{ };

            for ( const auto& e : run.m_effects ) {
                if ( e.m_kind != effect_t::e_kind::call )
                    continue;
                if ( call == calls )
                    break;

                for ( auto k{ e.m_arguments.size( ) }; k-- > 0; ) {
                    const auto value{ run.m_calls[ call ].m_arguments[ k ] };
                    const auto far{ binary::c_address{ value } > at ? value - at.value( ) : at.value( ) - value };

                    if ( arena.at( e.m_arguments[ k ] ).m_width == k_word && far <= nearest ) {
                        nearest = far;

                        out.m_given = { call, k, value };
                    }
                }

                ++call;
            }

            return out;
        }

        /// @brief the answer to call @p call in @p given. missing answers up to it are filled in from @p run
        [[nodiscard]] emulation::answer_t& answer_of(
            const recorded_run_t& run, const std::size_t call, scenario_t& given ) {
            while ( given.m_answers.size( ) <= call ) {
                const auto& was{ run.m_calls[ given.m_answers.size( ) ] };

                given.m_answers.push_back(
                    { .m_rax = was.m_rax, .m_second = was.m_second.value_or( 0 ), .m_xmm0 = was.m_xmm0 } );
            }

            return given.m_answers[ call ];
        }

        /// @brief whether @p e reads the return address of @p call, which no function overwrites and still returns
        [[nodiscard]] bool reads_return_address( const emulation::outside_call_t& call, const effect_t& e ) noexcept {
            return e.m_at < call.m_rsp + k_word && call.m_rsp < e.m_at + e.m_size;
        }

        /// @brief @p given with @p value where load @p e of @p run, after @p calls calls, reads
        void place_in_memory(
            const symbolic::c_arena& arena,
            const recorded_run_t&    run,
            const effect_t&          e,
            const std::size_t        calls,
            const std::uint64_t      value,
            scenario_t&              given ) {
            if ( calls != 0 && reads_return_address( run.m_calls[ calls - 1 ], e ) )
                return;

            std::vector< std::uint8_t > bytes( e.m_size );

            for ( std::size_t i{ }; i < bytes.size( ); ++i )
                bytes[ i ] = static_cast< std::uint8_t >( value >> ( 8U * i ) );

            if ( calls != 0 )
                answer_of( run, calls - 1, given )
                    .m_writes.push_back( { place_of( arena, run, calls, e.m_at ), std::move( bytes ) } );
            else if ( c_emulator::in_scratch( e.m_at ) )
                std::ranges::copy(
                    bytes,
                    given.m_scratch.begin( ) + static_cast< std::ptrdiff_t >( c_emulator::scratch_offset( e.m_at ) ) );
            else
                for ( std::size_t i{ }; i < bytes.size( ); ++i )
                    given.m_variables[ e.m_at + i ] = bytes[ i ];
        }

        /// @brief the addresses of an image that is further on than it was
        class c_moved_addresses {
        public:
            c_moved_addresses( const emulation::c_program& image, const std::uint64_t distance )
                : m_image{ image },
                  m_distance{ distance } {}

            /// @brief @p value there, where it is such an address; else as it is
            [[nodiscard]] std::uint64_t of( const std::uint64_t value ) const {
                return m_image.rva_of( binary::c_address{ value } ) ? value + m_distance : value;
            }

            [[nodiscard]] binary::c_address of( const binary::c_address at ) const {
                return binary::c_address{ of( at.value( ) ) };
            }

            /// @brief the same for each word of @p bytes, the first of which is at @p at
            void change( const std::span< std::uint8_t > bytes, const binary::c_address at ) const {
                for ( auto word{ ( at + ( k_word - 1 ) ).align_down( k_word ) - at }; word < bytes.size( );
                      word += k_word )
                    if ( const auto value{ binary::read_number( bytes, word, k_word ) } )
                        std::ignore = binary::write_number( bytes, word, of( *value ), k_word );
            }

            [[nodiscard]] std::map< binary::c_address, std::uint8_t > of(
                const std::map< binary::c_address, std::uint8_t >& variables ) const {
                std::map< binary::c_address, std::uint8_t > out{ };

                for ( auto next{ variables.begin( ) }; next != variables.end( ); ) {
                    const auto                  begin{ next->first };
                    std::vector< std::uint8_t > bytes{ };

                    for ( ; next != variables.end( ) && next->first == begin + bytes.size( ); ++next )
                        bytes.push_back( next->second );

                    change( bytes, begin );

                    for ( std::size_t i{ }; i < bytes.size( ); ++i )
                        out.emplace_hint( out.end( ), of( begin + i ), bytes[ i ] );
                }

                return out;
            }

            [[nodiscard]] emulation::answer_t of( emulation::answer_t answer ) const {
                answer.m_rax    = of( answer.m_rax );
                answer.m_second = of( answer.m_second );

                for ( auto& half : answer.m_xmm0 )
                    half = of( half );

                for ( auto& [ place, bytes ] : answer.m_writes ) {
                    change( bytes, place.m_address );

                    place.m_address = of( place.m_address );

                    if ( auto& given{ place.m_given } )
                        given->m_was = of( given->m_was );
                }

                return answer;
            }

        private:
            const emulation::c_program& m_image;
            const std::uint64_t         m_distance;
        };

    } // namespace

    std::optional< std::size_t > number_after( const std::string_view name, const std::string_view prefix ) {
        if ( !name.starts_with( prefix ) )
            return std::nullopt;

        std::size_t out{ };
        const auto  digits{ name.substr( prefix.size( ) ) };
        const auto  read{ std::from_chars( digits.data( ), digits.data( ) + digits.size( ), out ) };

        return read.ec == std::errc{ } ? std::optional{ out } : std::nullopt;
    }

    std::optional< std::size_t > argument_of( const std::string_view name ) {
        if ( const auto in_register{ arch::k_win64.argument_in( name ) } )
            return in_register;

        const auto n{ number_after( name, "arg_" ) };

        return n && *n > 0 ? std::optional{ *n - 1 } : std::nullopt;
    }

    std::optional< std::size_t > xmm_argument_of( const std::string_view name ) {
        for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
            if ( name == model::xmm_name( k, 0 ) )
                return k;

        return std::nullopt;
    }

    std::optional< answer_half_t > answer_of_xmm0( const std::string_view name ) {
        for ( std::size_t half{ }; half < model::k_answers_in_xmm0.size( ); ++half )
            if ( const auto call{ number_after( name, model::k_answers_in_xmm0[ half ] ) } )
                return answer_half_t{ .m_call = *call, .m_half = half };

        return std::nullopt;
    }

    std::optional< std::uint8_t > width_of_input( const std::string_view name ) {
        if ( argument_of( name )
             || number_after( name, "call" )
             || model::call_of_second( name )
             || answer_of_xmm0( name )
             || xmm_argument_of( name ) )
            return k_word;

        if ( const auto cut{ name.find( '_' ) };
             ( name.starts_with( 'm' ) || model::state_part( name ) ) && cut != std::string_view::npos )
            return static_cast< std::uint8_t >( number_after( name.substr( cut ), "_" ).value_or( k_word ) );

        return std::nullopt;
    }

    bool is_constant(
        const emulation::c_program& image, const binary::c_address at, const std::uint8_t size ) noexcept {
        const auto rva{ image.rva_of( at ) };

        const auto* const s{ rva ? image.section_at( *rva ) : nullptr };

        return s != nullptr && s->constant( ) && s->contains( *rva, size );
    }

    bool is_lent_code( const std::uint64_t pointer ) {
        return emulation::is_lent_function( binary::c_address{ pointer } );
    }

    void place(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const std::string&          name,
        const std::uint64_t         value,
        scenario_t&                 given ) {
        if ( const auto k{ argument_of( name ) } ) {
            given.m_arguments[ *k ] = value;
            return;
        }

        if ( const auto k{ xmm_argument_of( name ) } ) {
            given.m_xmms[ *k ] = value;
            return;
        }

        if ( const auto k{ number_after( name, "call" ) } ) {
            answer_of( run, *k, given ).m_rax = value;
            return;
        }

        if ( const auto k{ model::call_of_second( name ) } ) {
            answer_of( run, *k, given ).m_second = value;
            return;
        }

        if ( const auto half{ answer_of_xmm0( name ) } ) {
            answer_of( run, half->m_call, given ).m_xmm0[ half->m_half ] = value;
            return;
        }

        std::size_t calls{ };

        for ( const auto& e : run.m_effects ) {
            if ( e.m_kind == effect_t::e_kind::call )
                ++calls;

            if ( e.m_kind != effect_t::e_kind::load || arena.at( e.m_value ).m_symbol != name )
                continue;

            if ( !e.m_of_thread
                 && !is_constant( image, e.m_at, e.m_size )
                 && !image.finds_thread_variables( e.m_at, e.m_size ) )
                place_in_memory( arena, run, e, calls, value, given );

            return;
        }
    }

    void fix_frame_reads(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        recorded_run_t&             run,
        const e_kept_words          kept ) {
        constexpr auto k_to_the_end{ std::numeric_limits< std::size_t >::max( ) };

        auto given{ run.m_given };

        /// each byte, and how many calls it is there for
        std::unordered_map< binary::c_address, std::size_t > written{ };
        std::size_t                                          calls{ };

        const auto is_there{ [ & ]( const binary::c_address byte ) {
            const auto known{ written.find( byte ) };

            return known != written.end( ) && calls <= known->second;
        } };
        const auto is_kept{ [ kept ]( const effect_t& e, const unsigned byte ) {
            return kept == e_kept_words::all
                || ( e.m_value != symbolic::k_none && ( e.m_left_over >> ( 8U * byte ) & 0xFFU ) == 0 );
        } };

        for ( const auto& e : run.m_effects )
            if ( e.m_kind == effect_t::e_kind::call ) {
                ++calls;
            }
            else if ( !e.m_in_frame ) {
                continue;
            }
            else if ( e.m_kind == effect_t::e_kind::store ) {
                for ( unsigned i{ }; i < e.m_size; ++i )
                    if ( is_kept( e, i ) )
                        written.insert_or_assign( e.m_at + i, e.m_lasts_until.value_or( k_to_the_end ) );
                    else
                        written.erase( e.m_at + i );
            }
            else if ( e.m_kind == effect_t::e_kind::load
                      && !std::ranges::all_of( binary::bytes_at( e.m_at, e.m_size ), is_there ) ) {
                const auto& name{ arena.at( e.m_value ).m_symbol };

                place( arena, image, run, name, run.m_values.at( name ), given );
            }

        run.m_given = std::move( given );
    }

    scenario_t moved( scenario_t given, const emulation::c_program& image, const std::uint64_t distance ) {
        const c_moved_addresses there{ image, distance };

        for ( auto& value : given.m_arguments )
            value = there.of( value );

        for ( auto& value : given.m_xmms )
            value = there.of( value );

        there.change( given.m_scratch, c_emulator::k_scratch );

        given.m_variables = there.of( given.m_variables );

        for ( auto& answer : given.m_answers )
            answer = there.of( std::move( answer ) );

        if ( given.m_rest )
            given.m_rest = there.of( *given.m_rest );

        for ( const auto& site : std::exchange( given.m_no_return.m_sites, { } ) )
            given.m_no_return.m_sites.insert( { site.m_name, there.of( site.m_returns_to ) } );

        for ( auto& frame : given.m_taken_frames ) {
            frame.m_at = there.of( frame.m_at );

            for ( auto& [ r, value ] : frame.m_registers )
                value = there.of( value );
        }

        if ( given.m_throws )
            given.m_throws->m_object = there.of( given.m_throws->m_object );

        if ( given.m_fails )
            given.m_fails->m_address = there.of( given.m_fails->m_address );

        for ( auto& at : given.m_pointers | std::views::values )
            at = there.of( at );

        return given;
    }

    scenario_t with_values(
        const symbolic::c_arena&    arena,
        const emulation::c_program& image,
        const recorded_run_t&       run,
        const symbolic::bindings_t& values ) {
        auto out{ run.m_given };

        for ( const auto& [ name, value ] : values )
            if ( const auto was{ run.m_values.find( name ) }; was == run.m_values.end( ) || was->second != value )
                place( arena, image, run, name, value, out );

        return out;
    }

    c_emulator::own_calls_t own_calls_of( vmprotect::c_callees& callees ) {
        const auto faults{ std::make_shared< vmprotect::c_fault_frames >( callees.image( ) ) };

        return { .m_code = callees.code( ),
                 .m_is =
                     [ &callees ]( const binary::c_address at, const emulation::arrival_t& how ) {
                         return callees.is_called( at, how );
                     },
                 .m_arguments    = [ &callees ]( const binary::c_address at ) { return callees.arguments_of( at ); },
                 .m_keeps        = [ &callees ]( const binary::c_address at ) { return callees.kept_over( at ); },
                 .m_gives_second = [ &callees ]( const binary::c_address at ) { return callees.gives_second( at ); },
                 .m_vectors      = [ &callees ]( const binary::c_address at ) { return callees.vectors_of( at ); },
                 .m_unread       = [ &callees ]( const binary::c_address at ) { return callees.unread_by( at ); },
                 .m_xmms_read    = [ &callees ]( const binary::c_address at ) { return callees.xmms_read_by( at ); },
                 .m_passage_of =
                     [ &callees ]( const binary::c_address place, const binary::e_exception what ) {
                         return vmprotect::passage_at( callees.image( ), place, what );
                     },
                 .m_fault_frame_of = [ faults ]( const binary::c_address at ) { return faults->at( at ); } };
    }

    c_emulator::partial_t run_with(
        c_emulator&                    emulator,
        const c_emulator::own_calls_t& own,
        const binary::c_rva            rva,
        const scenario_t&              given,
        const std::uint64_t            max_steps,
        std::vector< std::uint8_t >&   scratch ) {
        std::vector< emulation::image_patch_t > patches{ };

        patches.reserve( given.m_variables.size( ) );

        for ( const auto& [ at, byte ] : given.m_variables )
            patches.push_back( { at, std::span{ &byte, 1 } } );

        scratch = given.m_scratch;

        emulator.set_junk( given.m_junk );
        emulator.set_joined_pages( given.m_joined );
        emulator.answer_calls( given.m_answers, given.m_rest );
        emulator.set_seconds( given.m_seconds );
        emulator.set_no_return( &given.m_no_return, given.m_last_call );
        emulator.set_throw( given.m_throws ? &*given.m_throws : nullptr );
        emulator.follow_faults( given.m_follows_faults );
        emulator.set_failing( given.m_fails ? &*given.m_fails : nullptr );
        emulator.end_own_calls( &own );
        emulator.set_inner_entries( given.m_inner_entries );
        emulator.set_taken_frames( given.m_taken_frames );
        emulator.set_xmm_arguments( &given.m_xmms );

        auto out{ emulator.call_partial( rva, given.m_arguments, max_steps, scratch, patches ) };

        emulator.stop_at_calls( );
        emulator.set_seconds( { } );
        emulator.set_no_return( nullptr );
        emulator.set_throw( nullptr );
        emulator.follow_faults( false );
        emulator.set_failing( nullptr );
        emulator.end_own_calls( nullptr );
        emulator.set_inner_entries( { } );
        emulator.set_taken_frames( { } );
        emulator.set_xmm_arguments( nullptr );
        emulator.set_joined_pages( { } );

        return out;
    }

    c_emulator::partial_t run_with(
        c_emulator&                    emulator,
        const c_emulator::own_calls_t& own,
        const binary::c_rva            rva,
        const scenario_t&              given,
        const std::uint64_t            max_steps ) {
        std::vector< std::uint8_t > scratch{ };

        return run_with( emulator, own, rva, given, max_steps, scratch );
    }

} // namespace devmp::devirt::recovery
