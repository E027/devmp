#include "watched_run.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <ranges>
#include <span>
#include <unordered_set>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "devirt/judge/moved_frame.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/judge/vector_use.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "random.hpp"

namespace devmp::devirt::judge {

    namespace {

        using arch::k_word;
        using emulation::c_emulator;

        /// runs of the protected function per input. the second one has every junk bit of the first inverted, so no
        /// copy of such a bit stays the same. a value computed from several of them still may, hence a third run
        constexpr std::size_t k_junks{ 3 };

        /// the limit while a byte that should be a leftover has been the same in every run so far
        constexpr std::size_t k_max_junks{ 40 };

        /// @brief the junk for one run after the other. every second one gets that of the run before it, inverted
        class c_junks {
        public:
            explicit c_junks( const std::uint64_t seed ) noexcept : m_random{ seed } {}

            [[nodiscard]] const emulation::junk_t& next( ) noexcept {
                /// random numbers would hardly ever take a branch that tests for 0
                constexpr std::size_t k_all_zero{ 2 };

                if ( m_count % 2 == 0 )
                    m_last = { .m_seed = m_random( ) | 1U, .m_inside = true };

                m_last.m_inverted = m_count % 2 != 0;
                m_last.m_zero     = m_count == k_all_zero;

                ++m_count;

                return m_last;
            }

            [[nodiscard]] const emulation::junk_t& last( ) const noexcept { return m_last; }

            [[nodiscard]] std::size_t count( ) const noexcept { return m_count; }

        private:
            c_random          m_random;
            emulation::junk_t m_last{ };
            std::size_t       m_count{ };
        };

        /// @brief the words of the program's memory that differ from the start of the run
        [[nodiscard]] seen_memory_t changed_words(
            const emulation::c_program& image, const c_emulator& emulator, const recovery::scenario_t& given ) {
            std::map< binary::c_address, std::uint64_t > words{ };
            const auto                                   add_word_at{ [ & ]( const binary::c_address at ) {
                const auto word{ at.align_down( k_word ) };

                if ( const auto value{ emulator.read( word, k_word ) } )
                    words[ word ] = *value;
            } };

            for ( const auto& [ at, byte ] : changed_variables( image, emulator ) )
                add_word_at( at );

            // the input sets these, so a program that writes the original value back has changed them
            for ( const auto& [ at, byte ] : given.m_variables )
                add_word_at( at );

            std::vector< std::uint8_t > page( c_emulator::k_scratch_size );

            for ( std::size_t begin{ }; begin < given.m_scratch.size( ); begin += page.size( ) ) {
                if ( !emulator.read( c_emulator::k_scratch + begin, std::span{ page } ) )
                    continue;

                for ( std::size_t i{ }; i < page.size( ) && begin + i < given.m_scratch.size( ); ++i )
                    if ( page[ i ] != given.m_scratch[ begin + i ] )
                        add_word_at( c_emulator::k_scratch + begin + i );
            }

            seen_memory_t out{ };

            for ( const auto& [ at, value ] : words )
                out.emplace_back( at, seen_value_t{ value } );

            return out;
        }

        /// @brief notes which functions are on the stack during the call that @p emulator is at
        void record_callers( const c_emulator& emulator, seen_run_t::call_t& call ) {
            const auto callers{ emulator.callers( ) };

            call.m_callers.assign_range( callers | std::views::transform( &c_emulator::caller_t::m_place ) );

            for ( const auto& [ of, by ] : callers | std::views::pairwise )
                call.m_frames.push_back( { of.m_end, by.m_place } );

            if ( callers.empty( ) )
                for ( const auto end : call.m_open )
                    call.m_frames.push_back( { .m_end = end } );
        }

        [[nodiscard]] seen_run_t::call_t seen_call(
            const emulation::c_program&      image,
            const c_emulator&                emulator,
            const recovery::scenario_t&      given,
            const emulation::outside_call_t& made ) {
            seen_run_t::call_t out{ .m_at           = made.m_at,
                                    .m_returns_to   = made.m_returns_to,
                                    .m_import       = emulation::name_of( made ),
                                    .m_rsp          = made.m_rsp,
                                    .m_gives_second = made.m_second.has_value( ),
                                    .m_open         = made.m_open,
                                    .m_saved        = made.m_saved,
                                    .m_thrown_at    = made.m_thrown_at };

            for ( const auto a : made.m_arguments )
                out.m_arguments.push_back( { a } );

            for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
                if ( made.m_unread.has_gpr( arch::k_win64.register_of( k ) ) )
                    out.m_arguments[ k ].m_known = 0;

            for ( std::size_t k{ }; k < made.m_xmms.size( ); ++k )
                out.m_xmms.push_back(
                    { made.m_xmms[ k ].front( ), made.m_unset.has_xmm( k ) ? 0 : ~std::uint64_t{ } } );

            for ( std::size_t k{ }; k < made.m_xmms.size( ); ++k )
                out.m_xmms.push_back(
                    { made.m_xmms[ k ].back( ), made.m_vectors.has_xmm( k ) ? ~std::uint64_t{ } : 0 } );

            record_callers( emulator, out );

            out.m_memory = changed_words( image, emulator, given );

            const auto moved{ emulator.stack_moved( ) };

            if ( is_frame_address( made.m_rsp.value( ) - moved ) ) {
                const auto end{ c_emulator::stack_argument_address( c_emulator::k_max_arguments ) + moved };

                out.m_stack.resize( end - made.m_rsp );

                if ( !emulator.read( made.m_rsp, std::span{ out.m_stack } ) )
                    out.m_stack.clear( );
            }

            return out;
        }

        /// @brief for every call of @p input a mask per word of the frame written before it: the bytes that no later
        ///        word covers. 0 for a word that no longer exists
        [[nodiscard]] std::vector< std::vector< std::uint64_t > > uncovered_bytes( const calling_input_t& input ) {
            std::vector< std::vector< std::uint64_t > > out{ };
            std::vector< frame_word_t >                 words{ };

            for ( const auto& call : input.m_calls ) {
                words.append_range( call.m_written );

                const auto                              c{ out.size( ) };
                auto&                                   masks{ out.emplace_back( words.size( ), ~std::uint64_t{ } ) };
                std::unordered_set< binary::c_address > written{ };

                for ( auto i{ words.size( ) }; i-- != 0; )
                    if ( words[ i ].is_there_at( c ) ) {
                        for ( unsigned b{ }; b < words[ i ].m_size; ++b )
                            if ( !written.insert( words[ i ].m_at + b ).second )
                                masks[ i ] &= ~( std::uint64_t{ 0xFF } << ( 8U * b ) );
                    }
                    else {
                        masks[ i ] = 0;
                    }
            }

            return out;
        }

        /// @brief the number of calls before the exception of @p given, none if it has no exception
        [[nodiscard]] std::optional< std::size_t > calls_before_exception( const recovery::scenario_t& given ) {
            if ( given.m_throws )
                return given.m_throws->m_call + 1;

            return given.m_fails ? std::optional{ given.m_fails->m_calls } : std::nullopt;
        }

        /// @brief fills m_frame of every call of @p run from the stack it was made with
        /// @param uncovered uncovered_bytes of @p input
        void take_frame(
            seen_run_t&                                        run,
            const calling_input_t&                             input,
            const std::vector< std::vector< std::uint64_t > >& uncovered ) {
            const auto before{ calls_before_exception( input.m_given ) };

            // a failing instruction has an entry of its own behind the calls
            const auto knows_exception{
                !uncovered.empty( ) && before && uncovered.size( ) == *before + ( input.m_given.m_fails ? 1 : 0 ) };

            for ( std::size_t c{ }; c < run.m_calls.size( ); ++c ) {
                auto& call{ run.m_calls[ c ] };

                // the calls after an exception are not the ones the words belong to, except those of its cleanup
                if ( before && c >= *before ? !( call.m_thrown_at && knows_exception ) : c >= uncovered.size( ) )
                    break;

                const auto& masks{ c < uncovered.size( ) ? uncovered[ c ] : uncovered.back( ) };

                for ( const auto& w : input.written_before( c ) ) {
                    const auto word{ stack_word( call, w.m_at, w.m_size ) };

                    call.m_frame.push_back( { word.value_or( 0 ), word ? masks[ call.m_frame.size( ) ] : 0 } );
                }
            }
        }

        // meet( value, other ): what @p value still knows once @p other has been seen in the same place

        void meet( seen_value_t& value, const seen_value_t& other ) {
            value.m_known &= ~differing_bytes( value.m_value, other.m_value );
        }

        void meet( std::vector< seen_value_t >& values, const std::vector< seen_value_t >& others ) {
            for ( std::size_t i{ }; i < values.size( ); ++i )
                if ( i < others.size( ) )
                    meet( values[ i ], others[ i ] );
                else
                    values[ i ].m_known = 0;
        }

        void meet( seen_memory_t& words, const seen_memory_t& others ) {
            const std::map< binary::c_address, seen_value_t > there{ others.begin( ), others.end( ) };

            for ( auto& [ at, value ] : words )
                if ( const auto other{ there.find( at ) }; other != there.end( ) )
                    meet( value, other->second );
                else
                    value.m_known = 0;
        }

        /// @return false if the two runs do not even make the same calls
        [[nodiscard]] bool meet( seen_run_t& run, const seen_run_t& other ) {
            if ( run.m_calls.size( ) != other.m_calls.size( )
                 || run.m_error != other.m_error
                 || run.m_trap != other.m_trap
                 || run.m_handled != other.m_handled
                 || run.m_asked != other.m_asked )
                return false;

            for ( auto&& [ call, too ] : std::views::zip( run.m_calls, other.m_calls ) ) {
                if ( call.m_at != too.m_at )
                    return false;

                meet( call.m_arguments, too.m_arguments );
                meet( call.m_xmms, too.m_xmms );
                meet( call.m_memory, too.m_memory );
                meet( call.m_frame, too.m_frame );
            }

            meet( run.m_memory, other.m_memory );
            meet( run.m_rax, other.m_rax );
            meet( run.m_second, other.m_second );

            for ( auto&& [ half, too ] : std::views::zip( run.m_xmm0, other.m_xmm0 ) )
                meet( half, too );

            run.m_kept &= other.m_kept;

            return true;
        }

        /// @brief whether @p value looks like the result of pushfq: the arithmetic flags are unknown, all others are as
        ///        in any program. the VM leaves such values behind
        /// @note a value that is known as a whole is taken for an ordinary number
        [[nodiscard]] constexpr bool is_flags( const seen_value_t& value ) noexcept {
            constexpr std::uint64_t k_bytes{ 0xFFFF }; ///< those with arithmetic flags

            static_assert( ( arch::k_arithmetic_flags & ~k_bytes ) == 0 );

            return value.m_known != ~std::uint64_t{ }
                && ( value.m_known | k_bytes ) == ~std::uint64_t{ }
                && ( value.m_value & ~arch::k_arithmetic_flags ) == arch::k_user_flags;
        }

        struct placed_value_t {
            binary::c_address m_at{ };
            std::uint64_t     m_size{ };
            seen_value_t*     m_value{ };
        };

        /// @brief the words in which a recursive call may have saved a register of its caller by the time of @p call,
        ///        call number @p c of @p input: arguments on the stack, and the frames of the recursive calls
        [[nodiscard]] std::vector< placed_value_t > places_of_saved(
            const calling_input_t& input, const std::size_t c, seen_run_t::call_t& call ) {
            std::vector< placed_value_t > out{ };

            if ( call.m_open.empty( ) )
                return out;

            for ( auto k{ arch::c_calling_convention::k_registers }; k < call.m_arguments.size( ); ++k )
                out.push_back( { call.m_rsp + arch::k_win64.stack_place( k ), k_word, &call.m_arguments[ k ] } );

            for ( auto&& [ w, value ] : std::views::zip( input.written_before( c ), call.m_frame ) )
                if ( call.frame_with( w.m_at ) || std::ranges::contains( out, w.m_at, &placed_value_t::m_at ) )
                    out.push_back( { w.m_at, w.m_size, &value } );

            return out;
        }

        /// @brief removes from @p known the words in which recursive calls have saved registers of their caller, and
        ///        notes where they are. they are the ones that differ in @p run, where those registers hold junk
        ///        (junk_t::m_saved)
        /// @note nothing is removed if anything else differs too: the function then reads one of these registers
        void forget_saved( const calling_input_t& input, seen_run_t& known, const seen_run_t& run ) {
            for ( auto&& [ call, too ] : std::views::zip( known.m_calls, run.m_calls ) )
                call.m_saved = too.m_saved;

            auto met{ known };

            if ( !meet( met, run ) )
                return;

            auto all_but_saved{ met };

            for ( std::size_t c{ }; c < known.m_calls.size( ); ++c )
                for ( const auto& [ to, from ] : std::views::zip(
                          places_of_saved( input, c, all_but_saved.m_calls[ c ] ),
                          places_of_saved( input, c, known.m_calls[ c ] ) ) )
                    *to.m_value = *from.m_value;

            if ( all_but_saved.m_calls != known.m_calls
                 || all_but_saved.m_memory != known.m_memory
                 || all_but_saved.m_rax != known.m_rax
                 || all_but_saved.m_second != known.m_second
                 || all_but_saved.m_xmm0 != known.m_xmm0 )
                return;

            // some bytes of a saved register may be equal by chance, so the whole word goes
            for ( std::size_t c{ }; c < met.m_calls.size( ); ++c )
                for ( const auto& value : places_of_saved( input, c, met.m_calls[ c ] ) )
                    if ( std::ranges::any_of( run.m_calls[ c ].m_saved, [ &value ]( const binary::c_address at ) {
                             return binary::overlaps( value.m_at, value.m_size, at, k_word );
                         } ) )
                        value.m_value->m_known = 0;

            known.m_calls = std::move( met.m_calls );
        }

        /// @brief whether a byte of the frame that should be a leftover has been the same in every run so far
        [[nodiscard]] bool may_be_left_over( const known_run_t& known ) {
            for ( std::size_t c{ }; c < known.m_seen.m_calls.size( ) && c < known.m_input.m_calls.size( ); ++c )
                for ( const auto& [ w, seen ] :
                      std::views::zip( known.m_input.written_before( c ), known.m_seen.m_calls[ c ].m_frame ) )
                    if ( ( seen.m_known & w.m_left_over ) != 0 )
                        return true;

            return false;
        }

    } // namespace

    seen_run_t run_on(
        const emulation::c_program&    image,
        c_emulator&                    emulator,
        const c_emulator::own_calls_t& own,
        const binary::c_rva            rva,
        const calling_input_t&         input ) {
        const auto&              given{ input.m_given };
        const c_vectors_in_frame vectors{ given.m_junk };
        seen_run_t               out{ .m_stack_moved = emulator.stack_moved( ) };

        emulator.set_watch( [ & ]( const emulation::outside_call_t& made ) {
            out.m_calls.push_back( seen_call( image, emulator, given, made ) );

            // nobody has put an argument there, so it gets what the call before has left
            const auto reads_unset{
                made.m_own && own.m_xmms_read && own.m_xmms_read( made.m_at ).meets( made.m_unset ) };

            out.m_by_vector = out.m_by_vector || reads_unset || vectors.are_for( out.m_calls.back( ) );
        } );

        const auto  run{ recovery::run_with( emulator, own, rva, given, input.m_max_steps ) };
        const auto& result{ run.m_result };

        emulator.set_watch( { } );

        out.m_trap    = run.m_fault.m_trap;
        out.m_handled = result.m_handled;

        for ( const auto filter : result.m_asked )
            out.m_asked.push_back( vmprotect::filter_behind( image, filter ) );

        if ( out.m_trap != arch::e_trap::none ) {
            const auto has_code{ out.m_trap == arch::e_trap::fail_fast || is_access( out.m_trap ) };

            out.m_rax = { has_code ? run.m_fault.m_code : 0 };

            // a handler further up goes on with the memory and the preserved registers as they are now
            if ( result.m_lets_out ) {
                out.m_memory    = changed_words( image, emulator, given );
                out.m_disturbed = result.m_disturbed;
            }

            return out;
        }

        if ( !run.m_error.empty( ) ) {
            out.m_error = run.m_error;
            return out;
        }

        out.m_memory    = changed_words( image, emulator, given );
        out.m_rax       = { result.m_rax };
        out.m_kept      = result.m_kept;
        out.m_disturbed = result.m_disturbed;

        if ( own.gives_second( image.address_of( rva ) ) )
            out.m_second = { result.m_second };

        for ( auto&& [ to, half ] : std::views::zip( out.m_xmm0, result.m_xmm0 ) )
            to.m_value = half;

        if ( result.m_unset.has_xmm( 0 ) )
            out.m_xmm0.front( ).m_known = 0;

        for ( std::size_t r{ 1 }; r < arch::c_calling_convention::k_registers; ++r )
            if ( !result.m_unset.has_xmm( r ) && !result.m_kept.has_xmm( r ) )
                out.m_left |= arch::c_register_set::xmm( r );

        return out;
    }

    std::optional< std::uint64_t > stack_word(
        const seen_run_t::call_t& call, const binary::c_address at, const std::uint8_t size ) {
        return at >= call.frame_begin( ) ? binary::read_number( call.m_stack, at - call.m_rsp, size ) : std::nullopt;
    }

    std::optional< known_run_t > watch_run(
        const emulation::c_program&    image,
        c_emulator&                    on,
        const c_emulator::own_calls_t& own,
        const binary::c_rva            rva,
        const calling_input_t&         given,
        const std::uint64_t            seed ) {
        const auto uncovered{ uncovered_bytes( given ) };

        const auto run_with{ [ & ]( const emulation::junk_t& junk ) {
            auto input{ given };

            input.m_given.m_junk = junk;

            auto run{ run_on( image, on, own, rva, input ) };

            take_frame( run, given, uncovered );

            // only take_frame needs the stacks, and they are large
            for ( auto& c : run.m_calls )
                c.m_stack = { };

            return run;
        } };

        c_junks     junks{ seed };
        const auto  first_junk{ junks.next( ) };
        known_run_t known{ .m_input = given, .m_seen = run_with( first_junk ) };
        const auto  inverted{ run_with( junks.next( ) ) };

        known.m_seen.m_by_vector = depends_on_vectors( known.m_seen, inverted, first_junk, run_with );

        // it does not matter what else is known then
        if ( known.m_seen.m_by_vector )
            return known;

        if ( !meet( known.m_seen, inverted ) )
            return std::nullopt;

        while ( junks.count( ) < k_junks || ( junks.count( ) < k_max_junks && may_be_left_over( known ) ) )
            if ( !meet( known.m_seen, run_with( junks.next( ) ) ) )
                return std::nullopt;

        // the new code may make a normal call where the protected function ends in a tail call. it has to get the
        // second result there too
        for ( std::size_t c{ }; c < known.m_seen.m_calls.size( ); ++c )
            if ( known.m_seen.m_calls[ c ].m_gives_second )
                known.m_input.m_given.m_seconds.push_back( c );

        if ( given.m_given.m_inner_entries.empty( ) )
            return known;

        auto with_saved{ junks.last( ) };

        with_saved.m_saved = true;

        forget_saved( given, known.m_seen, run_with( with_saved ) );

        // with junk_t::m_inside registers change when a recursive call returns, even those it preserves. so what the
        // function keeps is asked of a run without junk
        known.m_seen.m_kept = run_on( image, on, own, rva, known.m_input ).m_kept;

        return known;
    }

    void forget_vm_values(
        const emulation::c_program& image, const binary::pe::section_t* const section, seen_run_t& run ) {
        if ( section == nullptr )
            return;

        const auto look_at{ [ & ]( seen_value_t& value ) {
            const auto at{ image.rva_of( binary::c_address{ value.m_value } ) };

            if ( is_flags( value ) || ( value.m_known == ~std::uint64_t{ } && at && section->contains( *at ) ) )
                value.m_known = 0;
        } };

        for_each_value( run, look_at );
    }

} // namespace devmp::devirt::judge
