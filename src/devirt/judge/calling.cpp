#include "calling.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <optional>
#include <ranges>
#include <utility>

#include "arch/calling_convention.hpp"
#include "binary/bytes.hpp"
#include "devirt/judge/idle_bytes.hpp"
#include "devirt/judge/moved_frame.hpp"
#include "devirt/judge/run_comparison.hpp"
#include "devirt/judge/watched_run.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/callers.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        using arch::k_word;

        /// @brief the first that is not empty, or an empty text
        [[nodiscard]] std::string first_of( std::vector< std::string > differences ) {
            const auto first{ std::ranges::find_if_not( differences, &std::string::empty ) };

            return first == differences.end( ) ? std::string{ } : std::move( *first );
        }

        void forget( known_run_t& known, const std::span< const differing_word_t > words ) {
            for ( const auto& w : words )
                w.in( known.m_seen ).m_known &= ~w.m_bytes;
        }

        /// @brief from now on the bytes of @p word have to be those of @p value
        void learn( known_run_t& known, const differing_word_t& word, const std::uint64_t value ) {
            auto& seen{ word.in( known.m_seen ) };

            seen.m_value = ( seen.m_value & ~word.m_bytes ) | ( value & word.m_bytes );
            seen.m_known |= word.m_bytes;
        }

        /// @brief another run on the input of a known one, to look up words by their place in the known one
        class c_other_run {
        public:
            c_other_run( const known_run_t& known, seen_run_t run ) : m_run{ std::move( run ) } {
                c_run_comparison comparison{ known, m_run, []( const auto& word ) { return word.m_bytes; } };

                m_is_comparable = m_run.m_error.empty( ) && comparison.difference( { } ).empty( );
                m_moved         = comparison.moved( );
            }

            [[nodiscard]] const seen_run_t& seen( ) const noexcept { return m_run; }

            /// @brief the value that this run has for @p word of @p known. none if the runs do different things
            [[nodiscard]] std::optional< std::uint64_t > at(
                const known_run_t& known, const differing_word_t& word ) const {
                if ( !m_is_comparable )
                    return std::nullopt;

                using enum differing_word_t::e_what;

                const auto in{ [ &word ]( const seen_memory_t& words ) -> std::optional< std::uint64_t > {
                    const auto found{ std::ranges::find( words, word.m_at, &seen_memory_t::value_type::first ) };

                    return found != words.end( ) ? std::optional{ found->second.m_value } : std::nullopt;
                } };

                switch ( word.m_what ) {
                    case argument: {
                        const auto& all{ m_run.m_calls[ word.m_call ].m_arguments };

                        return word.m_index < all.size( ) ? std::optional{ all[ word.m_index ].m_value } : std::nullopt;
                    }
                    case frame:  return in_frame( known, word );
                    case memory: return in( m_run.m_calls[ word.m_call ].m_memory );
                    case at_end: return in( m_run.m_memory );
                    case xmm:    return m_run.m_calls[ word.m_call ].m_xmms[ word.m_index ].m_value;
                    case rax:    return m_run.m_rax.m_value;
                    case second: return m_run.m_second.m_value;
                    case xmm0:   break;
                }

                return m_run.m_xmm0[ word.m_index ].m_value;
            }

        private:
            [[nodiscard]] std::optional< std::uint64_t > in_frame(
                const known_run_t& known, const differing_word_t& word ) const {
                auto       words{ known.m_input.written_before( word.m_call ) };
                const auto one{
                    std::ranges::next( words.begin( ), static_cast< std::ptrdiff_t >( word.m_index ), words.end( ) ) };

                if ( one == words.end( ) )
                    return std::nullopt;

                const frame_word_t& w{ *one };
                const auto          by{ m_moved.distances_of( w.m_at ) };

                return !by.empty( ) ? stack_word( m_run.m_calls[ word.m_call ], w.m_at + by.front( ), w.m_size )
                                    : std::nullopt;
            }

            seen_run_t    m_run{ };
            bool          m_is_comparable{ }; ///< all that differs are values, not what the function does
            c_moved_frame m_moved{ };
        };

        /// @brief runs the function at @p rva of @p program, with another stack and thread, on the input of every run
        ///        that has a difference
        [[nodiscard]] std::vector< std::optional< c_other_run > > other_runs(
            const emulation::c_program&          program,
            const binary::c_rva                  rva,
            const std::span< const known_run_t > known,
            const std::span< const std::string > different ) {
            emulation::c_emulator_pool pool{ program, 1, emulation::e_call_mode::elsewhere };
            vmprotect::c_callees       callees{ program };
            const auto                 own{ recovery::own_calls_of( callees ) };

            std::vector< std::optional< c_other_run > > out( known.size( ) );

            pool.run( known.size( ), [ & ]( c_emulator& on, const std::size_t i ) {
                if ( !different[ i ].empty( ) )
                    out[ i ].emplace( known[ i ], run_on( program, on, own, rva, known[ i ].m_input ) );
            } );

            return out;
        }

        /// @brief the protected function run again on the inputs of its known runs, with another stack and thread
        class c_runs_elsewhere {
        public:
            c_runs_elsewhere(
                const emulation::c_program&    image,
                c_emulator&                    explorer,
                const binary::c_rva            rva,
                const std::span< known_run_t > known )
                : m_image{ image },
                  m_rva{ rva },
                  m_known{ known },
                  m_callees{ image },
                  m_own{ recovery::own_calls_of( m_callees ) },
                  m_idle{ image, explorer, m_own, rva, known } {}

            /// @brief runs and compares them all. words that do not matter are removed from the known runs
            /// @param shown only asked for its programs if a difference is left without them
            void compare( emulation::c_emulator_pool& there, const left_over_shown_t& shown ) {
                there.run( m_known.size( ), [ this ]( c_emulator& on, const std::size_t i ) {
                    m_runs[ i ] = run_on( m_image, on, m_own, m_rva, m_known[ i ].m_input );

                    compare_run( i, [ this, i ]( const differing_word_t& word ) { return idle_bytes( i, word ); } );
                } );

                if ( !shown || std::ranges::all_of( m_different, &std::string::empty ) )
                    return;

                const auto programs{ shown( ) };

                if ( programs.size( ) != 2 )
                    return;

                const auto of_one{ other_runs( programs.front( ), m_rva, m_known, m_different ) };
                const auto of_other{ other_runs( programs.back( ), m_rva, m_known, m_different ) };

                for ( std::size_t i{ }; i < m_known.size( ); ++i )
                    if ( of_one[ i ] && of_other[ i ] )
                        compare_with_new_code( i, *of_one[ i ], *of_other[ i ] );
            }

            /// @brief names a called function that takes more arguments than were compared, empty if there is none
            [[nodiscard]] std::string takes_more( ) {
                for ( const auto& known : m_known )
                    if ( auto more{ takes_more( known ) }; !more.empty( ) )
                        return more;

                return { };
            }

            [[nodiscard]] std::string takes_more( const known_run_t& known ) {
                for ( std::size_t c{ }; c < known.m_seen.m_calls.size( ); ++c ) {
                    const auto& call{ known.m_seen.m_calls[ c ] };

                    if ( const auto count{ m_callees.arguments_of( call.m_at ) };
                         count && m_idle.takes_more( known, c, *count ) )
                        return std::format( "{} takes more than {} arguments", call.m_import, *count );
                }

                return { };
            }

            /// @brief for each run the difference that is left, empty if there is none
            [[nodiscard]] const std::vector< std::string >& differences( ) const noexcept { return m_different; }

        private:
            void compare_run( const std::size_t i, const excuse_t& excuse ) {
                c_run_comparison comparison{ m_known[ i ], m_runs[ i ], excuse };

                m_different[ i ] = comparison.difference( m_kept );

                forget( m_known[ i ], comparison.excused( ) );
            }

            /// @brief a mask of the bytes of @p word that the called function ignores, 0 if a byte that differs is not
            ///        one of them
            /// @note leftovers in an argument lie above its real width. some of these bytes may be equal here by
            ///       chance, but not in the frame of the new code, so all bytes above a width are tried first
            [[nodiscard]] std::uint64_t idle_bytes( const std::size_t i, const differing_word_t& word ) {
                if ( !word.is_passed( ) )
                    return 0;

                const auto index{ word.in_register( ) ? std::optional{ word.m_index } : std::nullopt };

                for ( const auto width : std::array< std::uint8_t, 4 >{ 0, 1, 2, 4 } )
                    if ( const auto bytes{ ~symbolic::width_mask( width ) };
                         ( word.m_bytes & ~bytes ) == 0
                         && m_idle.contains( m_known[ i ], word.m_call, index, word.m_at, bytes ) )
                        return bytes;

                return m_idle.contains( m_known[ i ], word.m_call, index, word.m_at, word.m_bytes ) ? word.m_bytes : 0;
            }

            /// @brief compares run @p i again, now that two runs of the new code show which bytes are undefined there
            void compare_with_new_code( const std::size_t i, const c_other_run& one, const c_other_run& other ) {
                const c_other_run old{ m_known[ i ], m_runs[ i ] };

                std::vector< std::pair< differing_word_t, std::uint64_t > > made_of_stack{ };

                compare_run( i, [ & ]( const differing_word_t& word ) {
                    const auto a{ one.at( m_known[ i ], word ) };
                    const auto b{ other.at( m_known[ i ], word ) };
                    const auto undefined{ a && b ? differing_bytes( *a, *b ) : 0 };
                    const auto was{ old.at( m_known[ i ], word ) };

                    // a return address is a real value, even if the new code has something undefined in its place
                    const auto is_own_return_address{
                        was
                        && binary::c_address{ *was }
                               == c_emulator::return_address( emulation::e_call_mode::elsewhere ) };

                    if ( ( word.m_bytes & ~undefined ) == 0 && !is_own_return_address )
                        return undefined;

                    // a number computed from the position of the stack. the new code computes the same one
                    if ( a && b && was && ( ( ( *a ^ *was ) | ( *b ^ *was ) ) & word.m_bytes ) == 0 ) {
                        made_of_stack.emplace_back( word, *was );
                        return word.m_bytes;
                    }

                    return idle_bytes( i, word );
                } );

                // the new code is going to run with this stack, so these are the numbers to expect
                for ( const auto& [ word, value ] : made_of_stack )
                    learn( m_known[ i ], word, value );
            }

            const emulation::c_program& m_image;
            binary::c_rva               m_rva{ };
            std::span< known_run_t >    m_known{ };
            vmprotect::c_callees        m_callees;
            c_emulator::own_calls_t     m_own{ };
            c_idle_bytes                m_idle;
            arch::c_register_set        m_kept{ kept_in( m_known ) };
            std::vector< seen_run_t >   m_runs{ std::vector< seen_run_t >( m_known.size( ) ) };
            std::vector< std::string >  m_different{ std::vector< std::string >( m_known.size( ) ) };
        };

        /// @brief what the new code does with undefined values, seen from two programs that fill them differently
        class c_shown_left_over {
        public:
            /// @param shown the two programs of left_over_shown_t
            /// @param different per run of @p known. those without a difference are not run
            c_shown_left_over(
                const std::span< const emulation::c_program > shown,
                const binary::c_rva                           rva,
                const std::span< const known_run_t >          known,
                const std::span< const std::string >          different )
                : m_of{ other_runs( shown.front( ), rva, known, different ),
                        other_runs( shown.back( ), rva, known, different ) } {}

            /// @brief a mask of the bytes of @p word of @p known, run @p i, that the new code copies into the program's
            ///        memory although they are undefined, like the padding of a structure
            /// @note what the VM has left there is the same for every input. a byte that changes from run to run is a
            ///       value that the new code has lost
            [[nodiscard]] std::uint64_t copied_bytes(
                const std::size_t i, known_run_t& known, const differing_word_t& word ) {
                using enum differing_word_t::e_what;

                const auto& one{ m_of.front( )[ i ] };
                const auto& other{ m_of.back( )[ i ] };

                if ( ( word.m_what != memory && word.m_what != at_end ) || !one || !other )
                    return 0;

                const auto a{ one->at( known, word ) };
                const auto b{ other->at( known, word ) };
                const auto out{ a && b ? differing_bytes( *a, *b ) : 0 };

                return is_in_every_run( word.m_at, word.in( known.m_seen ), out ) ? out : 0;
            }

            /// @brief whether one of the two fillings sends the new code on another path than @p run, its run @p i
            [[nodiscard]] bool decides( const std::size_t i, const seen_run_t& run ) const {
                return std::ranges::any_of( m_of, [ & ]( const auto& runs ) {
                    return runs[ i ] && !goes_alike( runs[ i ]->seen( ), run );
                } );
            }

        private:
            /// @brief whether the known bytes @p mask of @p value, at @p at, are the same as in the runs asked about
            ///        before
            [[nodiscard]] bool is_in_every_run(
                const binary::c_address at, const seen_value_t& value, const std::uint64_t mask ) {
                auto out{ true };

                for ( std::size_t b{ }; b < k_word; ++b )
                    if ( ( mask & value.m_known ) >> ( 8U * b ) & 0xFFU ) {
                        // objects of the input may be on another page in every run, but at the same place of it
                        const auto place{ ( at + b ).value( ) % c_emulator::k_scratch_size };
                        const auto byte{ static_cast< std::uint8_t >( value.m_value >> ( 8U * b ) ) };

                        out = m_left.try_emplace( place, byte ).first->second == byte && out;
                    }

                return out;
            }

            std::array< std::vector< std::optional< c_other_run > >, 2 > m_of{ };
            std::map< std::uint64_t, std::uint8_t >                      m_left{ }; ///< by place in the page
        };

        /// @brief the first difference that @p excuse does not cover. what it covers is removed from @p known
        [[nodiscard]] std::string difference_but(
            known_run_t& known, const seen_run_t& run, const arch::c_register_set& kept, excuse_t excuse ) {
            c_run_comparison comparison{ known, run, std::move( excuse ) };
            auto             out{ comparison.difference( kept ) };

            forget( known, comparison.excused( ) );

            return out;
        }

    } // namespace

    bool goes_alike( const seen_run_t& one, const seen_run_t& other ) {
        constexpr auto k_name{ &seen_run_t::call_t::m_import };

        return one.m_error.empty( ) == other.m_error.empty( )
            && one.m_trap == other.m_trap
            && one.m_handled == other.m_handled
            && std::ranges::equal( one.m_calls, other.m_calls, { }, k_name, k_name );
    }

    std::vector< known_run_t > watch_calls(
        const emulation::c_program&              image,
        emulation::c_emulator_pool&              old_code,
        const binary::c_rva                      rva,
        const std::span< const calling_input_t > inputs ) {
        vmprotect::c_callees callees{ image };
        return watch_calls( image, old_code, recovery::own_calls_of( callees ), rva, inputs );
    }

    std::vector< known_run_t > watch_calls(
        const emulation::c_program&              image,
        emulation::c_emulator_pool&              old_code,
        const c_emulator::own_calls_t&           own,
        const binary::c_rva                      rva,
        const std::span< const calling_input_t > inputs ) {
        std::vector< std::optional< known_run_t > > runs( inputs.size( ) );

        const auto* const vm_section{ vmprotect::identify_vm_section( image ) };

        const auto unwinder{ vmprotect::unwinder_of( image, rva ) };

        old_code.run( inputs.size( ), [ & ]( c_emulator& on, const std::size_t i ) {
            constexpr std::size_t k_rounds{ 4 };

            const auto seed{ ( std::uint64_t{ rva.value( ) } << 20U ) + i };
            auto       input{ inputs[ i ] };

            input.m_given.m_follows_faults = unwinder && unwinder->m_asynchronous;

            for ( std::size_t round{ }; round < k_rounds; ++round ) {
                auto known{ watch_run( image, on, own, rva, input, seed ) };

                if ( !known )
                    return;

                // the function may take another path without these writes
                if ( drop_stray_writes( input, known->m_seen ) )
                    continue;

                forget_vm_values( image, vm_section, known->m_seen );

                // m_sites are places in the protected code. for the new code the number of the call has to do
                if ( known->m_seen.m_trap == arch::e_trap::no_return )
                    known->m_input.m_given.m_no_return.m_call = known->m_seen.m_calls.size( );

                if ( known->m_seen.m_error.empty( ) )
                    runs[ i ] = *std::move( known );

                return;
            }
        } );

        std::vector< known_run_t > out{ };

        for ( auto& r : runs )
            if ( r )
                out.push_back( *std::move( r ) );

        return out;
    }

    std::expected< std::vector< std::string >, std::string > differences_elsewhere(
        const emulation::c_program&    image,
        emulation::c_emulator_pool&    there,
        emulation::c_emulator&         explorer,
        const binary::c_rva            rva,
        const std::span< known_run_t > known,
        const left_over_shown_t&       shown ) {
        c_runs_elsewhere runs{ image, explorer, rva, known };

        if ( auto why{ runs.takes_more( ) }; !why.empty( ) )
            return std::unexpected( std::move( why ) );

        runs.compare( there, shown );

        return runs.differences( );
    }

    std::string depends_on_circumstances(
        const emulation::c_program&    image,
        emulation::c_emulator_pool&    there,
        emulation::c_emulator&         explorer,
        const binary::c_rva            rva,
        const std::span< known_run_t > known,
        const left_over_shown_t&       shown ) {
        auto differs{ differences_elsewhere( image, there, explorer, rva, known, shown ) };

        return differs ? first_of( *std::move( differs ) ) : std::move( differs.error( ) );
    }

    void leave_out_dependent(
        const emulation::c_program& image,
        emulation::c_emulator_pool& there,
        emulation::c_emulator&      explorer,
        const binary::c_rva         rva,
        std::vector< known_run_t >& known,
        const left_over_shown_t&    shown ) {
        std::vector< known_run_t > independent{ };

        {
            c_runs_elsewhere runs{ image, explorer, rva, known };

            runs.compare( there, shown );

            // takes_more may look at any of the known runs, so none is moved away before the last question
            std::vector< bool > is_left_out{ };

            for ( const auto& [ run, difference ] : std::views::zip( known, runs.differences( ) ) )
                is_left_out.push_back( !difference.empty( ) || !runs.takes_more( run ).empty( ) );

            for ( std::size_t i{ }; i < known.size( ); ++i )
                if ( !is_left_out[ i ] )
                    independent.push_back( std::move( known[ i ] ) );
        }

        known = std::move( independent );
    }

    void watch_without(
        const emulation::c_program& image,
        emulation::c_emulator_pool& old_code,
        const binary::c_rva         rva,
        std::vector< known_run_t >& runs,
        const take_out_t&           take_out ) {
        constexpr std::size_t k_rounds{ 4 };

        for ( std::size_t round{ }; round < k_rounds; ++round ) {
            std::vector< calling_input_t > again{ };

            std::erase_if( runs, [ & ]( known_run_t& run ) {
                const auto is_other{ take_out( run.m_input, run.m_seen ) };

                if ( is_other )
                    again.push_back( std::move( run.m_input ) );

                return is_other;
            } );

            if ( again.empty( ) )
                return;

            runs.append_range( watch_calls( image, old_code, rva, again ) );
        }
    }

    namespace {

        /// @brief removes the writes for which @p is_unwanted( call, write ) holds from the answers of @p input. the
        ///        function may take another path after the first of them, so the calls behind it are forgotten
        /// @return whether there were any
        [[nodiscard]] bool drop_writes( calling_input_t& input, const auto& is_unwanted ) {
            std::optional< std::size_t > first{ };

            for ( std::size_t c{ }; c < input.m_given.m_answers.size( ); ++c )
                if ( std::erase_if( input.m_given.m_answers[ c ].m_writes, std::bind_front( is_unwanted, c ) ) != 0 )
                    first = first.value_or( c );

            if ( first )
                input.m_calls.resize( std::min( input.m_calls.size( ), *first + 1 ) );

            return first.has_value( );
        }

        /// @brief the end of the frame that @p at is in during @p call
        [[nodiscard]] binary::c_address frame_end( const seen_run_t::call_t& call, const binary::c_address at ) {
            const auto inner{ call.frame_with( at ) };

            return inner ? inner->m_end : c_emulator::k_entry_rsp;
        }

        /// @brief whether the function called by @p call would never make @p write: it has no real pointer to that
        ///        place, or there is a return address or a saved register
        [[nodiscard]] bool is_stray(
            const seen_run_t& seen, const seen_run_t::call_t& call, const emulation::answer_t::write_t& write ) {
            const auto size{ write.m_bytes.size( ) };
            auto       to{ write.m_place.m_address };

            if ( const auto& given{ write.m_place.m_given } ) {
                const auto* const pointer{ seen.pointer_to( write.m_place ) };

                if ( pointer == nullptr )
                    return false;

                // the argument is a leftover here
                if ( pointer->m_known != ~std::uint64_t{ } )
                    return true;

                to += pointer->m_value - given->m_was;

                if ( const binary::c_address local{ pointer->m_value }; c_emulator::in_stack( local ) ) {
                    // the address of an argument is no way to the frame below it
                    if ( is_of_caller( local ) && !is_of_caller( to ) )
                        return true;

                    const auto end{ frame_end( seen.m_calls[ given->m_call ], local ) };

                    if ( local < end
                         && c_emulator::in_stack( to )
                         && ( to + size > end || frame_end( call, to ) != end ) )
                        return true;
                }
            }

            const auto is_over{
                [ & ]( const binary::c_address word ) { return binary::overlaps( to, size, word, k_word ); } };

            return is_over( c_emulator::k_entry_rsp ) || std::ranges::any_of( call.m_saved, is_over );
        }

    } // namespace

    bool drop_writes_past_taken( calling_input_t& input, const seen_run_t& seen ) {
        if ( !input.m_taken )
            return false;

        const auto end{ input.m_taken->m_below + input.m_taken->m_passed };
        const auto is_past{ [ & ]( const std::size_t, const emulation::answer_t::write_t& write ) {
            const auto* const pointer{ seen.pointer_to( write.m_place ) };

            if ( pointer == nullptr )
                return false;

            const auto& [ at, given ]{ write.m_place };
            const auto to{ at + ( pointer->m_value - given->m_was ) + write.m_bytes.size( ) };

            return is_frame_address( pointer->m_value )
                && binary::c_address{ pointer->m_value } <= end
                && to > end
                && c_emulator::in_stack( to - 1U );
        } };

        return drop_writes( input, is_past );
    }

    bool drop_stray_writes( calling_input_t& input, const seen_run_t& seen ) {
        return drop_writes( input, [ &seen ]( const std::size_t c, const emulation::answer_t::write_t& write ) {
            return c < seen.m_calls.size( ) && is_stray( seen, seen.m_calls[ c ], write );
        } );
    }

    arch::c_register_set kept_in( const std::span< const known_run_t > known ) noexcept {
        auto out{ arch::k_win64.volatiles( ) };

        // a function of another module may change any of them, the emulator just does not. for functions of the program
        // itself it is known which ones they keep, and a caller of this one may count on that
        const auto calls_out{ []( const known_run_t& k ) {
            return std::ranges::any_of( k.m_seen.m_calls, []( const auto& c ) {
                return !c.m_import.starts_with( emulation::k_own_prefix );
            } );
        } };

        if ( std::ranges::any_of( known, calls_out ) )
            return { };

        for ( const auto& k : known )
            if ( k.m_seen.m_trap == arch::e_trap::none )
                out &= k.m_seen.m_kept;

        return out;
    }

    std::string undetermined_result(
        const emulation::c_program& image, const binary::c_rva rva, const std::span< const known_run_t > known ) {
        constexpr std::uint64_t k_low{ 0xFF }; ///< every result has at least these bits

        /// a byte is equal by chance once in 256, more often with few runs
        constexpr std::size_t k_one_in_by_chance{ 32 };

        auto        kept{ arch::k_win64.volatiles( ) };
        std::size_t comes_back{ };
        std::size_t rax{ };
        std::size_t second{ };

        for ( const auto& run : known | std::views::transform( &known_run_t::m_seen ) )
            if ( run.m_trap == arch::e_trap::none ) {
                ++comes_back;

                kept &= run.m_kept;
                rax += ( run.m_rax.m_known & k_low ) != 0 ? 1U : 0U;
                second += ( run.m_second.m_known & k_low ) != 0 ? 1U : 0U;
            }

        // a register that the function never changes holds something of its caller
        const auto is_undefined{ [ & ]( const std::size_t known_in, const std::size_t r ) {
            return known_in * k_one_in_by_chance < comes_back && !kept.has_gpr( r );
        } };

        const vmprotect::c_callers callers{ image };

        if ( is_undefined( rax, arch::k_win64.result( ) )
             && callers.result_taken( rva ) == vmprotect::e_result::integer )
            return "what it returns";

        if ( is_undefined( second, arch::k_win64.second_result( ) ) && callers.second_taken( rva ) )
            return "its second result";

        return { };
    }

    std::string difference_in_calls(
        const emulation::c_program&          image,
        const emulation::c_program&          after,
        emulation::c_emulator_pool&          new_code,
        const binary::c_rva                  rva,
        const std::span< const known_run_t > known ) {
        std::vector< std::string > different( known.size( ) );
        const auto                 kept{ kept_in( known ) };
        vmprotect::c_callees       callees{ after, &image };
        const auto                 own{ recovery::own_calls_of( callees ) };

        new_code.run( known.size( ), [ & ]( c_emulator& on, const std::size_t i ) {
            const auto run{ run_on( after, on, own, rva, known[ i ].m_input ) };

            different[ i ] = c_run_comparison{ known[ i ], run }.difference( kept );
        } );

        return first_of( std::move( different ) );
    }

    std::string difference_in_what_is_read(
        const emulation::c_program&    image,
        emulation::c_emulator&         explorer,
        const emulation::c_program&    after,
        emulation::c_emulator_pool&    new_code,
        const binary::c_rva            rva,
        const std::span< known_run_t > known,
        const left_over_shown_t&       shown ) {
        return first_of( differences_in_what_is_read( image, explorer, after, new_code, rva, known, shown ) );
    }

    std::vector< std::string > differences_in_what_is_read(
        const emulation::c_program&    image,
        emulation::c_emulator&         explorer,
        const emulation::c_program&    after,
        emulation::c_emulator_pool&    new_code,
        const binary::c_rva            rva,
        const std::span< known_run_t > known,
        const left_over_shown_t&       shown ) {
        vmprotect::c_callees callees{ after, &image };
        return differences_in_what_is_read(
            image, explorer, after, new_code, recovery::own_calls_of( callees ), rva, known, shown );
    }

    std::vector< std::string > differences_in_what_is_read(
        const emulation::c_program&    image,
        emulation::c_emulator&         explorer,
        const emulation::c_program&    after,
        emulation::c_emulator_pool&    new_code,
        const c_emulator::own_calls_t& own,
        const binary::c_rva            rva,
        const std::span< known_run_t > known,
        const left_over_shown_t&       shown ) {
        std::vector< std::string > different( known.size( ) );
        std::vector< seen_run_t >  runs( known.size( ) );
        const auto                 kept{ kept_in( known ) };
        vmprotect::c_callees       callees{ image };
        const auto                 own_before{ recovery::own_calls_of( callees ) };
        c_idle_bytes               idle{ image, explorer, own_before, rva, known };

        const auto unread{ [ & ]( const std::size_t i, const differing_word_t& word ) {
            // it may have been the same in every run and still be a leftover, such as a value the function had in the
            // register before an earlier call
            const auto index{ word.in_register( ) ? std::optional{ word.m_index } : std::nullopt };

            return word.is_passed( ) && idle.contains( known[ i ], word.m_call, index, word.m_at, word.m_bytes )
                     ? word.m_bytes
                     : std::uint64_t{ };
        } };

        new_code.run( known.size( ), [ & ]( c_emulator& on, const std::size_t i ) {
            runs[ i ] = run_on( after, on, own, rva, known[ i ].m_input );

            different[ i ] = difference_but( known[ i ], runs[ i ], kept, [ & ]( const differing_word_t& word ) {
                return unread( i, word );
            } );

            if ( different[ i ].empty( ) || !shown )
                runs[ i ] = { };
        } );

        if ( !shown || std::ranges::all_of( different, &std::string::empty ) )
            return different;

        if ( const auto programs{ shown( ) }; programs.size( ) == 2 ) {
            c_shown_left_over left_over{ programs, rva, known, different };

            for ( std::size_t i{ }; i < known.size( ); ++i ) {
                if ( different[ i ].empty( ) )
                    continue;

                const auto is_unread{ std::bind_front( unread, i ) };

                if ( known[ i ].m_seen.m_by_left_over && left_over.decides( i, runs[ i ] ) ) {
                    different[ i ].clear( );
                    continue;
                }

                different[ i ] = difference_but( known[ i ], runs[ i ], kept, [ & ]( const differing_word_t& word ) {
                    const auto idle_there{ is_unread( word ) };

                    return idle_there != 0 ? idle_there : left_over.copied_bytes( i, known[ i ], word );
                } );
            }
        }

        return different;
    }

} // namespace devmp::devirt::judge
