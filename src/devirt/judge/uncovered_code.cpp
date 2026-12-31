#include "uncovered_code.hpp"

#include <algorithm>
#include <format>
#include <map>
#include <ranges>
#include <set>
#include <string>
#include <utility>

#include "devirt/judge/choose.hpp"
#include "devirt/judge/test_calls.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;

        /// for the new code. the protected function has returned on the same input
        constexpr std::uint64_t k_max_steps{ 1'000'000 };

        /// @brief whether @p value is an address in the frame of a function. the new code has another frame
        [[nodiscard]] bool is_in_frame( const std::uint64_t value ) noexcept {
            const binary::c_address at{ value };

            return c_emulator::in_stack( at ) && at < c_emulator::k_home;
        }

        /// @brief moves @p place, in the frame of the protected function, to the same variable in the frame of the new
        ///        code
        /// @param calls the calls that the new code has made
        /// @return false if the place in the new code is unknown
        [[nodiscard]] bool move_to_new_code(
            emulation::place_t& place, const std::span< const emulation::outside_call_t > calls ) {
            auto& [ at, given ]{ place };

            if ( !is_in_frame( at.value( ) ) && !( given && is_in_frame( given->m_was ) ) )
                return true;

            if ( !given
                 || given->m_call >= calls.size( )
                 || given->m_argument >= calls[ given->m_call ].m_arguments.size( ) )
                return false;

            const auto is{ calls[ given->m_call ].m_arguments[ given->m_argument ] };

            if ( !is_in_frame( is ) )
                return false;

            at += is - given->m_was;
            given->m_was = is;

            return true;
        }

        /// @brief adapts inputs of the protected function to the new code. writes of called functions into the frame go
        ///        to the place where the new code has the variable, or are removed if that is unknown
        [[nodiscard]] std::vector< recovery::scenario_t > for_new_code(
            const placed_code_t& code, c_emulator& emulator, const std::span< const recovery::scenario_t > known ) {
            vmprotect::c_callees                callees{ code.m_program };
            const auto                          own{ recovery::own_calls_of( callees ) };
            std::vector< recovery::scenario_t > out{ known.begin( ), known.end( ) };

            emulator.set_recording( false );

            for ( auto& given : out ) {
                // these are places in the protected code
                given.m_no_return.m_sites.clear( );
                given.m_inner_entries.clear( );
                given.m_taken_frames.clear( );

                const auto run{ recovery::run_with( emulator, own, code.m_rva, given, k_max_steps ) };

                for ( auto& answer : given.m_answers )
                    std::erase_if( answer.m_writes, [ &run ]( emulation::answer_t::write_t& write ) {
                        return !move_to_new_code( write.m_place, run.m_result.m_outside );
                    } );
            }

            return out;
        }

        /// @brief the values that every part of a loop state can have, when the loop is entered and after each round
        class c_loop_states {
        public:
            using values_t = std::set< symbolic::id_t >;

            c_loop_states( const symbolic::c_arena& arena, const model::c_effect_tree& tree ) : m_arena{ arena } {
                for ( const auto& n : tree.nodes( ) )
                    for ( std::size_t k{ }; k < n.m_state.size( ); ++k )
                        m_values[ k ].insert( n.m_state[ k ] );
            }

            /// @brief the values of the part that @p symbol stands for, null if it is no part of a loop state
            [[nodiscard]] const values_t* of( const symbolic::id_t symbol ) const {
                const auto& n{ m_arena.at( symbol ) };
                const auto  part{ n.m_kind == symbolic::e_kind::symbol ? model::state_part( n.m_symbol )
                                                                       : std::nullopt };
                const auto  known{ part ? m_values.find( *part ) : m_values.end( ) };

                return known != m_values.end( ) ? &known->second : nullptr;
            }

            /// @brief what @p value is when the loops are entered. empty if some part of a state in it does not start
            ///        with a constant
            [[nodiscard]] std::vector< std::uint64_t > initial_values( const symbolic::id_t value ) const {
                symbolic::c_walk                                                      walk{ value };
                std::vector< std::pair< std::string, std::vector< std::uint64_t > > > parts{ };
                std::size_t                                                           most{ };

                while ( const auto one{ walk.next( ) } ) {
                    const auto& n{ m_arena.at( *one ) };

                    walk.add_range( symbolic::operands( n ) );

                    if ( const auto* const states{ of( *one ) } ) {
                        auto& numbers{ parts.emplace_back( n.m_symbol, std::vector< std::uint64_t >{ } ).second };

                        for ( const auto state : *states )
                            if ( m_arena.at( state ).m_kind == symbolic::e_kind::constant )
                                numbers.push_back( m_arena.at( state ).m_value );

                        if ( numbers.empty( ) )
                            return { };

                        most = std::max( most, numbers.size( ) );
                    }
                }

                std::vector< std::uint64_t > out{ };

                for ( std::size_t k{ }; k < most; ++k ) {
                    symbolic::bindings_t values{ };

                    for ( const auto& [ name, numbers ] : parts )
                        values.emplace( name, numbers[ std::min( k, numbers.size( ) - 1 ) ] );

                    if ( const auto number{ m_arena.evaluate( value, values ) } )
                        out.push_back( *number );
                }

                return out;
            }

        private:
            const symbolic::c_arena&          m_arena;
            std::map< std::size_t, values_t > m_values{ }; ///< by number of the part
        };

        /// @brief recognizes stack cookies: values computed from an address of the frame that are no address themselves
        class c_guards {
        public:
            c_guards( const symbolic::c_arena& arena, const c_loop_states& states )
                : m_arena{ arena },
                  m_states{ states } {}

            /// @brief whether @p value can be a cookie. a part of a loop state counts with all its values
            [[nodiscard]] bool contain( const symbolic::id_t value ) const {
                symbolic::c_walk walk{ value };

                while ( const auto one{ walk.next( ) } )
                    if ( const auto* const states{ m_states.of( *one ) } )
                        walk.add_range( *states );
                    else if ( is_guard( *one ) )
                        return true;

                return false;
            }

        private:
            [[nodiscard]] bool is_guard( const symbolic::id_t value ) const {
                using enum symbolic::e_kind;

                // an address, with an offset or without
                if ( const auto kind{ m_arena.at( value ).m_kind }; kind == constant || kind == add )
                    return false;

                symbolic::c_walk walk{ value };

                while ( const auto part{ walk.next( ) } ) {
                    const auto& of{ m_arena.at( *part ) };

                    // the VM also uses the complement of an address
                    if ( of.m_kind == constant && ( is_in_frame( of.m_value ) || is_in_frame( ~of.m_value ) ) )
                        return true;

                    if ( of.m_kind != constant )
                        walk.add_range( symbolic::operands( of ) );
                }

                return false;
            }

            const symbolic::c_arena& m_arena;
            const c_loop_states&     m_states;
        };

        /// @brief the place in the frame of the protected function that @p write goes to in the run @p seen, none if
        ///        its pointer does not lead to the frame there
        [[nodiscard]] std::optional< binary::c_address > place_in_frame(
            const emulation::answer_t::write_t& write, const seen_run_t& seen ) {
            const auto& [ at, given ]{ write.m_place };

            const auto* const pointer{ seen.pointer_to( write.m_place ) };

            if ( !given
                 || pointer == nullptr
                 || pointer->m_known != ~std::uint64_t{ }
                 || !is_in_frame( pointer->m_value )
                 || !is_in_frame( given->m_was ) )
                return std::nullopt;

            const auto& call{ seen.m_calls[ given->m_call ] };
            const auto  to{ at + ( pointer->m_value - given->m_was ) };
            const auto  inner{ call.frame_with( binary::c_address{ pointer->m_value } ) };

            if ( !inner )
                return to;

            // the frame of a recursive call has the same layout, so the place counts as if it was in the first one. the
            // frame of any other function is unknown
            return std::ranges::contains( call.m_open, inner->m_end )
                     ? std::optional{ to + ( c_emulator::k_entry_rsp - inner->m_end ) }
                     : std::nullopt;
        }

    } // namespace

    std::expected< emulation::c_program, std::string > program_with(
        const binary::pe::c_file& file, const emulation::c_program& image, const replacement_t& replacement ) {
        const auto alone{ rebuild( file, image, std::span{ &replacement, 1 }, nullptr ) };

        if ( !alone )
            return std::unexpected( alone.error( ) );

        auto after{ emulation::c_program::load( alone->m_file ).and_then( [ & ]( const auto& loaded ) {
            return loaded.with_headers_of( image );
        } ) };

        if ( !after )
            return std::unexpected( std::format( "the file with its code does not load: {}", after.error( ) ) );

        return *std::move( after );
    }

    placed_code_t placed( const emulation::c_program& program, const binary::c_rva rva, const std::size_t code_size ) {
        const auto begin{ program.address_of( program.sections( ).back( ).m_rva ) };

        return { program, rva, { begin, begin + code_size } };
    }

    namespace {

        using memory_t = std::pair< binary::c_address, binary::c_address >; ///< the end is exclusive

        /// @brief the parts of the stack that load @p e may read
        [[nodiscard]] std::vector< memory_t > read_by(
            const symbolic::c_arena& arena, const c_loop_states& states, const model::effect_t& e ) {
            /// a limit for the part of an address that depends on an index
            constexpr std::uint64_t k_farthest{ 0x1000 };

            const auto is_one{ arena.at( e.m_address ).m_kind == symbolic::e_kind::constant };
            const auto reach{ is_one ? std::uint64_t{ e.m_size } : k_farthest };

            std::vector< memory_t > out{ };

            const auto add{ [ &out, in_frame = e.m_in_frame, reach ]( const binary::c_address at ) {
                if ( c_emulator::in_stack( at ) && ( in_frame || at >= c_emulator::k_home ) )
                    out.emplace_back( at, at + reach );
            } };

            // a loop may start with an address below the array and count it up before the first read
            for ( const auto at : states.initial_values( e.m_address ) )
                add( binary::c_address{ at } );

            symbolic::c_walk walk{ e.m_address };

            while ( const auto part{ walk.next( ) } ) {
                const auto& of{ arena.at( *part ) };

                if ( of.m_kind != symbolic::e_kind::constant )
                    walk.add_range( symbolic::operands( of ) );
                else
                    add( binary::c_address{ of.m_value } );
            }

            return out;
        }

    } // namespace

    c_frame_reads::c_frame_reads( const symbolic::c_arena& arena, const model::c_effect_tree& tree ) {
        using node_t = model::c_effect_tree::node_t;

        const c_loop_states states{ arena, tree };
        const c_guards      guards{ arena, states };

        std::set< binary::c_address > read_whole{ };

        for ( const auto& n : tree.nodes( ) ) {
            const auto& e{ n.m_effect };

            if ( n.m_kind == node_t::e_kind::effect
                 && e.m_kind == model::effect_t::e_kind::store
                 && e.m_in_frame
                 && e.m_size == sizeof( std::uint64_t )
                 && guards.contain( e.m_value ) )
                m_guards.push_back( e.m_at );

            if ( n.m_kind == node_t::e_kind::effect && e.m_kind == model::effect_t::e_kind::load ) {
                m_ranges.append_range( read_by( arena, states, e ) );

                if ( e.m_size == sizeof( std::uint64_t ) )
                    read_whole.insert( e.m_at );
            }
        }

        // a word that is never read again is no cookie. code that reports a broken one stores such values too
        std::erase_if( m_guards, [ & ]( const auto at ) { return !read_whole.contains( at ); } );
    }

    bool c_frame_reads::contains( const binary::c_address at, const std::size_t size ) const noexcept {
        return std::ranges::any_of( m_ranges, [ & ]( const auto& range ) {
            return at < range.second && range.first < at + size;
        } );
    }

    std::size_t c_frame_reads::before_guard( const binary::c_address at, const std::size_t size ) const noexcept {
        auto out{ size };

        for ( const auto guard : m_guards )
            if ( at < guard + sizeof( std::uint64_t ) && guard < at + size )
                out = std::min( out, guard > at ? static_cast< std::size_t >( guard - at ) : 0 );

        return out;
    }

    bool c_frame_reads::find_in( const placed_code_t& code, const std::span< const known_run_t > known ) {
        if ( m_ranges.empty( ) )
            return false;

        c_emulator           emulator{ code.m_program };
        vmprotect::c_callees callees{ code.m_program };
        const auto           own{ recovery::own_calls_of( callees ) };

        const auto known_before{ m_moved.size( ) };

        emulator.set_recording( false );

        for ( const auto& [ input, seen ] : known ) {
            const auto run{ recovery::run_with( emulator, own, code.m_rva, input.m_given, k_max_steps ) };

            for ( const auto& [ before, after ] : std::views::zip( seen.m_calls, run.m_result.m_outside ) )
                for ( const auto& [ was, is ] : std::views::zip( before.m_arguments, after.m_arguments ) )
                    if ( was.m_known == ~std::uint64_t{ } && is_in_frame( was.m_value ) && is_in_frame( is ) )
                        m_moved.insert( was.m_value - is );
        }

        return m_moved.size( ) != known_before;
    }

    bool c_frame_reads::contains_new( const binary::c_address at, const std::size_t size ) const noexcept {
        // this part belongs to the caller and does not move
        if ( at >= c_emulator::k_home )
            return contains( at, size );

        return std::ranges::any_of( m_moved, [ & ]( const auto by ) { return contains( at + by, size ); } );
    }

    bool drop_unread_writes( calling_input_t& input, const seen_run_t& seen, const c_frame_reads& reads ) {
        const auto is_read{ [ & ]( const emulation::answer_t::write_t& write ) {
            const auto& given{ write.m_place.m_given };

            if ( !given )
                return !is_in_frame( write.m_place.m_address.value( ) );

            // the run may have missed that call because of a write that should not be there, so nothing is decided yet
            if ( given->m_call >= seen.m_calls.size( ) )
                return true;

            if ( given->m_argument >= seen.m_calls[ given->m_call ].m_arguments.size( ) )
                return false;

            // a pointer to memory outside of the frame
            if ( !is_in_frame( given->m_was ) )
                return true;

            const auto to{ place_in_frame( write, seen ) };

            return to && reads.contains( *to, write.m_bytes.size( ) );
        } };

        std::size_t dropped{ };

        for ( auto& answer : input.m_given.m_answers )
            dropped += std::erase_if( answer.m_writes, [ & ]( const auto& write ) { return !is_read( write ); } );

        return dropped != 0;
    }

    bool keep_guards( calling_input_t& input, const seen_run_t& seen, const c_frame_reads& reads ) {
        auto shortened{ false };

        for ( auto& answer : input.m_given.m_answers ) {
            for ( auto& write : answer.m_writes )
                if ( const auto to{ place_in_frame( write, seen ) } ) {
                    const auto size{ write.m_bytes.size( ) };

                    write.m_bytes.resize( reads.before_guard( *to, size ) );

                    shortened = shortened || write.m_bytes.size( ) != size;
                }

            std::erase_if( answer.m_writes, []( const auto& write ) { return write.m_bytes.empty( ); } );
        }

        return shortened;
    }

    std::vector< known_run_t > runs_of_uncovered_code(
        const emulation::c_program&                   image,
        c_emulator&                                   explorer,
        emulation::c_emulator_pool&                   oracles,
        const placed_code_t&                          code,
        const std::span< const recovery::scenario_t > known,
        const calling_input_t&                        like,
        c_frame_reads                                 reads,
        const left_over_shown_t&                      shown,
        diagnostics::c_journal&                       log ) {
        c_emulator emulator{ code.m_program };
        const auto seeds{ for_new_code( code, emulator, known ) };

        const auto may_write{ [ &reads ]( const binary::c_address at, const std::size_t size ) {
            return reads.contains_new( at, size );
        } };

        std::vector< calling_input_t > inputs{ };
        std::vector< known_run_t >     out{ };

        // writes into the frame are left out as long as the frame of the new code is unknown. a run found here may be
        // the first to pass a pointer into it, then the search starts again
        do {
            auto found{ recovery::inputs_reaching(
                code.m_program, emulator, code.m_rva, code.m_range, seeds, may_write, log ) };

            inputs.clear( );
            inputs.reserve( found.size( ) );

            for ( auto& given : found ) {
                auto& input{ inputs.emplace_back( like ) };

                given.m_no_return     = like.m_given.m_no_return;
                given.m_inner_entries = like.m_given.m_inner_entries;
                given.m_taken_frames  = like.m_given.m_taken_frames;
                given.forget_numbered_calls( );
                input.m_given = std::move( given );
            }

            out = watch_calls( image, oracles, code.m_rva, inputs );
        } while ( reads.find_in( code, out ) );

        watch_without( image, oracles, code.m_rva, out, [ & ]( calling_input_t& input, const seen_run_t& seen ) {
            const auto dropped{ drop_unread_writes( input, seen, reads ) };
            const auto past{ drop_writes_past_taken( input, seen ) };

            return keep_guards( input, seen, reads ) || dropped || past;
        } );

        const auto came_back{ out.size( ) };

        if ( !out.empty( ) ) {
            emulation::c_emulator_pool there{ image, emulation::side_pool_size( ), emulation::e_call_mode::elsewhere };

            leave_out_dependent( image, there, explorer, code.m_rva, out, shown );
        }

        log.debug(
            "judge, uncovered code: {} input(s) found, the protected function comes back on {}, {} of them say "
            "something",
            inputs.size( ), came_back, out.size( ) );

        return out;
    }

    std::expected< void, std::string > judge_uncovered_code(
        const binary::pe::c_file&   file,
        const emulation::c_program& image,
        c_emulator&                 explorer,
        emulation::c_emulator_pool& oracles,
        chosen_code_t&              code,
        diagnostics::c_journal&     log ) {
        const auto rva{ code.m_replacement.m_rva };
        const auto program{ program_with( file, image, code.m_replacement ) };

        if ( !program )
            return std::unexpected( program.error( ) );

        const auto where{ placed( *program, rva, code.m_replacement.m_code.m_code_size ) };
        auto       known{ code.m_calls
                          | std::views::transform( []( const known_call_t& c ) {
                          return recovery::scenario_t{ .m_arguments = c.m_arguments,
                                                       .m_scratch   = c.m_page,
                                                       .m_variables = { c.m_variables.begin( ), c.m_variables.end( ) },
                                                       .m_junk      = { .m_seed = c.m_junk } };
                            } )
                          | std::ranges::to< std::vector >( ) };

        // code that can go back to the VM has paths that are not worth reaching
        if ( !code.m_replacement.m_can_refuse && code.m_left_out.empty( ) ) {
            auto       runs{ runs_of_uncovered_code( image, explorer, oracles, where, known, { }, { }, { }, log ) };
            const auto kept{ kept_by( code.m_calls ) };

            for ( auto& run : runs ) {
                // a caller cannot count on registers that some other run changes
                run.m_seen.m_kept &= kept;
                known.push_back( run.m_input.m_given );
            }

            emulation::c_emulator_pool new_code{ *program, 1, emulation::e_call_mode::elsewhere };

            if ( const auto d{ difference_in_what_is_read( image, explorer, *program, new_code, rva, runs ) };
                 !d.empty( ) )
                return std::unexpected( "its code differs: " + d );

            code.m_judged += runs.size( );
            code.m_runs = std::move( runs );
        }

        code.m_reach = reach_of( where, known, log ).m_reach;

        return { };
    }

    reached_by_t reach_of(
        const placed_code_t& code, const std::span< const recovery::scenario_t > inputs, diagnostics::c_journal& log ) {
        c_emulator               emulator{ code.m_program };
        recovery::c_reached_code reached{ code.m_program, code.m_range };
        vmprotect::c_callees     callees{ code.m_program };
        const auto               own{ recovery::own_calls_of( callees ) };

        std::vector< std::size_t > by{ };

        for ( std::size_t i{ }; i < inputs.size( ) && !reached.is_whole( ); ++i ) {
            emulator.set_recording( true );

            const auto run{ recovery::run_with( emulator, own, code.m_rva, inputs[ i ], k_max_steps ) };

            if ( reached.add( run.m_result ) != 0 )
                by.push_back( i );
        }

        if ( const auto missing{ reached.missing( ) }; !missing.empty( ) ) {
            constexpr std::size_t k_shown{ 12 };
            std::string           text{ };

            for ( const auto at : missing | std::views::take( k_shown ) )
                text += std::format( " {:#x}", at - code.m_range.m_begin );

            log.debug(
                "judge, uncovered code: nothing comes to {} piece(s) of the code, the first at{}", missing.size( ),
                text );
        }

        return { { reached.reached( ), reached.count( ) }, std::move( by ) };
    }

} // namespace devmp::devirt::judge
