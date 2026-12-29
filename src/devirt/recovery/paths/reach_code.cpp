#include "reach_code.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <expected>
#include <map>
#include <optional>
#include <ranges>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/memory.hpp"
#include "devirt/recovery/paths/call_conditions.hpp"
#include "devirt/recovery/paths/lent_memory.hpp"
#include "devirt/recovery/paths/read_run.hpp"
#include "devirt/recovery/paths/run_end.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "random.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using arch::x64::e_control_flow;
        using emulation::c_emulator;
        using symbolic::bindings_t;

        using arch::k_word;

        /// @brief the instruction at @p at, none if that is outside the image or no code
        [[nodiscard]] std::optional< arch::x64::instruction_t > code_at(
            const emulation::c_program& image, const binary::c_address at ) {
            const auto rva{ image.rva_of( at ) };

            if ( !rva )
                return std::nullopt;

            return vmprotect::instruction_at( image, *rva );
        }

        /// @brief whether @p i only fills a gap or marks code that is never reached
        [[nodiscard]] bool is_filler( const std::span< const std::uint8_t > bytes, const arch::x64::instruction_t& i ) {
            using enum arch::e_trap;

            const auto trap{ arch::x64::trap_of( bytes ) };

            return i.m_mnemonic == arch::x64::e_mnemonic::nop || trap == undefined || trap == breakpoint;
        }

        /// @brief the side of a branch, or of a jump through a table, that one run did not take
        struct side_t {
            std::size_t       m_decision{ }; ///< index of the condition in the path of the run
            binary::c_address m_branch{ };
            binary::c_address m_to{ };    ///< null for a table: any entry that no run took
            std::size_t       m_place{ }; ///< number of its place_t
            bool              m_tried{ };

            [[nodiscard]] bool is_table( ) const noexcept { return m_to == binary::c_address{ }; }
        };

        struct taken_t {
            binary::c_address m_branch{ };
            binary::c_address m_to{ };

            [[nodiscard]] auto operator<=>( const taken_t& ) const = default;
        };

        /// @brief a side of a branch, together with the branch before it: how one gets there matters too
        struct place_t {
            binary::c_address m_before{ };
            binary::c_address m_branch{ };
            binary::c_address m_to{ };

            [[nodiscard]] auto operator<=>( const place_t& ) const = default;
        };

        /// @brief a run that showed something new
        struct explored_run_t {
            recorded_run_t                m_run{ };
            symbolic::replacements_t      m_own{ }; ///< see c_code_search::own_words
            std::vector< symbolic::id_t > m_path{ };
            std::vector< side_t >         m_sides{ };
        };

        /// @brief looks for inputs that reach every instruction of the new code
        /// @note the new code is run, not the protected one, because it is hundreds of times shorter. what the
        ///       protected function does on such an input is for the judge to find out
        class c_code_search {
        public:
            c_code_search(
                const emulation::c_program&    image,
                c_emulator&                    emulator,
                const c_emulator::own_calls_t& own,
                const binary::c_rva            rva,
                const code_range_t&            range,
                const may_write_t&             may_write,
                diagnostics::c_journal&        log )
                : m_image{ image },
                  m_emulator{ emulator },
                  m_own{ own },
                  m_rva{ rva },
                  m_range{ range },
                  m_may_write{ may_write },
                  m_log{ log },
                  m_reached{ image, range } {}

            [[nodiscard]] std::vector< scenario_t > search( const std::span< const scenario_t > known ) {
                for ( const auto& given : known )
                    learn_no_return( given );

                for ( const auto& given : known )
                    begin_with( given );

                // a run much longer than all of these is most likely stuck in a loop
                m_max_steps = std::clamp( k_times_longest * m_longest, k_min_steps, k_max_steps );

                const auto before{ m_reached.reached( ) };

                m_steps = 0;

                while ( !is_over( ) ) {
                    take_unseen_sides( );

                    if ( !take_seen_side( ) )
                        break;
                }

                m_log.debug(
                    "reach: {} of {} instruction(s), {} before; {} run(s) of {} step(s), {} new input(s)",
                    m_reached.reached( ), m_reached.count( ), before, m_runs, m_steps, m_found.size( ) );

                return std::move( m_found );
            }

        private:
            static constexpr std::uint64_t k_max_steps{ 200'000 }; ///< of one run
            static constexpr std::uint64_t k_min_steps{ 20'000 };  ///< that every run may take in any case
            static constexpr std::uint64_t k_times_longest{ 4 };
            static constexpr std::uint64_t k_max_steps_in_all{ 4'000'000 };
            static constexpr std::size_t   k_max_explored{ 1000 };
            static constexpr std::size_t   k_max_in_vain{ 300 }; ///< attempts in a row that showed nothing
            static constexpr std::size_t   k_max_tries{ 12 };    ///< of one branch
            static constexpr std::size_t   k_max_entries{ 64 };  ///< of one table
            static constexpr std::size_t   k_max_of_a_place{ 4 };

            [[nodiscard]] bool is_over( ) const {
                return m_reached.is_whole( ) || m_steps > k_max_steps_in_all || m_explored.size( ) >= k_max_explored;
            }

            /// @brief remembers by its place which call did not come back. @p given only has the number of that call,
            ///        and on another input the number is another
            void learn_no_return( const scenario_t& given ) {
                m_no_return.m_names.insert_range( given.m_no_return.m_names );

                if ( given.m_no_return.m_call == 0 )
                    return;

                const auto done{ m_again( given ) };

                if ( done.m_fault.m_trap == arch::e_trap::no_return && !done.m_result.m_outside.empty( ) )
                    m_no_return.m_sites.insert( emulation::site_of( done.m_result.m_outside.back( ) ) );
            }

            /// @brief runs an input that is known already. if it ended at a null pointer, the same with memory there
            ///        may get further
            void begin_with( scenario_t given ) {
                given.m_no_return = m_no_return;

                const auto was{ m_reached.reached( ) };
                const auto ended{ run( given, e_pointers::as_given ) };

                if ( ended == e_ended::failed || ( ended == e_ended::at_null && m_reached.reached( ) != was ) )
                    find( given );
            }

            /// @brief runs @p given and gives memory to its null pointers where needed. true if that reached new code,
            ///        and then the input is one of the results
            bool find( const scenario_t& given ) {
                const auto was{ m_reached.reached( ) };

                if ( run( given, e_pointers::followed ) == e_ended::failed )
                    std::ignore = run( given, e_pointers::as_given );

                if ( m_reached.reached( ) == was )
                    return false;

                m_found.push_back( m_last_input );

                return true;
            }

            enum class e_pointers : std::uint8_t {
                as_given, ///< a bad pointer ends the run
                followed, ///< every pointer gets memory
            };

            enum class e_ended : std::uint8_t {
                well,
                at_null,
                failed, ///< nothing can be learned from it
            };

            /// @brief runs @p given and keeps the run if it showed something new. m_last_input is what it got in the
            ///        end
            [[nodiscard]] e_ended run( scenario_t given, const e_pointers pointers ) {
                constexpr std::size_t k_max_followed{ 64 };

                for ( std::size_t followed{ }; followed <= k_max_followed; ++followed ) {
                    ++m_runs;

                    m_emulator.set_recording( true );

                    const auto done{ run_with( m_emulator, m_own, m_rva, given, m_max_steps ) };
                    const auto trap{ trap_of( done ) };

                    m_steps += done.m_result.m_steps.size( );

                    if ( done.m_result.m_steps.empty( ) || done.m_fault.m_kind == emulation::e_fault::step_limit )
                        return e_ended::failed;

                    m_longest = std::max< std::uint64_t >( m_longest, done.m_result.m_steps.size( ) );

                    const auto at_null{ is_access( trap ) };
                    const auto is_end{
                        done.m_error.empty( )
                        || ( trap != arch::e_trap::none && ( !at_null || pointers == e_pointers::as_given ) ) };

                    auto read{ m_reader.read( done, given, m_heads, { }, failed_access( done.m_fault ) ) };
                    auto recorded{ recorded_run( read, done, given ) };
                    auto own{ own_words( recorded ) };

                    if ( is_end ) {
                        const auto is_new{ m_reached.add( done.m_result ) != 0 };

                        add( std::move( recorded ), std::move( own ), std::move( read ), done, is_new );
                        return at_null ? e_ended::at_null : e_ended::well;
                    }

                    if ( pointers == e_pointers::as_given )
                        return e_ended::failed;

                    auto other{ follow(
                        m_arena, m_conditions, m_image, recorded, done.m_fault, in_place( own, read.m_end ),
                        m_again ) };

                    if ( !other )
                        return e_ended::failed;

                    given = *std::move( other );
                }

                return e_ended::failed;
            }

            /// @brief keeps the run if it @p is_new, which means it reached new code, or if two branches follow each
            ///        other in it as in no run before
            /// @note only branches that depend on an input count. they are enough to tell the states of a parser apart
            void add(
                recorded_run_t               recorded,
                symbolic::replacements_t     own,
                read_run_t                   read,
                const c_emulator::partial_t& done,
                bool                         is_new ) {
                fix_frame_reads( m_arena, m_image, recorded, e_kept_words::all );

                // words of the frame that no called function can have written are the code's own business
                for ( auto& answer : recorded.m_given.m_answers )
                    std::erase_if( answer.m_writes, [ this ]( const emulation::answer_t::write_t& w ) {
                        return is_in_frame( w.m_place.m_address )
                            && !m_may_write( w.m_place.m_address, w.m_bytes.size( ) );
                    } );

                m_last_input = recorded.m_given;

                explored_run_t run{ .m_run  = std::move( recorded ),
                                    .m_own  = std::move( own ),
                                    .m_path = std::move( read.m_walk.m_path ) };

                taken_t before{ };

                for ( std::size_t k{ }; k < run.m_path.size( ); ++k )
                    if ( auto side{ other_side( run.m_path[ k ], read.m_walk.m_path_steps[ k ], done ) } ) {
                        side->m_decision = k;
                        side->m_place =
                            m_places.try_emplace( { before.m_branch, side->m_branch, side->m_to }, m_places.size( ) )
                                .first->second;

                        const taken_t taken{ side->m_branch,
                                             done.m_result.m_steps.address( read.m_walk.m_path_steps[ k ] + 1 ) };

                        is_new = m_pairs.emplace( before, taken ).second || is_new;
                        before = taken;

                        if ( side->is_table( ) )
                            note_entry( side->m_branch, run.m_path[ k ] );

                        run.m_sides.push_back( *side );
                    }

                m_taken.resize( m_places.size( ) );

                if ( is_new )
                    m_explored.push_back( std::move( run ) );
            }

            void note_entry( const binary::c_address table, const symbolic::id_t is_it ) {
                if ( auto& entries{ m_entries[ table ] }; !std::ranges::contains( entries, is_it ) )
                    entries.push_back( is_it );
            }

            /// @brief the side that @p run did not take when it decided @p condition at @p step. none if no branch of
            ///        the new code decides it
            [[nodiscard]] std::optional< side_t > other_side(
                const symbolic::id_t condition, const std::size_t step, const c_emulator::partial_t& run ) const {
                const auto& steps{ run.m_result.m_steps };

                if ( step + 1 >= steps.size( ) || !m_range.contains( steps.address( step ) ) )
                    return std::nullopt;

                const auto at{ steps.address( step ) };
                const auto i{ code_at( m_image, at ) };

                if ( !i || m_arena.at( condition ).m_kind == symbolic::e_kind::constant )
                    return std::nullopt;

                if ( i->m_flow == e_control_flow::conditional_branch ) {
                    const auto next{ at + i->m_length };
                    const auto far{ next + static_cast< std::uint64_t >( i->m_operands.front( ).m_immediate ) };

                    return side_t{ .m_branch = at, .m_to = steps.address( step + 1 ) == next ? far : next };
                }

                return is_of_a_table( condition ) ? std::optional{ side_t{ .m_branch = at } } : std::nullopt;
            }

            /// @brief whether @p condition fixes an address in read-only memory of the image, as a read from a jump
            ///        table does. the new code keeps its tables next to it, in the section of the code
            [[nodiscard]] bool is_of_a_table( const symbolic::id_t condition ) const {
                const auto address{ symbolic::fact_of( m_arena, condition ) };
                const auto rva{ address ? m_image.rva_of( binary::c_address{ address->m_value } ) : std::nullopt };

                const auto* const section{ rva ? m_image.section_at( *rva ) : nullptr };

                return section != nullptr && !section->variable( );
            }

            /// @brief tries every side whose code no run has reached, also those of the runs made on the way
            void take_unseen_sides( ) {
                for ( ; m_run < m_explored.size( ) && !is_over( ); ++m_run, m_side = 0 )
                    for ( ; m_side < m_explored[ m_run ].m_sides.size( ) && !is_over( ); ++m_side ) {
                        auto& side{ m_explored[ m_run ].m_sides[ m_side ] };

                        if ( !side.is_table( ) && m_reached.contains( side.m_to ) )
                            continue;

                        if ( ++m_tries[ side.m_branch ] > ( side.is_table( ) ? k_max_entries : k_max_tries ) )
                            continue;

                        side.m_tried = true;

                        if ( take( m_run, m_side ) )
                            m_in_vain = 0;
                    }
            }

            /// @brief tries a side whose code was reached, but from elsewhere: what comes after it may differ. the
            ///        place tried least comes first
            /// @return false if none is left, or if too many attempts in a row were in vain
            [[nodiscard]] bool take_seen_side( ) {
                auto        least{ k_max_of_a_place };
                std::size_t run{ };
                std::size_t side{ };

                for ( std::size_t r{ }; r < m_explored.size( ); ++r )
                    for ( std::size_t s{ }; s < m_explored[ r ].m_sides.size( ); ++s )
                        if ( const auto& candidate{ m_explored[ r ].m_sides[ s ] };
                             !candidate.m_tried && m_taken[ candidate.m_place ] < least ) {
                            least = m_taken[ candidate.m_place ];
                            run   = r;
                            side  = s;
                        }

                if ( least == k_max_of_a_place || m_in_vain == k_max_in_vain )
                    return false;

                auto& chosen{ m_explored[ run ].m_sides[ side ] };

                chosen.m_tried = true;
                ++m_taken[ chosen.m_place ];

                m_in_vain = take( run, side ) ? 0 : m_in_vain + 1;

                return true;
            }

            /// @brief makes runs that follow run @p run up to side @p side and then go there. for a table, to one entry
            ///        after another. true if one of them reached new code
            [[nodiscard]] bool take( const std::size_t run, const std::size_t side ) {
                const auto is_table{ m_explored[ run ].m_sides[ side ].is_table( ) };

                for ( std::size_t i{ }; i < ( is_table ? k_max_entries : 1 ); ++i ) {
                    const auto conditions{ conditions_to( m_explored[ run ], m_explored[ run ].m_sides[ side ] ) };

                    if ( conditions.empty( ) )
                        return false;

                    const auto inputs{ inputs_for( m_explored[ run ].m_run, conditions ) };

                    if ( std::ranges::any_of( inputs, [ & ]( const auto& values ) {
                             return find( with_values( m_arena, m_image, m_explored[ run ].m_run, values ) );
                         } ) )
                        return true;

                    // nothing new behind this entry, so try the next one
                    if ( inputs.empty( ) || !is_table || !leave_out_entry( run, side, inputs.front( ) ) )
                        return false;
                }

                return false;
            }

            /// @brief counts the entry of a table that @p values lead to as seen. false if it is not known which one
            [[nodiscard]] bool leave_out_entry(
                const std::size_t run, const std::size_t side, const bindings_t& values ) {
                const auto& from{ m_explored[ run ] };
                const auto  address{ m_arena.at( from.m_path[ from.m_sides[ side ].m_decision ] ).m_a };

                auto all{ values };

                all.insert( from.m_run.m_values.begin( ), from.m_run.m_values.end( ) );

                symbolic::c_arena::eval_memo_t memo{ };

                const auto over{ over_inputs( from, address ) };
                const auto at{ over ? m_arena.evaluate( *over, all, memo ) : std::nullopt };

                if ( at )
                    note_entry(
                        from.m_sides[ side ].m_branch,
                        m_arena.compare( symbolic::e_kind::cmp_eq, address, m_arena.constant( *at, k_word ) ) );

                return at.has_value( );
            }

            /// @brief the conditions for following @p run up to @p side and going there, as far as they are connected
            ///        to that side. empty if the side depends on an unknown value
            [[nodiscard]] std::vector< symbolic::id_t > conditions_to( const explored_run_t& run, const side_t& side ) {
                const auto decided{ over_inputs( run, run.m_path[ side.m_decision ] ) };

                if ( !decided )
                    return { };

                std::vector< symbolic::id_t > out{ };

                for ( std::size_t k{ }; k < side.m_decision; ++k )
                    if ( const auto c{ over_inputs( run, run.m_path[ k ] ) };
                         c && m_arena.at( *c ).m_kind != symbolic::e_kind::constant )
                        out.push_back( m_conditions.plain( *c ) );

                if ( side.is_table( ) ) {
                    const auto address{ m_arena.at( run.m_path[ side.m_decision ] ).m_a };

                    for ( const auto entry : m_entries[ side.m_branch ] )
                        if ( const auto is_it{ over_inputs( run, entry ) };
                             is_it && m_arena.at( entry ).m_a == address )
                            out.push_back( m_conditions.negation( *is_it ) );

                    out.push_back( m_conditions.negation( *decided ) );
                }
                else {
                    out.push_back( m_conditions.negation( m_conditions.plain( *decided ) ) );
                }

                return m_conditions.related_to_last( out );
            }

            [[nodiscard]] static bool is_in_frame( const binary::c_address at ) noexcept {
                return c_emulator::in_stack( at ) && at < c_emulator::k_stack_arguments;
            }

            /// @brief what @p run read from its frame where no called function can have written: by the symbol of the
            ///        read, what the code had stored there, or the value of that run if it stored nothing
            [[nodiscard]] symbolic::replacements_t own_words( const recorded_run_t& run ) {
                symbolic::replacements_t out{ };
                arch::x64::c_memory      frame{ };

                for ( const auto& e : run.m_effects ) {
                    if ( !e.m_in_frame || e.m_value == symbolic::k_none )
                        continue;

                    if ( e.m_kind == model::effect_t::e_kind::store ) {
                        frame.store( e.m_at, in_place( out, e.m_value ), e.m_size );
                    }
                    else if ( e.m_kind == model::effect_t::e_kind::load && !m_may_write( e.m_at, e.m_size ) ) {
                        const auto& name{ m_arena.at( e.m_value ).m_symbol };
                        const auto  stored{ frame.load( m_arena, e.m_at, e.m_size ) };

                        if ( stored != symbolic::k_none )
                            out.emplace( name, m_arena.extract( stored, e.m_size ) );
                        else if ( const auto was{ run.m_values.find( name ) }; was != run.m_values.end( ) )
                            out.emplace( name, m_arena.constant( was->second, e.m_size ) );
                    }
                }

                return out;
            }

            /// @brief @p e with the words of @p own put in
            [[nodiscard]] symbolic::id_t in_place( const symbolic::replacements_t& own, const symbolic::id_t e ) {
                std::unordered_map< symbolic::id_t, symbolic::id_t > memo{ };

                return own.empty( ) || e == symbolic::k_none ? e : m_arena.substitute( e, own, memo );
            }

            /// @brief @p condition of @p run in terms of its inputs. what is no input, like a register that a called
            ///        function may change, gets the value it had. none if that is not known
            [[nodiscard]] std::optional< symbolic::id_t > over_inputs(
                const explored_run_t& run, const symbolic::id_t condition ) {
                const auto              over{ in_place( run.m_own, condition ) };
                std::set< std::string > names{ };

                m_arena.collect_symbols( over, names );

                symbolic::replacements_t known{ };

                for ( const auto& name : names ) {
                    if ( width_of_input( name ) )
                        continue;

                    const auto value{ run.m_run.m_values.find( name ) };

                    if ( value == run.m_run.m_values.end( ) )
                        return std::nullopt;

                    known.emplace( name, m_arena.constant( value->second, k_word ) );
                }

                return in_place( known, over );
            }

            /// @brief values near those of @p run that make @p conditions hold, from the solver, or by trying if they
            ///        are too hard for it
            [[nodiscard]] std::vector< bindings_t > inputs_for(
                const recorded_run_t& run, const std::vector< symbolic::id_t >& conditions ) {
                if ( auto solved{ m_conditions.solve_near( conditions, run.m_values, run.m_given.m_pointers ) } )
                    return *std::move( solved );

                std::vector< bindings_t > out{ };

                if ( auto tried{ tried_for( run, conditions ) } )
                    out.push_back( *std::move( tried ) );

                return out;
            }

            [[nodiscard]] std::optional< bindings_t > tried_for(
                const recorded_run_t& run, const std::vector< symbolic::id_t >& conditions ) {
                constexpr std::size_t k_max{ 1500 };
                constexpr std::size_t k_bytes{ 256 };

                std::set< std::string > names{ };

                for ( const auto c : conditions )
                    m_arena.collect_symbols( c, names );

                // a single byte has few enough values to try them all
                const auto is_byte{ names.size( ) == 1 && width_of_input( *names.begin( ) ) == 1 };

                for ( std::size_t i{ }; i < ( is_byte ? k_bytes : k_max ); ++i ) {
                    auto values{ run.m_values };

                    for ( const auto& name : names )
                        if ( const auto width{ width_of_input( name ) } ) {
                            auto& value{ values[ name ] };

                            value = ( is_byte ? i : other_than( value ) ) & symbolic::width_mask( *width );
                        }

                    symbolic::c_arena::eval_memo_t memo{ };

                    if ( std::ranges::all_of( conditions, [ & ]( const auto c ) {
                             return m_arena.evaluate( c, values, memo ).value_or( 0 ) != 0;
                         } ) )
                        return values;
                }

                return std::nullopt;
            }

            /// @brief a digit, a character, any number, a neighbour of @p was, or @p was itself
            [[nodiscard]] std::uint64_t other_than( const std::uint64_t was ) {
                switch ( m_random( ) % 6 ) {
                    case 0:  return m_random( ) % 16;
                    case 1:  return m_random( ) % 256;
                    case 2:  return m_random( );
                    case 3:  return m_random( ) % 2 == 0 ? was + 1 : was - 1;
                    default: return was;
                }
            }

            const emulation::c_program&    m_image;
            c_emulator&                    m_emulator;
            const c_emulator::own_calls_t& m_own;
            binary::c_rva                  m_rva{ };
            code_range_t                   m_range{ };
            const may_write_t&             m_may_write;
            diagnostics::c_journal&        m_log;

            symbolic::c_arena m_arena{ };
            c_run_reader      m_reader{ m_arena, m_image };
            c_call_conditions m_conditions{ m_arena, { .m_diagram = 200'000, .m_plain = 50'000'000 } };
            replay::c_heads   m_heads{ }; ///< stays empty: loops are not cut
            c_random          m_random{ m_rva.value( ) };

            run_again_t m_again{ [ this ]( const scenario_t& given ) {
                m_emulator.set_recording( false );

                return run_with( m_emulator, m_own, m_rva, given, m_max_steps );
            } };

            c_reached_code                m_reached;
            std::vector< explored_run_t > m_explored{ };
            std::vector< scenario_t >     m_found{ };
            emulation::no_return_t        m_no_return{ };
            scenario_t                    m_last_input{ }; ///< of the last run that ended
            std::uint64_t                 m_steps{ };
            std::uint64_t                 m_max_steps{ k_max_steps };
            std::uint64_t                 m_longest{ }; ///< of the runs that ended
            std::size_t                   m_runs{ };

            // take_unseen_sides goes on from here
            std::size_t m_run{ };
            std::size_t m_side{ };
            std::size_t m_in_vain{ };

            std::set< std::pair< taken_t, taken_t > > m_pairs{ }; ///< branches that followed each other in a run

            std::map< place_t, std::size_t > m_places{ }; ///< numbered in the order they were seen
            std::vector< std::size_t >       m_taken{ };  ///< by the number of the place, how often it was tried

            std::map< binary::c_address, std::vector< symbolic::id_t > > m_entries{ }; ///< of each table, those seen
            std::unordered_map< binary::c_address, std::size_t >         m_tries{ };
        };

    } // namespace

    c_reached_code::c_reached_code( const emulation::c_program& image, const code_range_t& range ) {
        for ( auto at{ range.m_begin }; at < range.m_end; ) {
            const auto i{ code_at( image, at ) };
            const auto rva{ image.rva_of( at ) };

            if ( i && rva && !is_filler( image.mapped( ).subspan( rva->value( ) ), *i ) )
                m_all.insert( at );

            at += i ? i->m_length : 1;
        }
    }

    std::size_t c_reached_code::add( const emulation::call_result_t& run ) {
        const auto before{ m_reached.size( ) };

        for ( std::size_t i{ }; i < run.m_steps.size( ); ++i )
            if ( const auto at{ run.m_steps.address( i ) }; !m_reached.contains( at ) && m_all.contains( at ) )
                m_reached.insert( at );

        return m_reached.size( ) - before;
    }

    std::vector< binary::c_address > c_reached_code::missing( ) const {
        std::vector< binary::c_address > out{ };
        auto                             is_known{ true };

        for ( const auto at : m_all ) {
            const auto is_here{ contains( at ) };

            if ( is_known && !is_here )
                out.push_back( at );

            is_known = is_here;
        }

        return out;
    }

    std::vector< scenario_t > inputs_reaching(
        const emulation::c_program&         image,
        c_emulator&                         emulator,
        const binary::c_rva                 rva,
        const code_range_t&                 range,
        const std::span< const scenario_t > known,
        const may_write_t&                  may_write,
        diagnostics::c_journal&             log ) {
        vmprotect::c_callees callees{ image };
        const auto           own{ own_calls_of( callees ) };
        return c_code_search{ image, emulator, own, rva, range, may_write, log }.search( known );
    }

} // namespace devmp::devirt::recovery
