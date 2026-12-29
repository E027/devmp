#include "analysis.hpp"

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <tuple>
#include <unordered_map>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/bytes.hpp"
#include "devirt/function/calls.hpp"
#include "devirt/recovery/measure.hpp"
#include "devirt/replay/replay.hpp"
#include "devirt/vmprotect/handlers.hpp"
#include "diagnostics/environment.hpp"
#include "diagnostics/profile.hpp"
#include "emulation/call_spec.hpp"

namespace devmp::devirt::function {

    namespace {

        using emulation::c_emulator;
        using recovery::refusal_t;

        using names_t    = std::set< std::string >;
        using analyzed_t = std::expected< std::unique_ptr< analysis_t >, refusal_t >;

        constexpr const auto&   k_argument_names{ arch::k_win64.register_names( ) };
        constexpr std::size_t   k_registers{ k_argument_names.size( ) };
        constexpr std::uint64_t k_longer{ 0x10 }; ///< past any length a first call has

        [[nodiscard]] std::string buffer_name( const binary::c_address address ) {
            return std::format( "buf_{:x}", c_emulator::scratch_offset( address ) );
        }

        /// @brief whether @p address is in writable data of @p image
        [[nodiscard]] bool in_variables( const emulation::c_program& image, const binary::c_address address ) {
            const auto* const section{ image.section_of( address ) };

            return section != nullptr && section->variable( );
        }

        /// @brief the input for the @p size bytes at @p address of an argument on the caller's stack, at a small value
        [[nodiscard]] replay::data_input_t stack_input( const binary::c_address address, const std::uint8_t size ) {
            const auto index{ c_emulator::stack_argument( address ) };
            const auto into{ address - c_emulator::stack_argument_address( index ) };

            auto name{ arch::k_win64.name_of( index ) };

            if ( into != 0 )
                name += std::format( "_{}", into );

            return { address, size, small_value( index ), std::move( name ) };
        }

        /// @brief the input for read @p m (of an argument on the stack, a word of the set-up page @p scratch, or of the
        ///        image's data), at the value it has there
        [[nodiscard]] replay::data_input_t input_of(
            const model::memory_input_t&          m,
            const emulation::c_program&           image,
            const std::span< const std::uint8_t > scratch ) {
            if ( c_emulator::is_stack_argument( m.m_address ) )
                return stack_input( m.m_address, m.m_size );

            if ( c_emulator::in_scratch( m.m_address ) )
                return {
                    m.m_address, m.m_size,
                    binary::read_number( scratch, c_emulator::scratch_offset( m.m_address ), m.m_size ).value_or( 0 ),
                    buffer_name( m.m_address ) };

            return { m.m_address, m.m_size, image.read_number( m.m_address, m.m_size ).value_or( 0 ),
                     std::format( "glob_{:x}", m.m_address - image.base( ) ) };
        }

        /// @brief the names of @p names, space separated
        [[nodiscard]] std::string joined( const names_t& names ) {
            return std::ranges::to< std::string >( names | std::views::join_with( ' ' ) );
        }

        /// @brief the inputs an exploration knows by name, with their values in the first call
        class c_named {
        public:
            explicit c_named( recovery::explore_options_t& options ) : m_options{ options } {}

            /// @brief makes argument register @p index an input. registers have to be added in the order of arguments,
            ///        before any word
            void add_register( const std::size_t index, const std::uint64_t value ) {
                m_options.m_inputs.emplace_back( k_argument_names[ index ] );
                m_values.push_back( value );
            }

            void add( replay::data_input_t input ) {
                m_options.m_memory_inputs.push_back( { input.m_address, input.m_size, std::move( input.m_name ) } );
                m_values.push_back( input.m_value );
            }

            [[nodiscard]] const std::vector< std::uint64_t >& values( ) const noexcept { return m_values; }

            /// @brief input @p i as a pointer: a register, an argument on the stack, or a word of the scratch
            [[nodiscard]] object_t pointer_at( const std::size_t i ) const {
                const auto& registers{ m_options.m_inputs };

                if ( i < registers.size( ) )
                    return { .m_argument = arch::k_win64.argument_in( registers[ i ] ).value_or( 0 ) };

                const auto at{ m_options.m_memory_inputs[ i - registers.size( ) ].m_address };

                if ( c_emulator::is_stack_argument( at ) )
                    return { .m_argument = c_emulator::stack_argument( at ) };

                return { .m_cell = at };
            }

        private:
            recovery::explore_options_t& m_options;
            std::vector< std::uint64_t > m_values{ };
        };

        /// @brief the function at an address, to be called and replayed
        struct function_t {
            const emulation::c_program& m_image;
            c_emulator&                 m_emulator;
            binary::c_rva               m_rva{ };
            diagnostics::c_journal&     m_log;
            e_depth                     m_depth{ };
            bool                        m_profile{ };
        };

        /// @brief finds out what the function takes. replays the first call with every register and word it reads
        ///        symbolic, and then calls with other arguments
        class c_first_look {
        public:
            c_first_look( const function_t& f, const analysis_t& e ) : m_f{ f }, m_e{ e } {
                for ( std::size_t i{ }; i < k_registers; ++i )
                    m_varies[ i ] = std::ranges::none_of( e.m_objects, [ i ]( const object_t& o ) {
                        return o.is_argument( i );
                    } );
            }

            /// @brief does the replays. an error if the function does not return
            [[nodiscard]] std::expected< void, refusal_t > look( ) {
                const auto run{ call( m_e.m_arguments ) };

                m_f.m_log.debug(
                    "arguments (from discovery): {}={} {}={} {}={} {}={}", k_argument_names[ 0 ], kind_of( 0 ),
                    k_argument_names[ 1 ], kind_of( 1 ), k_argument_names[ 2 ], kind_of( 2 ), k_argument_names[ 3 ],
                    kind_of( 3 ) );

                if ( !run.m_error.empty( ) )
                    return recovery::not_callable( run.m_error );

                tell( run.m_result );
                name_reads( run.m_result );
                replay_first( run.m_result );

                for ( const auto& o : m_e.m_objects )
                    look_further( o );

                return { };
            }

            /// @brief adds to @p to every argument register that is a number, and the words that the result or a path
            ///        condition depends on. a loop bound may never reach the result, so the path counts too
            /// @param some_null few calls return with a null among the arguments, so the registers keep the values of
            ///        the first call
            /// @note a trace cannot show that a register is not used. the VM computes both sides of a choice and picks
            ///       one, so what the answer depends on is only known once the traces are merged
            void name_found( c_named& to, const bool some_null ) const {
                for ( std::size_t i{ }; i < k_registers; ++i )
                    if ( m_varies[ i ] )
                        to.add_register( i, some_null ? m_e.m_arguments[ i ] : small_value( i ) );

                for ( const auto* const words : { &m_globals, &m_buffer, &m_stack } )
                    for ( const auto& w : *words )
                        if ( is_read( w.m_name ) )
                            to.add( w );
            }

            /// @brief whether argument register @p i is a number: no pointer, null or not
            [[nodiscard]] bool varies( const std::size_t i ) const { return m_varies[ i ]; }

            [[nodiscard]] bool read_by_length( ) const noexcept { return m_read_by_length; }

            /// @brief how many words of the buffers have a name
            [[nodiscard]] std::size_t buffer_words( ) const noexcept { return m_buffer.size( ); }

        private:
            using words_t = std::vector< replay::data_input_t >;

            [[nodiscard]] c_emulator::partial_t call( const std::vector< std::uint64_t >& arguments ) const {
                auto page{ m_e.m_scratch };

                return m_f.m_emulator.call_partial( m_f.m_rva, arguments, first_call_t::k_steps, page );
            }

            [[nodiscard]] std::string_view kind_of( const std::size_t i ) const {
                return m_varies[ i ] ? "integer" : "pointer";
            }

            [[nodiscard]] bool is_read( const std::string& name ) const {
                return m_in_result.contains( name ) || m_in_path.contains( name );
            }

            /// @brief the size of the trace of @p run, and the memory it touched outside its own stack, to the log
            void tell( const emulation::call_result_t& run ) const {
                constexpr std::uint64_t k_max_stack{ 0x100000 };
                const auto              runs{ vmprotect::join( run.m_steps, vmprotect::split( run.m_steps ) ) };
                const auto              entries{ runs
                                                 | std::views::transform( &vmprotect::handler_run_t::m_entry )
                                                 | std::ranges::to< std::set >( ) };

                m_f.m_log.debug(
                    "rax 0x{:x}; {} native steps; {} handler runs; {} distinct handlers", run.m_rax,
                    run.m_steps.size( ), runs.size( ), entries.size( ) );

                const auto                    entry_rsp{ run.m_steps.front( ).rsp( ) };
                std::size_t                   reads{ };
                std::size_t                   writes{ };
                std::size_t                   other_writes{ };
                std::set< binary::c_address > written{ };

                for ( const auto& a : run.m_accesses ) {
                    const auto on_own_stack{ a.m_address < entry_rsp + arch::k_win64.stack_begin( )
                                             && a.m_address + k_max_stack > entry_rsp };

                    if ( c_emulator::in_scratch( a.m_address ) ) {
                        ( a.m_write ? writes : reads )++;

                        if ( a.m_write )
                            written.insert( a.m_address );
                    }
                    else if ( a.m_write && !on_own_stack ) {
                        ++other_writes;
                    }
                }

                m_f.m_log.debug(
                    "memory: scratch reads {}, scratch writes {} ({} distinct addresses), other non-stack writes {}",
                    reads, writes, written.size( ), other_writes );
            }

            /// @brief makes @p input symbolic in all further replays and adds it to @p words
            void name( words_t& words, replay::data_input_t input ) {
                m_overlay[ input.m_address ] = m_arena.symbol( input.m_name, input.m_size );

                m_replay.m_memory_bind[ input.m_name ] = input.m_value;
                words.push_back( std::move( input ) );
            }

            /// @brief names every argument register and every word that @p run reads before writing it: variables of
            ///        the program, buffers, arguments on the stack
            void name_reads( const emulation::call_result_t& run ) {
                for ( std::size_t i{ }; i < k_registers; ++i )
                    if ( m_varies[ i ] )
                        m_replay.m_symbolic_registers.emplace_back( k_argument_names[ i ] );

                for ( auto& g : replay::data_inputs( m_f.m_image, run ) )
                    name( m_globals, std::move( g ) );

                const auto in_buffer{ [ & ]( const emulation::access_t& a ) {
                    return c_emulator::in_scratch( a.m_address )
                        && !holds_pointer( m_e.m_objects, a.m_address, a.m_size );
                } };

                for ( auto& b : replay::inputs_read( run, in_buffer, buffer_name ) )
                    name( m_buffer, std::move( b ) );

                std::set< binary::c_address > taken{ };

                for ( const auto& a : run.m_accesses )
                    if ( c_emulator::is_stack_argument( a.m_address )
                         && a.has_value( )
                         && !holds_pointer( m_e.m_objects, a.m_address, a.m_size )
                         && taken.insert( a.m_address.align_down( sizeof( std::uint64_t ) ) ).second
                         && !a.m_write ) {
                        auto input{ stack_input( a.m_address, a.m_size ) };

                        input.m_value = a.m_value;

                        name( m_stack, std::move( input ) );
                    }

                m_replay.m_symbolic_memory = &m_overlay;
                m_replay.m_verify          = true;
            }

            /// @brief collects in @p reads the inputs that the outcome depends on: rax, and what was written to buffers
            ///        and variables
            void result_reads( const replay::result_t& of, names_t& reads ) const {
                m_arena.collect_symbols( of.m_result.m_gpr[ arch::k_win64.result( ) ], reads );

                for ( const auto& [ address, cell ] : of.m_result.m_cells.cells( ) )
                    if ( c_emulator::in_scratch( address ) || in_variables( m_f.m_image, address ) )
                        m_arena.collect_symbols( cell.m_source, reads );
            }

            void path_reads( const replay::result_t& of, names_t& reads ) const {
                for ( const auto c : of.m_path )
                    m_arena.collect_symbols( c, reads );
            }

            void replay_first( const emulation::call_result_t& run ) {
                constexpr std::size_t k_path_shown{ 6 };
                constexpr std::size_t k_length_shown{ 300 };

                auto&       log{ m_f.m_log };
                const auto  begun{ std::chrono::steady_clock::now( ) };
                const auto  rp{ replay::run( m_arena, m_f.m_image, run, m_replay ) };
                const auto& check{ rp.verification( ) };

                result_reads( rp, m_in_result );
                path_reads( rp, m_in_path );

                log.debug(
                    "replay: {} ({:.0f} ms); divergences reg/store/unknown {}/{}/{}; path {} assumption(s) (pointer "
                    "{}, target {}, rsp {})",
                    rp.faithful( ) ? "FAITHFUL" : "NOT faithful", diagnostics::profile::ms_since( begun ),
                    check.m_register_divergences, check.m_store_divergences, check.m_lost_to_unknown, rp.m_path.size( ),
                    rp.m_result.m_address_pins, rp.m_result.m_target_pins, rp.m_result.m_rsp_pins );

                if ( !check.m_first.empty( ) )
                    log.debug( "  first: {}", check.m_first.front( ) );

                log.debug( "result depends on: {}", joined( m_in_result ) );
                log.debug( "path condition reads: {}", joined( m_in_path ) );
                log.debug(
                    "globals read (inputs): {}; rax = {}", m_globals.size( ),
                    m_arena.print( rp.m_result.m_gpr[ arch::k_win64.result( ) ], k_length_shown ) );

                for ( std::size_t k{ }; k < rp.m_path.size( ) && k < k_path_shown; ++k )
                    log.debug( "  path[{}]: {}", k, m_arena.print( rp.m_path[ k ], k_length_shown ) );
            }

            /// @brief whether a call with one of the integer arguments at k_longer reads @p size bytes at @p address
            [[nodiscard]] bool longer_reads( const binary::c_address address, const std::uint8_t size ) const {
                for ( std::size_t i{ }; i < k_registers; ++i ) {
                    if ( !m_varies[ i ] )
                        continue;

                    auto again{ m_e.m_arguments };

                    again[ i ] = k_longer;

                    const auto other{ call( again ) };

                    if ( other.m_error.empty( )
                         && std::ranges::any_of( other.m_result.m_accesses, [ & ]( const emulation::access_t& a ) {
                                return !a.m_write && a.m_address == address && a.m_size == size;
                            } ) )
                        return true;
                }

                return false;
            }

            /// @brief finds out whether an integer argument is the length of buffer @p o. the first trace only reads as
            ///        many words as its own length says, so each integer argument is tried with k_longer
            /// @note if that call reads further, every word of the buffer becomes an input, up to the most cells that
            ///       the walk follows a symbolic pointer over. the model then answers for all lengths up to that and
            ///       refuses longer ones. an input that is never read does no harm
            void look_further( const object_t& o ) {
                const std::uint64_t most{ 256 / m_e.m_objects.size( ) };
                const auto words{ m_buffer
                                  | std::views::filter( [ & ]( const auto& b ) { return o.has( b.m_address ); } )
                                  | std::ranges::to< std::vector >( ) };

                if ( words.empty( ) )
                    return;

                const auto step{ words.front( ).m_size };
                const auto from{ words.front( ).m_address };
                const auto past{ from + words.size( ) * step };

                for ( std::size_t k{ }; k < words.size( ); ++k )
                    if ( words[ k ].m_size != step || words[ k ].m_address != from + k * step )
                        return;

                if ( !longer_reads( past, step ) )
                    return;

                m_read_by_length = true;

                const auto page_end{ from.align_down( c_emulator::k_scratch_size ) + c_emulator::k_scratch_size };
                const auto end{ std::min( from + most * step, page_end ) };

                for ( auto at{ past }; at + step <= end && !holds_pointer( m_e.m_objects, at, step ); at += step ) {
                    auto input{ input_of( { at, step, { } }, m_f.m_image, m_e.m_scratch ) };

                    m_in_result.insert( input.m_name );

                    name( m_buffer, std::move( input ) );
                }

                m_f.m_log.debug(
                    "buffer read as far as an argument says: up to {} words of {} byte(s) from offset 0x{:x}", most,
                    step, c_emulator::scratch_offset( from ) );
            }

            const function_t&               m_f;
            const analysis_t&               m_e;
            std::array< bool, k_registers > m_varies{ };

            symbolic::c_arena                                       m_arena{ };
            std::unordered_map< binary::c_address, symbolic::id_t > m_overlay{ };
            replay::options_t                                       m_replay{ };

            words_t m_globals{ };
            words_t m_buffer{ };
            words_t m_stack{ };
            names_t m_in_result{ };
            names_t m_in_path{ };
            bool    m_read_by_length{ };
        };

        /// @brief switches from the environment, for measurements and tests
        void read_environment( recovery::explore_options_t& options ) {
            // the merge logs every section walk, decision and premise (into the report)
            if ( diagnostics::environment_has( "DEVMP_MERGE_DEBUG" ) )
                options.m_merge_debug = true;

            // the model's expressions not rewritten by LLVM (measuring what that rewriting buys)
            if ( diagnostics::environment_has( "DEVMP_NO_LLVM" ) )
                options.m_llvm = false;

            // stop after one trace, which gives a model with gaps
            if ( diagnostics::environment_has( "DEVMP_ONE_TRACE" ) )
                options.m_max_traces = 1;
        }

        /// @brief explores a function again and again, each time with the inputs that the round before found missing.
        ///        the first trace only reads the words on its own path, like the one field of a check that fails at
        ///        once
        class c_rounds {
        public:
            /// @param look what the function takes, @p named already
            c_rounds( const function_t& f, analysis_t& e, const c_first_look& look, c_named& named )
                : m_f{ f },
                  m_e{ e },
                  m_look{ look },
                  m_named{ named } {}

            /// @brief explores until no input is missing
            /// @return a pointer that some call follows and that has no memory yet. the analysis is useless then
            [[nodiscard]] std::optional< object_t > run( ) {
                // a round ends at the first trace that reads an unknown word, because all traces have to be repeated
                // with it anyway. such rounds do not count: each adds an input, and there are at most k_max_words of
                // those
                constexpr int k_max_whole{ 16 };

                std::uint64_t work{ };

                for ( int round{ 1 }, whole{ }; whole < k_max_whole; ++round ) {
                    const auto enough{ m_f.m_depth == e_depth::inputs && work > k_work_for_inputs };
                    auto       explored{ explore( round, enough || whole + 1 == k_max_whole ) };

                    if ( !explored ) {
                        m_e.m_model = std::unexpected( std::move( explored.error( ) ) );
                        break;
                    }

                    m_e.m_search = std::move( explored->m_search );
                    work += m_e.m_search.m_work;

                    if ( m_e.m_search.m_followed )
                        return m_named.pointer_at( *m_e.m_search.m_followed );

                    if ( explored->m_model ) {
                        m_e.m_model = std::move( *explored->m_model );
                        ++whole;
                    }

                    const auto added{ name_missing( ) };

                    if ( added == 0 || enough )
                        break;

                    m_f.m_log.debug( "{} more word(s) used by other traces: inputs too, explored again", added );
                }

                return std::nullopt;
            }

        private:
            /// @brief one exploration with the inputs known so far. ends early if one is missing, unless it is the @p
            ///        last
            [[nodiscard]] std::expected< recovery::exploration_t, std::string > explore(
                const int round, const bool last ) {
                auto& options{ m_e.m_options };

                m_e.m_arena = symbolic::c_arena{ };

                if ( m_f.m_depth == e_depth::inputs ) {
                    options.m_work_budget = k_work_for_inputs;
                    options.m_llvm = options.m_synthesize = options.m_merge_decisions = options.m_merge_prefix = false;
                }

                if ( m_f.m_profile )
                    recovery::reset_measured( );

                m_e.m_started = std::chrono::steady_clock::now( );

                options.m_restart_on = nullptr;

                if ( !last )
                    options.m_restart_on = [ this ]( const model::memory_input_t& m ) { return takes( m ); };

                auto out{ recovery::explore_function(
                    m_e.m_arena, m_f.m_image, m_f.m_emulator, m_f.m_rva, m_named.values( ), options ) };

                m_f.m_log.info(
                    "exploration round {}: {} input(s), {:.1f} s{}", round, m_named.values( ).size( ),
                    diagnostics::profile::ms_since( m_e.m_started ) / 1000.0,
                    out && !out->m_model ? std::format(
                                               ", stopped after trace {}: it reads a word no input names",
                                               out->m_search.m_traced.size( ) )
                                         : std::string{ } );

                return out;
            }

            /// @brief whether the word @p m becomes an input. the tail of many equal words does not: there a string has
            ///        run past the end of its buffer
            [[nodiscard]] bool takes( const model::memory_input_t& m ) const {
                constexpr std::size_t k_max_words{ 256 };
                constexpr std::size_t k_long_run{ 64 };

                return m_e.m_options.m_memory_inputs.size( ) < k_max_words
                    && !holds_pointer( m_e.m_objects, m.m_address, m.m_size )
                    && ( !c_emulator::in_scratch( m.m_address ) || m_look.buffer_words( ) < k_long_run );
            }

            /// @brief makes inputs of what the last exploration found missing and returns how many there were
            std::size_t name_missing( ) {
                const auto& missing{ m_e.m_search.m_missing };

                const auto added{ name_words( missing.m_reads ) };

                // written but never read. the model describes written memory through its inputs, so these need names
                // too
                return added != 0 ? added : name_words( missing.m_writes );
            }

            std::size_t name_words( const std::span< const model::memory_input_t > words ) {
                std::size_t out{ };

                for ( const auto& m : words )
                    if ( takes( m ) ) {
                        m_named.add( input_of( m, m_f.m_image, m_e.m_scratch ) );
                        ++out;
                    }

                return out;
            }

            /// of explore_options_t::m_work_budget, and of all rounds before the last: a few seconds
            static constexpr std::uint64_t k_work_for_inputs{ 100'000'000 };

            const function_t&   m_f;
            analysis_t&         m_e;
            const c_first_look& m_look;
            c_named&            m_named;
        };

        /// @brief derives the native form from the model @p built, before that is simplified
        void rewrite_over_memory( analysis_t& e, const model::function_model_t& built ) {
            const auto begun{ std::chrono::steady_clock::now( ) };

            e.m_native_arena = symbolic::c_arena{ };
            e.m_native       = recovery::to_native( e.m_arena, built, e.m_pointers, e.m_native_arena );
            e.m_native_ms += diagnostics::profile::ms_since( begun );
        }

        /// @brief finds out under which condition each pointer is followed, by running every traced input once more
        class c_followed_when {
        public:
            c_followed_when( const function_t& f, analysis_t& e, const emulation::call_spec_t& spec )
                : m_f{ f },
                  m_e{ e } {
                std::vector< const recovery::inputs_t* > inputs{ };

                for ( const auto* const from : { &e.m_search.m_traced, &e.m_search.m_merged } )
                    for ( const auto& values : *from )
                        inputs.push_back( &values );

                for ( const auto* const given : inputs ) {
                    const auto& values{ *given };

                    run_t r{ emulation::call( f.m_emulator, spec, values ), &values };

                    if ( !r.m_call.m_error.empty( ) )
                        continue;

                    r.m_first = first_steps( r.m_call.m_result );
                    m_runs.push_back( std::move( r ) );
                }

                m_replay.m_symbolic_registers = e.m_options.m_inputs;

                for ( const auto& m : e.m_options.m_memory_inputs )
                    m_overlay[ m.m_address ] = e.m_arena.symbol( m.m_name, m.m_size );
            }

            /// @brief sets object_t::m_followed. nothing is needed if every trace follows the pointer. otherwise a
            ///        trace that does contributes what it assumed before, and one that does not its whole path
            void note( ) {
                for ( std::size_t o{ }; o < m_e.m_objects.size( ); ++o ) {
                    const auto goes{ [ o ]( const run_t& r ) { return r.goes_to( o ); } };

                    if ( m_e.m_objects[ o ].m_used && !std::ranges::all_of( m_runs, goes ) )
                        note( o );
                }
            }

        private:
            struct run_t {
                c_emulator::partial_t                       m_call{ };
                const std::vector< std::uint64_t >*         m_values{ };
                std::vector< std::optional< std::size_t > > m_first{ }; ///< per object: the step that first goes there

                [[nodiscard]] bool goes_to( const std::size_t object ) const { return m_first[ object ].has_value( ); }
            };

            /// @brief for each object the first step of @p call that touches it. also marks objects as used and written
            [[nodiscard]] std::vector< std::optional< std::size_t > > first_steps(
                const emulation::call_result_t& call ) {
                std::vector< std::optional< std::size_t > > out( m_e.m_objects.size( ) );

                for ( const auto& a : call.m_accesses ) {
                    if ( !c_emulator::in_scratch( a.m_address ) )
                        continue;

                    for ( const auto& [ object, first ] : std::views::zip( m_e.m_objects, out ) ) {
                        if ( !object.has( a.m_address ) )
                            continue;

                        object.m_used    = true;
                        object.m_written = object.m_written || a.m_write;

                        first = first.value_or( a.m_step );
                        break;
                    }
                }

                return out;
            }

            /// @brief what @p r assumed before it first touched object @p o, or on its whole path if it never did
            [[nodiscard]] symbolic::id_t assumed( const run_t& r, const std::size_t o ) {
                const auto& options{ m_e.m_options };
                auto&       arena{ m_e.m_arena };

                m_replay.m_symbolic_memory = &m_overlay;
                m_replay.m_count           = r.m_first[ o ];

                for ( const auto& [ m, value ] : std::views::zip(
                          options.m_memory_inputs, *r.m_values | std::views::drop( options.m_inputs.size( ) ) ) )
                    m_replay.m_memory_bind[ m.m_name ] = value;

                const auto rp{ replay::run( arena, m_f.m_image, r.m_call.m_result, m_replay ) };
                auto       holds{ arena.constant( 1, 1 ) };

                for ( const auto c : rp.m_path )
                    holds = arena.binary( symbolic::e_kind::bit_and, holds, arena.extract( c, 1 ) );

                return holds;
            }

            void note( const std::size_t o ) {
                constexpr std::size_t      k_max_replays{ 256 };
                auto&                      object{ m_e.m_objects[ o ] };
                std::set< symbolic::id_t > followed{ };
                std::set< symbolic::id_t > ignored{ };

                for ( const auto& r : m_runs ) {
                    if ( ++m_replays > k_max_replays ) {
                        m_f.m_log.debug( "too many paths to {}: taken as always followed", object.pointer( ) );
                        return;
                    }

                    const auto holds{ assumed( r, o ) };

                    ( r.goes_to( o ) ? followed : ignored ).insert( holds );
                }

                // if one of the conditions is constantly true, so is the whole
                const auto always{ [ & ]( const symbolic::id_t c ) {
                    const auto& node{ m_e.m_arena.at( c ) };

                    return node.m_kind == symbolic::e_kind::constant && node.m_value == 1;
                } };

                if ( followed.empty( ) || std::ranges::any_of( followed, always ) )
                    return;

                object.m_followed.assign( followed.begin( ), followed.end( ) );
                object.m_ignored.assign( ignored.begin( ), ignored.end( ) );
                m_f.m_log.debug(
                    "{} is followed on {} path(s), not on {}", object.pointer( ), object.m_followed.size( ),
                    object.m_ignored.size( ) );
            }

            const function_t&    m_f;
            analysis_t&          m_e;
            std::vector< run_t > m_runs{ };
            std::size_t          m_replays{ };
            replay::options_t    m_replay{ };

            std::unordered_map< binary::c_address, symbolic::id_t > m_overlay{ };
        };

        /// @brief per object of @p objects, whether @p run goes there
        [[nodiscard]] std::vector< bool > touched(
            const std::span< const object_t > objects, const emulation::call_result_t& run ) {
            std::vector< bool > out( objects.size( ) );

            for ( const auto& a : run.m_accesses )
                for ( std::size_t o{ }; o < out.size( ); ++o )
                    out[ o ] = out[ o ] || objects[ o ].has( a.m_address );

            return out;
        }

        /// @brief the pointers to try as null in addition to those of @p e. only later ones, so that each combination
        ///        comes up once
        [[nodiscard]] std::vector< std::size_t > next_nulls( const analysis_t& e ) {
            const auto last{ std::ranges::find_last( e.m_objects, true, &object_t::m_null ) };
            const auto from{ last.empty( ) ? std::ptrdiff_t{ } : last.begin( ) - e.m_objects.begin( ) + 1 };

            return std::views::iota( static_cast< std::size_t >( from ), e.m_objects.size( ) )
                 | std::views::filter( [ & ]( const std::size_t k ) { return e.m_objects[ k ].m_used; } )
                 | std::ranges::to< std::vector >( );
        }

        /// @brief analyses one function, beginning with the call that discovery saw. every pointer it follows gets
        ///        memory, and then every pointer that may be null is tried as null
        class c_analysis {
        public:
            c_analysis( const function_t& f, std::vector< std::uint64_t > arguments )
                : m_f{ f },
                  m_arguments{ std::move( arguments ) } {}

            [[nodiscard]] analyzed_t run( ) const {
                m_f.m_emulator.stop_at_calls( );

                std::ignore = m_f.m_emulator.take_called( );

                auto out{ explore_first( ) };

                if ( out && ( *out )->m_model && m_f.m_depth == e_depth::model )
                    explore_nulls( **out );

                auto called{ m_f.m_emulator.take_called( ) };

                if ( out )
                    ( *out )->m_calls = std::move( called );
                else if ( !called.empty( ) )
                    return recovery::refused( "it calls functions outside the program: " + called );

                return out;
            }

        private:
            struct explored_t {
                std::unique_ptr< analysis_t > m_analysis{ };

                /// a pointer that is followed and has no memory yet
                std::optional< object_t > m_found{ };
            };

            /// @brief tries several contents of memory until a call returns. a count or an index with garbage in it
            ///        leads nowhere
            [[nodiscard]] analyzed_t explore_first( ) const {
                auto out{ explore_with_memory( first_call_t::with( m_arguments, e_fill::words ) ) };

                for ( const auto fill : { e_fill::zeros, e_fill::ones } )
                    if ( !out && !out.error( ).is_callable( ) ) {
                        m_f.m_log.debug( "{}; again, with other values", out.error( ).m_why );

                        out = explore_with_memory( first_call_t::with( m_arguments, fill ) );
                    }

                return out;
            }

            /// @brief explores from call @p first on and adds memory for each pointer that turns out to be followed
            [[nodiscard]] analyzed_t explore_with_memory( first_call_t first ) const {
                constexpr int k_max_changes{ 2 * c_emulator::k_scratch_pages };

                for ( int changes{ };; ++changes ) {
                    auto call{ returning( m_f.m_emulator, m_f.m_rva, first, m_f.m_log ) };

                    if ( !call )
                        return recovery::not_callable( call.error( ) );

                    if ( changes == k_max_changes )
                        return recovery::refused( "what it takes for a pointer depends on the call" );

                    first = std::move( *call );

                    auto explored{ explore_from( first ) };

                    if ( !explored )
                        return std::unexpected( std::move( explored.error( ) ) );

                    auto& [ e, found ]{ *explored };

                    if ( found ) {
                        m_f.m_log.debug( "a call follows {}: memory for it, explored again", found->pointer( ) );
                        first.add( *found );
                        continue;
                    }

                    if ( !e->m_model || !drop_numbers( *e, first ) )
                        return std::move( e );

                    m_f.m_log.debug( "no call follows some pointer: a number, explored again" );
                }
            }

            /// @brief turns pointers of @p first that no call of @p e follows back into numbers. false if there are
            ///        none
            [[nodiscard]] bool drop_numbers( analysis_t& e, first_call_t& first ) const {
                if ( const auto spec{ recovery::call_spec_of( m_f.m_rva, e.m_options ) } )
                    c_followed_when{ m_f, e, *spec }.note( );

                return first.drop_unused(
                    e.m_objects | std::views::transform( &object_t::m_used ) | std::ranges::to< std::vector >( ) );
            }

            /// @brief explores from call @p first on with the memory it has
            [[nodiscard]] std::expected< explored_t, refusal_t > explore_from( const first_call_t& first ) const {
                explored_t out{ std::make_unique< analysis_t >( ) };
                auto&      e{ *out.m_analysis };

                e.m_arguments = first.m_arguments;
                e.m_objects   = first.m_objects;
                e.m_scratch   = first.m_page;

                c_first_look look{ m_f, e };

                if ( auto looked{ look.look( ) }; !looked )
                    return std::unexpected( std::move( looked.error( ) ) );

                c_named named{ e.m_options };

                look.name_found( named, first.some_null( ) );

                if ( named.values( ).empty( ) && !first.some_null( ) )
                    return recovery::refused( "no input used" );

                set_options( e, first, look );

                out.m_found = c_rounds{ m_f, e, look, named }.run( );

                // they refer to this call
                e.m_options.m_on_built   = nullptr;
                e.m_options.m_restart_on = nullptr;
                e.m_options.m_follow     = false;

                return out;
            }

            /// @brief prepares the options of @p e for exploring from call @p first
            static void set_options( analysis_t& e, const first_call_t& first, const c_first_look& look ) {
                auto& options{ e.m_options };

                for ( const auto& o : e.m_objects )
                    if ( !o.m_null )
                        e.m_pointers.push_back( { o.m_cell ? std::string{ } : o.pointer( ), o.m_address, o.m_cell } );

                options.m_call_args     = e.m_arguments;
                options.m_scratch       = e.m_scratch;
                options.m_whole_buffers = look.read_by_length( );
                options.m_follow        = !first.full( );

                if ( !e.m_pointers.empty( ) )
                    options.m_on_built = [ &e ]( const model::function_model_t& built ) {
                        rewrite_over_memory( e, built );
                    };

                read_environment( options );
            }

            /// @brief explores again with each pointer null, and with several of them null, as long as calls return
            void explore_nulls( analysis_t& e ) const {
                constexpr std::size_t k_max_nulls{ 16 };
                auto&                 cases{ e.m_null_cases };

                /// analyses with pointers still to be tried, with their numbers (null_case_t::m_of)
                std::vector< std::pair< std::size_t, const analysis_t* > > open{ { 0, &e } };

                for ( std::size_t i{ }; i < open.size( ); ++i ) {
                    const auto [ of, parent ]{ open[ i ] };

                    for ( const auto k : next_nulls( *parent ) ) {
                        const auto call{ call_with_null( *parent, k ) };

                        if ( !call )
                            continue;

                        const auto pointer{ parent->m_objects[ k ].pointer( ) };
                        auto&      known{ cases.emplace_back( of, k ) };

                        if ( cases.size( ) > k_max_nulls ) {
                            m_f.m_log.info( "too many pointers may be null: {} is not explored so", pointer );
                            continue;
                        }

                        known.m_analysis = explore_null( pointer, *call );

                        if ( known.m_analysis )
                            open.emplace_back( cases.size( ), known.m_analysis.get( ) );
                    }
                }
            }

            /// @brief explores from @p call, in which @p pointer is null. none if that fails
            [[nodiscard]] std::unique_ptr< analysis_t > explore_null(
                const std::string_view pointer, const first_call_t& call ) const {
                m_f.m_log.info( "it returns where {} is null: explored on its own", pointer );

                auto found{ explore_with_memory( call ) };

                if ( found && ( *found )->m_model )
                    return std::move( *found );

                m_f.m_log.info( "  in vain: {}", found ? ( *found )->m_model.error( ) : found.error( ).m_why );

                return nullptr;
            }

            /// @brief a call that returns although the pointer to object @p k is null too, none if no attempt does
            [[nodiscard]] std::optional< first_call_t > call_with_null(
                const analysis_t& e, const std::size_t k ) const {
                constexpr std::size_t   k_max{ 64 };
                constexpr std::uint64_t k_steps{ 10'000'000 };
                const auto              globals{ globals_of( e ) };
                auto                    inputs{ traced_inputs( e ) };

                // a length of zero is the likeliest call with no buffer
                if ( !inputs.empty( ) ) {
                    auto zero{ inputs.front( ) };

                    zero.m_arguments = { };
                    inputs.insert( inputs.begin( ), std::move( zero ) );
                }

                for ( auto& input : inputs | std::views::take( k_max ) ) {
                    input.m_points.resize( e.m_objects.size( ) );
                    input.m_points[ k ] = e_points::null;

                    auto       call{ call_with( e, input ) };
                    auto       page{ call.m_page };
                    const auto variables{ variables_of( m_f.m_image, globals, input.m_globals ) };
                    const auto patches{ patches_of( variables ) };
                    const auto run{
                        m_f.m_emulator.call_partial( m_f.m_rva, call.m_arguments, k_steps, page, patches ) };

                    if ( !run.m_error.empty( ) )
                        continue;

                    first_call_t out{ { std::from_range, call.m_arguments }, std::move( call.m_page ), e.m_objects };

                    out.m_objects[ k ].m_null = true;
                    out.drop_unused( touched( out.m_objects, run.m_result ) );

                    for ( auto& o : out.m_objects ) {
                        o.m_used    = false;
                        o.m_written = false;
                        o.m_followed.clear( );
                        o.m_ignored.clear( );
                    }

                    return out;
                }

                return std::nullopt;
            }

            const function_t                   m_f;
            const std::vector< std::uint64_t > m_arguments; ///< of the call discovery saw it return from
        };

    } // namespace

    std::expected< std::unique_ptr< analysis_t >, recovery::refusal_t > analyze(
        const emulation::c_program&     image,
        emulation::c_emulator&          emu,
        const vmprotect::vm_function_t& f,
        diagnostics::c_journal&         log,
        const e_depth                   depth,
        const bool                      profile ) {
        return c_analysis{ { image, emu, f.m_head_rva, log, depth, profile }, f.m_args }.run( );
    }

} // namespace devmp::devirt::function
