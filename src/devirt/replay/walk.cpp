#include "walk.hpp"

#include <algorithm>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>

#include "arch/x64/decoder.hpp"
#include "arch/x64/execute.hpp"
#include "arch/x64/flags.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "devirt/replay/pinned_machine.hpp"
#include "diagnostics/profile.hpp"
#include "symbolic/expr/value.hpp"

namespace devmp::devirt::replay {

    namespace {

        /// @brief decodes the bytes that were executed in @p step. the image may have other ones at its address. valid
        ///        until the next call
        /// @note a VM runs the same few handlers millions of times, so the instructions are kept by their bytes
        [[nodiscard]] const std::optional< arch::x64::instruction_t >& decode( const emulation::step_t& step ) {
            constexpr std::size_t k_max_kept{ 1'000'000 };

            static thread_local std::unordered_map< std::string, std::optional< arch::x64::instruction_t > > g_kept{ };

            const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::decode };
            const auto                          code{ step.code_bytes( ) };
            std::string                         key( reinterpret_cast< const char* >( code.data( ) ), code.size( ) );

            if ( const auto it{ g_kept.find( key ) }; it != g_kept.end( ) )
                return it->second;

            if ( g_kept.size( ) > k_max_kept )
                g_kept.clear( );

            return g_kept.emplace( std::move( key ), arch::x64::decode( code ) ).first->second;
        }

        /// @brief the low half of @p e with zeros above it that no code may rely on. for that they depend on a leftover
        ///        of @p values, or are unknown if it has none
        [[nodiscard]] symbolic::id_t with_idle_upper_half(
            symbolic::c_arena& arena, const symbolic::id_t e, const symbolic::bindings_t& values ) {
            using symbolic::c_value;

            constexpr std::uint64_t k_upper{ 0xFFFF'FFFF'0000'0000 };

            const std::string name{ arch::k_gpr_names[ static_cast< std::size_t >( arch::e_gpr::r11 ) ] };
            const auto        held{ values.find( name ) };
            const auto        upper{ held != values.end( )
                                         ? ( c_value{ arena, arena.symbol( name, 8 ) } ^ held->second ) & k_upper
                                         : c_value::unknown( arena, 4 ).as( 8 ) << c_value::number( arena, 32, 8 ) };

            return ( upper | c_value{ arena, e }.as( 4 ).as( 8 ) ).id( );
        }

        class c_walk {
        public:
            c_walk( symbolic::c_arena& arena, const emulation::c_program& image, const pinned_seed_t& seed )
                : m_arena{ arena },
                  m_image{ image },
                  m_seed{ seed },
                  m_values{ seed.m_verify_bind },
                  m_machine{ arena, image, seed, m_values },
                  m_check{ arena, m_values, seed.m_verify },
                  m_steps{ seed.m_trace } {}

            ~c_walk( ) = default;

            // the machine and the check refer to m_values
            c_walk( const c_walk& )            = delete;
            c_walk& operator=( const c_walk& ) = delete;

            [[nodiscard]] pinned_result_t run( ) {
                while ( m_out.m_steps < m_seed.m_max_steps && replay_step( ) )
                    ++m_at;

                m_out.m_verification = m_check.finish( );

                m_machine.finish( m_out );

                return std::move( m_out );
            }

        private:
            /// @brief returns false if the walk ends with this step
            [[nodiscard]] bool replay_step( ) {
                const auto& step{ m_steps.at( m_at ) };
                const auto  path_before{ assumed( ) };

                enter( step );

                const auto& decoded{ decode( step ) };

                if ( ends_in_trap( step ) ) {
                    ++m_out.m_steps;

                    return complete( );
                }

                if ( !decoded )
                    return false;

                const auto& dec{ *decoded };

                ++m_out.m_steps;

                leave_upper_half( step.m_gpr );

                m_check.registers( m_machine.m_gpr, step.m_gpr );
                m_machine.begin( dec );

                m_may_have_left = arch::x64::may_leave_upper_half( dec );

                cross_boundary( step, path_before );
                follow( dec );

                const auto does_something{ m_machine.took_repetition( dec ) };

                if ( const auto end{ fails_at( ) } ) {
                    m_machine.end_at( dec, *end );

                    return complete( );
                }

                execute( dec, does_something );
                settle( path_before );

                return goes_on( path_before );
            }

            /// @brief some instructions may leave the upper half of a register as it was, where the model has cleared
            ///        it. no code relies on that half, so the one of the run is accepted
            void leave_upper_half( const arch::gprs_t& real ) {
                if ( !m_may_have_left )
                    return;

                const auto r{ *m_may_have_left };
                auto&      model{ m_machine.m_gpr[ r ] };

                if ( !m_check.differs_in_upper_half( model, real[ r ] ) )
                    return;

                model = with_idle_upper_half( m_arena, model, m_values );

                m_check.accept( r, model, real[ r ] );
            }

            void enter( const emulation::step_t& step ) {
                m_check.enter( m_at, step.m_address - m_image.base( ) );
                m_machine.enter( step, static_cast< std::uint32_t >( m_at ), accesses( ), next( ) );
            }

            /// @brief where the run went after this step, none for the last one
            [[nodiscard]] std::optional< binary::c_address > next( ) const {
                return is_last( ) ? std::nullopt : std::optional{ m_seed.m_trace.address( m_at + 1 ) };
            }

            /// @brief those of this step
            [[nodiscard]] std::span< const emulation::access_t > accesses( ) const {
                const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::access_lookup };
                const auto                          of{ &emulation::access_t::m_step };
                const auto                          step{ m_seed.m_trace_base + m_at };
                const auto                          lo{ std::ranges::lower_bound( m_seed.m_accesses, step, { }, of ) };

                return { lo, std::ranges::upper_bound( lo, m_seed.m_accesses.end( ), step, { }, of ) };
            }

            [[nodiscard]] bool ends_in_trap( const emulation::step_t& step ) const {
                return m_seed.m_effects != nullptr
                    && is_last( )
                    && arch::x64::trap_of( step.code_bytes( ) ) != arch::e_trap::none;
            }

            /// @brief the address of the access that ends the run, if this is its step
            [[nodiscard]] std::optional< binary::c_address > fails_at( ) const {
                return m_seed.m_effects != nullptr && is_last( ) ? m_seed.m_effects->ends_at( ) : std::nullopt;
            }

            /// @brief before the instruction: a new piece of the run or a function outside of the program may begin
            ///        here
            void cross_boundary( const emulation::step_t& step, const std::size_t path_before ) {
                if ( m_seed.m_effects == nullptr )
                    return;

                if ( m_seed.m_effects->arrives_at( m_at ) )
                    m_machine.arrive( path_before );

                // there is no step after a function that was jumped to at the end
                if ( m_image.is_outside( step.m_address ) )
                    m_machine.call_outside( is_last( ) ? step : m_seed.m_trace[ m_at + 1 ] );
            }

            void follow( const arch::x64::instruction_t& dec ) {
                const auto went_to{ is_last( ) ? m_seed.m_next_after : next( ) };

                if ( went_to && !m_machine.took_branch( dec, *went_to ) && m_check.is_on( ) )
                    m_check.wrong_branch( );
            }

            void execute( const arch::x64::instruction_t& dec, const bool does_something ) {
                if ( m_machine.is_atomic( dec ) )
                    m_check.orders_memory( );

                if ( dec.m_x87 != arch::x64::e_x87::none )
                    m_check.uses_x87( );

                if ( !dec.is_known( ) || m_machine.writes_to_thread( dec ) )
                    m_check.goes_beyond( );

                // before the instruction overwrites the registers it depends on
                const auto is_known{ !is_last( ) && m_machine.has_known_answer( dec ) };

                m_machine.empty_frame( dec );
                m_machine.execute( dec, does_something );

                if ( !is_last( ) ) {
                    // the reference to the current step in replay_step is not valid any more after this
                    const auto& after{ m_steps.at( m_at + 1 ).m_gpr };

                    if ( is_known )
                        m_machine.take_answer( dec, after );

                    m_machine.follow_stack_pointer( dec, after );
                }

                diagnostics::profile::add( diagnostics::profile::e_counter::steps );
            }

            /// @brief compares what the step has stored and assumed with the run
            void settle( const std::size_t path_before ) {
                const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::mem_sync };

                compare_stores( );

                m_machine.lose_frame( );

                if ( m_check.is_on( ) )
                    if ( const auto at{ m_machine.stored_alone( ) } )
                        m_check.stored_alone( *at );

                if ( m_seed.m_path_constraints != nullptr )
                    m_check.assumptions( std::span{ *m_seed.m_path_constraints }.subspan( path_before ) );
            }

            /// @note a byte that only the run has written becomes unknown. the value of the run is not the one of other
            ///       inputs
            void compare_stores( ) {
                for ( const auto& access : m_machine.accesses( ) ) {
                    if ( !access.m_write )
                        continue;

                    for ( const auto at : binary::bytes_at( access.m_address, access.m_size ) )
                        if ( const auto* const cell{ m_machine.stored( at ) } )
                            m_check.stored_byte( at, *cell, access );
                        else
                            m_machine.forget( at );
                }
            }

            /// @brief notes the step of the new conditions. false at the end of the trace
            [[nodiscard]] bool goes_on( const std::size_t path_before ) {
                const auto added{ assumed( ) - path_before };

                if ( m_seed.m_path_steps != nullptr )
                    m_seed.m_path_steps->insert( m_seed.m_path_steps->end( ), added, m_seed.m_trace_base + m_at );

                return !is_last( ) || complete( );
            }

            /// @brief always false, for the callers that end the walk with it
            [[nodiscard]] bool complete( ) noexcept {
                m_out.m_complete = true;

                return false;
            }

            [[nodiscard]] bool is_last( ) const noexcept { return m_at + 1 >= m_seed.m_trace.size( ); }

            /// @brief the number of conditions so far
            [[nodiscard]] std::size_t assumed( ) const noexcept {
                return m_seed.m_path_constraints != nullptr ? m_seed.m_path_constraints->size( ) : 0;
            }

            symbolic::c_arena&          m_arena;
            const emulation::c_program& m_image;
            const pinned_seed_t&        m_seed;
            symbolic::bindings_t        m_values; ///< of the symbols in the run
            c_pinned_machine            m_machine;
            c_run_check                 m_check;
            emulation::c_steps_cursor   m_steps;
            std::size_t                 m_at{ }; ///< the current step
            pinned_result_t             m_out{ };

            /// the register that the last instruction has written, see leave_upper_half
            std::optional< std::size_t > m_may_have_left{ };
        };

    } // namespace

    pinned_result_t walk( symbolic::c_arena& arena, const emulation::c_program& image, const pinned_seed_t& seed ) {
        const diagnostics::profile::c_scope ps{ diagnostics::profile::e_stage::replay_exec };

        // the owner of the arena may have set it already, with a page
        if ( !arena.constant_memory( ) )
            set_constant_memory( arena, image );

        return c_walk{ arena, image, seed }.run( );
    }

} // namespace devmp::devirt::replay
