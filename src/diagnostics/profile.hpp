#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <string>

namespace devmp::diagnostics::profile {

    [[nodiscard]] inline double ms_since( const std::chrono::steady_clock::time_point start ) noexcept {
        return std::chrono::duration< double, std::milli >( std::chrono::steady_clock::now( ) - start ).count( );
    }

    /// @brief stages nest: the time of one includes the stages that ran inside it
    enum class e_stage : std::uint8_t {
        trace_split,
        loop_detect,
        state_build, ///< live-in cells, memory history, values at the head
        replay_init,
        replay_exec, ///< the whole pinned walk
        decode,
        access_lookup,
        semantics,   ///< building expressions, interning included
        verify_regs, ///< comparing registers with the recorded run after every step
        mem_sync,    ///< copying stores the model does not know, checking those it does
        path_cond,
        section_out,
        self_check, ///< the model against its own trace
        liveness,
        explore_cover,
        model_run,
        store_verify, ///< the bytes the model stored against the run
        emulate,
        merge,         ///< with the traces and walks it asks for
        synthesis,     ///< replacing expressions by proven shorter ones
        sampling,      ///< running the model on made-up inputs until one leaves it
        pool_paths,    ///< proving loop paths of two traces equal
        merge_implied, ///< does the guard imply an assumption
        merge_values,  ///< values a pointer takes under the guard
        merge_solve,   ///< an input that takes the other arm
        vm_registers,  ///< which register holds the bytecode pointer
        count_
    };

    enum class e_counter : std::uint8_t {
        steps,
        verify_evals,
        sections,             ///< loop iterations whose transition was needed
        sections_reused,      ///< of those, taken over from one that looks the same
        section_steps_reused, ///< steps that did not have to be replayed for it
        sampling_runs,
        sampling_iterations,
        sampling_finds,
        count_
    };

    struct data_t {
        std::array< std::uint64_t, static_cast< std::size_t >( e_stage::count_ ) > m_ns{ };

        std::array< std::uint64_t, static_cast< std::size_t >( e_stage::count_ ) >   m_calls{ };
        std::array< std::uint64_t, static_cast< std::size_t >( e_counter::count_ ) > m_count{ };
    };

    /// @brief the profile of this thread. a plain variable, because an accessor would not inline and counters are
    ///        bumped millions of times; constinit, because static initializers already count
    extern constinit thread_local data_t g_data;

    void reset( ) noexcept;

    inline void add( const e_counter c, const std::uint64_t n = 1 ) noexcept {
        g_data.m_count[ static_cast< std::size_t >( c ) ] += n;
    }

    /// @brief adds what a worker thread measured while working for this one
    void absorb( const data_t& other ) noexcept;

    [[nodiscard]] std::string report( );

    class c_scope {
    public:
        explicit c_scope( const e_stage s ) noexcept : m_stage{ s } {}

        ~c_scope( ) {
            auto& d{ g_data };

            d.m_ns[ static_cast< std::size_t >( m_stage ) ] += static_cast< std::uint64_t >(
                std::chrono::duration_cast< std::chrono::nanoseconds >( std::chrono::steady_clock::now( ) - m_t0 )
                    .count( ) );
            ++d.m_calls[ static_cast< std::size_t >( m_stage ) ];
        }

        c_scope( const c_scope& )            = delete;
        c_scope& operator=( const c_scope& ) = delete;

    private:
        e_stage                               m_stage;
        std::chrono::steady_clock::time_point m_t0{ std::chrono::steady_clock::now( ) };
    };

} // namespace devmp::diagnostics::profile
