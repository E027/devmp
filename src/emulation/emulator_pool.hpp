#pragma once

#include <algorithm>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <string>
#include <thread>
#include <vector>

#include "emulation/emulator.hpp"

namespace devmp::emulation {

    /// @brief the size of a pool that works beside the one all functions share. several functions may have such a pool
    ///        at the same time, so it stays small
    [[nodiscard]] inline unsigned side_pool_size( ) noexcept {
        return std::clamp( std::thread::hardware_concurrency( ) / 4, 1U, 4U );
    }

    /// @brief emulators for the protected code as a black box, one per worker, shared by all functions under study. a
    ///        batch gets every worker that is free, so the last function has all of them. the emulators keep their
    ///        translated code, and a call starts from a fresh image: it does not matter which one runs it
    class c_emulator_pool {
    public:
        c_emulator_pool( const c_program& image, unsigned size, e_call_mode mode );
        ~c_emulator_pool( ) = default;

        c_emulator_pool( const c_emulator_pool& )            = delete;
        c_emulator_pool& operator=( const c_emulator_pool& ) = delete;

        using job_t = std::function< void( c_emulator&, std::size_t ) >;

        /// @brief calls @p job( emulator, i ) for each i below @p count and returns when all are done. several threads
        ///        may do that at once, the first batch is served first. the first exception out of a job is rethrown
        ///        here
        void run( std::size_t count, const job_t& job );

        [[nodiscard]] std::size_t size( ) const noexcept { return m_workers.size( ); }

    private:
        struct batch_t {
            const job_t*       m_job{ };
            std::size_t        m_count{ };
            std::size_t        m_next{ }; ///< the next index to hand out
            std::size_t        m_finished{ };
            std::exception_ptr m_error{ };
            std::string        m_task{ }; ///< what the thread that waits for it works on
        };

        void work( c_emulator& emulator, const std::stop_token& stop );

        std::mutex                                   m_mutex{ };
        std::condition_variable_any                  m_work{ }; ///< some batch has indices left
        std::condition_variable                      m_done{ }; ///< some index is done
        std::deque< std::shared_ptr< batch_t > >     m_batches{ };
        std::vector< std::unique_ptr< c_emulator > > m_emulators{ };
        std::vector< std::jthread > m_workers{ }; ///< the last member: threads stop before anything they use is gone
    };

} // namespace devmp::emulation
