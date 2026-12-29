#include "emulator_pool.hpp"

#include <algorithm>

#include "diagnostics/failure.hpp"

namespace devmp::emulation {

    c_emulator_pool::c_emulator_pool( const c_program& image, const unsigned size, const e_call_mode mode ) {
        const auto workers{ std::max( size, 1U ) };

        // not in the threads, so that the caller gets the exception if one cannot be made
        m_emulators.reserve( workers );

        for ( unsigned w{ }; w < workers; ++w )
            m_emulators.push_back( std::make_unique< c_emulator >( image, mode ) );

        m_workers.reserve( workers );

        for ( const auto& emulator : m_emulators )
            m_workers.emplace_back( [ this, &emulator ]( const std::stop_token& stop ) { work( *emulator, stop ); } );
    }

    void c_emulator_pool::work( c_emulator& emulator, const std::stop_token& stop ) {
        std::unique_lock lock{ m_mutex };

        for ( ;; ) {
            if ( !m_work.wait( lock, stop, [ this ] { return !m_batches.empty( ); } ) )
                return;

            // the oldest batch. once its last index is handed out it leaves the queue, though its caller still waits
            const auto batch{ m_batches.front( ) };
            const auto i{ batch->m_next++ };

            if ( batch->m_next >= batch->m_count )
                m_batches.pop_front( );

            lock.unlock( );

            const diagnostics::c_task task{ batch->m_task };
            std::exception_ptr        error{ };

            try {
                ( *batch->m_job )( emulator, i );
            }
            catch ( ... ) {
                error = std::current_exception( );
            }

            lock.lock( );

            if ( error && !batch->m_error )
                batch->m_error = error;

            if ( ++batch->m_finished == batch->m_count )
                m_done.notify_all( );
        }
    }

    void c_emulator_pool::run( const std::size_t count, const job_t& job ) {
        if ( count == 0 )
            return;

        const auto batch{ std::make_shared< batch_t >( ) };

        batch->m_job   = &job;
        batch->m_count = count;
        batch->m_task  = diagnostics::current_task( );

        std::unique_lock lock{ m_mutex };

        m_batches.push_back( batch );
        m_work.notify_all( );
        m_done.wait( lock, [ & ] { return batch->m_finished == batch->m_count; } );

        if ( batch->m_error )
            std::rethrow_exception( batch->m_error );
    }

} // namespace devmp::emulation
