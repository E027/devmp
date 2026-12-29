#include "native_function.hpp"

#include <ranges>
#include <utility>

namespace devmp::devirt::model {

    /// @brief one run: the block it is in, and the state it entered that with
    class c_native_runner::c_run {
    public:
        c_run( const c_native_runner& runner, const symbolic::bindings_t& arguments, const native_memory_t& memory )
            : m_blocks{ runner.m_blocks },
              m_memory{ memory },
              m_arguments{ placed( runner, arguments ) },
              m_state{ m_arguments } {}

        [[nodiscard]] native_run_t run( const std::uint64_t max_steps ) {
            std::size_t at{ };

            for ( std::uint64_t step{ }; step < max_steps; ++step ) {
                const auto* const branch{ taken_from( m_blocks[ at ] ) };

                if ( branch == nullptr || !follow( *branch ) )
                    return { .m_faulted = m_faulted };
                if ( !branch->m_target )
                    return { .m_value = m_results.front( ) };

                at = *branch->m_target;

                enter( m_blocks[ at ] );
            }

            return { };
        }

    private:
        /// @brief the state that @p arguments make, by the places of @p runner. what has no place there is not used
        [[nodiscard]] static symbolic::values_t placed(
            const c_native_runner& runner, const symbolic::bindings_t& arguments ) {
            symbolic::values_t out( runner.m_state.size( ) );

            for ( const auto& [ name, value ] : arguments )
                if ( const auto at{ runner.m_state.find( name ) }; at != runner.m_state.end( ) )
                    out[ at->second ] = value;

            return out;
        }

        /// @brief nullptr if there is none, or a condition faults
        [[nodiscard]] const branch_t* taken_from( const block_t& block ) {
            for ( const auto& b : block.m_branches ) {
                // the code goes to the last one without trying its terms if there is no other way
                if ( ( block.m_covered && &b == &block.m_branches.back( ) ) || holds( b.m_terms ) )
                    return &b;
                if ( m_faulted )
                    break;
            }

            return nullptr;
        }

        /// @brief the terms are tried up to the first that does not hold, so a load in a later one is not made
        [[nodiscard]] bool holds( const program_t& terms ) {
            evaluate( terms );

            for ( std::size_t t{ }; t < terms.m_code.roots( ); ++t ) {
                if ( terms.m_code.is_refused( t, m_refused ) )
                    return fault( );
                if ( const auto v{ terms.m_code.root( t, m_values ) }; !v || ( *v & 1U ) == 0 )
                    return false;
            }

            return true;
        }

        /// @brief computes the results of @p b and makes its stores. false if the code faults or a value is missing
        [[nodiscard]] bool follow( const branch_t& b ) {
            const auto& before{ b.m_before.m_code };
            const auto  stores{ b.m_stores.size( ) };
            const auto  reloads{ b.m_reloads.size( ) };
            const auto  results{ before.roots( ) - 2 * stores - reloads };

            evaluate( b.m_before );

            for ( std::size_t r{ }; r < before.roots( ); ++r )
                if ( before.is_refused( r, m_refused ) )
                    return fault( );

            const auto store_at{ known( before, 0, stores ) };
            const auto stored{ known( before, stores, stores ) };
            const auto load_at{ known( before, 2 * stores + results, reloads ) };

            if ( !store_at || !stored || !load_at )
                return false;

            m_results.clear( );

            for ( std::size_t r{ }; r < results; ++r )
                m_results.push_back( before.root( 2 * stores + r, m_values ) );

            for ( const auto& [ address, value, size ] : std::views::zip( *store_at, *stored, b.m_stores ) )
                if ( !m_memory.m_write || !m_memory.m_write( address, size, value ) )
                    return fault( );

            for ( const auto& [ address, place ] : std::views::zip( *load_at, b.m_reloads ) ) {
                const auto value{ m_memory.m_read( address, place.m_size ) };

                if ( !value )
                    return fault( );

                m_state[ place.m_index ] = *value;
            }

            return reloads == 0 || compute_missing( b.m_after );
        }

        /// @brief the results that use a reload: they had no value before the stores
        [[nodiscard]] bool compute_missing( const program_t& after ) {
            evaluate( after );

            for ( std::size_t r{ }; r < m_results.size( ); ++r ) {
                if ( m_results[ r ] )
                    continue;
                if ( after.m_code.is_refused( r, m_refused ) )
                    return fault( );

                m_results[ r ] = after.m_code.root( r, m_values );
            }

            return true;
        }

        void enter( const block_t& block ) {
            m_state = m_arguments;

            for ( const auto& [ value, place ] : std::views::zip( m_results, block.m_vars ) )
                if ( value )
                    m_state[ place.m_index ] = *value & symbolic::width_mask( place.m_size );
        }

        void evaluate( const program_t& program ) {
            m_symbols.assign_range(
                program.m_symbols | std::views::transform( [ this ]( const std::size_t s ) { return m_state[ s ]; } ) );

            program.m_code.run( m_symbols, m_memory.m_read, m_values, &m_refused );
        }

        /// @brief @p count roots from @p first on. none if one of them has no value
        [[nodiscard]] std::optional< std::vector< std::uint64_t > > known(
            const symbolic::c_compiled& code, const std::size_t first, const std::size_t count ) const {
            std::vector< std::uint64_t > out{ };

            for ( std::size_t r{ first }; r < first + count; ++r ) {
                const auto value{ code.root( r, m_values ) };

                if ( !value )
                    return std::nullopt;

                out.push_back( *value );
            }

            return out;
        }

        [[nodiscard]] bool fault( ) {
            m_faulted = true;
            return false;
        }

        const std::vector< block_t >& m_blocks;
        const native_memory_t&        m_memory;
        symbolic::values_t            m_arguments;
        symbolic::values_t            m_state{ };   ///< the arguments and the variables of the block
        symbolic::values_t            m_results{ }; ///< of the branch taken last: the next variables, or rax
        bool                          m_faulted{ };

        // of the program evaluated last
        symbolic::values_t          m_symbols{ };
        symbolic::values_t          m_values{ };
        std::vector< std::uint8_t > m_refused{ };
    };

    c_native_runner::c_native_runner( const symbolic::c_arena& arena, const native_function_t& f ) {
        for ( const auto& block : f.m_blocks ) {
            block_t out{ .m_covered = block.m_covered };

            for ( const auto& v : block.m_vars )
                out.m_vars.push_back( { .m_index = index_of( v.m_name ), .m_size = v.m_size } );

            for ( const auto& b : block.m_branches )
                out.m_branches.push_back( compiled( arena, b ) );

            m_blocks.push_back( std::move( out ) );
        }
    }

    native_run_t c_native_runner::run(
        const symbolic::bindings_t& arguments, const native_memory_t& memory, const std::uint64_t max_steps ) const {
        return c_run{ *this, arguments, memory }.run( max_steps );
    }

    std::vector< std::size_t > c_native_runner::nodes_per_block( ) const {
        std::vector< std::size_t > out{ };

        for ( const auto& block : m_blocks ) {
            auto& nodes{ out.emplace_back( ) };

            for ( const auto& b : block.m_branches )
                nodes += b.m_terms.m_code.nodes( ) + b.m_before.m_code.nodes( ) + b.m_after.m_code.nodes( );
        }

        return out;
    }

    std::size_t c_native_runner::index_of( const std::string& symbol ) {
        return m_state.try_emplace( symbol, m_state.size( ) ).first->second;
    }

    c_native_runner::program_t c_native_runner::compiled(
        const symbolic::c_arena& arena, const std::span< const symbolic::id_t > roots ) {
        program_t out{ .m_code = { arena, roots } };

        for ( const auto& symbol : out.m_code.symbols( ) )
            out.m_symbols.push_back( index_of( symbol.m_name ) );

        return out;
    }

    c_native_runner::branch_t c_native_runner::compiled( const symbolic::c_arena& arena, const native_branch_t& b ) {
        const auto results{ b.m_target ? b.m_next : std::vector{ b.m_result } };
        auto       before{
            b.m_stores | std::views::transform( &native_store_t::m_address ) | std::ranges::to< std::vector >( ) };
        branch_t out{ .m_target = b.m_target };

        before.append_range( b.m_stores | std::views::transform( &native_store_t::m_value ) );
        before.append_range( results );
        before.append_range( b.m_reloads | std::views::transform( &native_reload_t::m_address ) );

        out.m_terms  = compiled( arena, b.m_terms );
        out.m_before = compiled( arena, before );

        if ( !b.m_reloads.empty( ) )
            out.m_after = compiled( arena, results );

        for ( const auto& s : b.m_stores )
            out.m_stores.push_back( arena.at( s.m_value ).m_width );

        for ( const auto& r : b.m_reloads )
            out.m_reloads.push_back( { .m_index = index_of( r.m_name ), .m_size = r.m_size } );

        return out;
    }

} // namespace devmp::devirt::model
