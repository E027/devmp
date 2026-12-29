#include "leftovers.hpp"

#include <functional>
#include <optional>
#include <string_view>
#include <utility>

#include "arch/registers.hpp"
#include "random.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::effect_t;

        using arch::k_word;

        /// @brief several sets of values for the symbols of a run. leftovers differ from set to set, everything else is
        ///        the same, so an expression that differs depends on a leftover
        class c_samples {
        public:
            static constexpr std::size_t k_count{ 5 };

            /// @brief the numbers come from the names, so every run gets the same answer for an expression. the second
            ///        set is the first one inverted: no byte can be equal in both by chance. the last set has what the
            ///        new code will use
            c_samples(
                symbolic::c_arena&                                       arena,
                const std::unordered_map< std::string, std::uint64_t >&  values,
                const std::unordered_map< std::string, symbolic::id_t >& left )
                : m_arena{ arena } {
                m_values.fill( values );

                for ( const auto& [ name, cleared ] : left )
                    vary( name, k_word, arena.at( cleared ).m_value );
            }

            void vary( const std::string& name, const std::uint8_t width, const std::uint64_t cleared ) {
                const auto mask{ symbolic::width_mask( width ) };
                c_random   random{ std::hash< std::string >{ }( name ) };
                const auto first{ random( ) & mask };

                m_values[ 0 ][ name ] = first;
                m_values[ 1 ][ name ] = ~first & mask;
                m_values[ 2 ][ name ] = random( ) & mask;
                m_values[ 3 ][ name ] = random( ) & mask;
                m_values[ 4 ][ name ] = cleared & mask;
            }

            /// @brief gives @p name the value of @p e in each set, or any number if that is not known
            void define( const std::string& name, const symbolic::id_t e, const std::uint8_t width ) {
                c_random random{ std::hash< std::string >{ }( name ) };

                for ( std::size_t i{ }; i < k_count; ++i ) {
                    const auto other{ random( ) & symbolic::width_mask( width ) };
                    const auto value{ e != symbolic::k_none ? m_arena.evaluate( e, m_values[ i ], m_memos[ i ] )
                                                            : std::nullopt };

                    m_values[ i ][ name ] = value.value_or( other );
                }
            }

            void define( const std::string& name, const std::uint64_t value ) {
                for ( auto& v : m_values )
                    v[ name ] = value;
            }

            /// @brief a mask of the bytes of @p e that depend on leftovers, none if @p e cannot be evaluated
            [[nodiscard]] std::optional< std::uint64_t > decided_in( const symbolic::id_t e ) {
                std::uint64_t                  differ{ };
                std::optional< std::uint64_t > first{ };

                for ( std::size_t i{ }; i < k_count; ++i ) {
                    const auto v{ m_arena.evaluate( e, m_values[ i ], m_memos[ i ] ) };

                    if ( !v )
                        return std::nullopt;

                    differ |= *v ^ first.value_or( *v );

                    first = first.value_or( *v );
                }

                std::uint64_t out{ };

                for ( std::uint8_t i{ }; i < m_arena.at( e ).m_width; ++i )
                    if ( ( differ >> ( 8U * i ) & 0xFFU ) != 0 )
                        out |= std::uint64_t{ 0xFF } << ( 8U * i );

                return out;
            }

        private:
            symbolic::c_arena& m_arena;

            std::array< std::unordered_map< std::string, std::uint64_t >, k_count > m_values{ };
            std::array< symbolic::c_arena::eval_memo_t, k_count >                   m_memos{ };
        };

    } // namespace

    /// @brief c_leftovers::take_out for one run
    class c_leftovers::c_taking_out {
    public:
        c_taking_out( c_leftovers& of, const recorded_run_t& recorded )
            : m_of{ of },
              m_last{ recorded },
              m_samples{ of.m_arena, recorded.m_values, of.m_clear } {}

        [[nodiscard]] std::expected< void, std::string > operator( )( model::effect_run_t& run ) {
            for ( auto& e : run.m_effects ) {
                for ( std::size_t p{ }; p < e.m_state.size( ); ++p )
                    if ( e.m_state[ p ].m_symbol != symbolic::k_none )
                        state( e.m_head, p, e.m_state[ p ] );

                effect( e );
            }

            for ( auto& c : run.m_path ) {
                if ( m_of.m_left == e_left::zero && left_over( c ) != 0 ) {
                    m_of.m_decided = true;

                    m_why = "it decides on what a register happened to hold";
                }

                clear( c );
            }

            passed( run.m_rax );
            passed( run.m_second );

            for ( auto& half : run.m_xmm0 )
                passed( half );

            if ( is_access( run.m_trap ) && run.m_rax == symbolic::k_none )
                m_why = "it uses what a register happened to hold as an address";

            if ( !m_why.empty( ) )
                return std::unexpected( std::move( m_why ) );

            return { };
        }

    private:
        [[nodiscard]] std::uint64_t left_over( const symbolic::id_t e ) {
            const auto out{ m_samples.decided_in( e ) };

            if ( !out )
                m_why = "it uses a value the analysis does not follow: " + m_of.m_arena.print( e, 120 );

            return out.value_or( 0 );
        }

        void clear( symbolic::id_t& e ) {
            if ( e != symbolic::k_none )
                e = m_of.m_arena.substitute( e, m_of.m_clear, m_of.m_memo );
        }

        /// @brief drops @p e, an argument or a result, if it is only a leftover
        /// @note one that cannot be evaluated is dropped as well. usually these are flags the VM put into a register
        ///       nobody reads. if it was a real argument after all, the judge finds that the protected function always
        ///       passes the same value
        void passed( symbolic::id_t& e ) {
            if ( e == symbolic::k_none )
                return;

            if ( ( m_samples.decided_in( e ).value_or( 0xFFU ) & 0xFFU ) != 0 )
                e = symbolic::k_none;

            clear( e );
        }

        void effect( effect_t& e ) {
            clear( e.m_address );

            if ( e.m_target != symbolic::k_none && left_over( e.m_target ) != 0 )
                m_why = "it calls what a register happened to hold";

            clear( e.m_target );

            if ( e.m_kind == effect_t::e_kind::store ) {
                // as with arguments, the judge finds out whether such a word of the frame matters
                e.m_unfollowed = e.m_in_frame && !m_samples.decided_in( e.m_value );

                if ( !e.m_unfollowed )
                    e.m_left_over = left_over( e.m_value );

                if ( e.m_unfollowed || e.m_left_over == symbolic::width_mask( m_of.m_arena.at( e.m_value ).m_width ) )
                    e.m_value = symbolic::k_none;
            }

            clear( e.m_value );

            for ( auto& a : e.m_arguments )
                passed( a );

            for ( auto& x : e.m_xmms )
                passed( x );

            while ( !e.m_arguments.empty( ) && e.m_arguments.back( ) == symbolic::k_none )
                e.m_arguments.pop_back( );
        }

        /// @brief a part of the state of a loop is a leftover if no run arrives with anything else in it
        void state( const std::size_t head, const std::size_t part, effect_t::state_t& s ) {
            auto&      arena{ m_of.m_arena };
            const auto name{ arena.at( s.m_symbol ).m_symbol };
            const auto width{ arena.at( s.m_symbol ).m_width };
            const auto mask{ symbolic::width_mask( width ) };
            const auto left{ s.m_value != symbolic::k_none ? m_samples.decided_in( s.m_value ) : mask };

            // harmless as long as nothing uses it
            if ( !left )
                s.m_value = model::lost_value( arena, width );

            if ( !left || ( s.m_value != symbolic::k_none && model::is_lost( arena.at( s.m_value ).m_symbol ) ) ) {
                m_of.m_heads.note_real( head, part, true );
                return;
            }

            const auto none{ *left == mask };

            m_of.m_heads.note_real( head, part, !none || m_of.m_left == e_left::fixed );

            if ( !m_of.m_heads[ head ].m_parts[ part ].m_real ) {
                m_samples.vary( name, width, 0 );
                m_of.m_clear.emplace( name, arena.constant( 0, width ) );

                s.m_value = symbolic::k_none;

                return;
            }

            if ( const auto was{ m_last.m_values.find( name ) }; was != m_last.m_values.end( ) )
                m_samples.define( name, was->second );
            else
                m_samples.define( name, none ? symbolic::k_none : s.m_value, width );

            clear( s.m_value );
        }

        c_leftovers&          m_of;
        const recorded_run_t& m_last;
        c_samples             m_samples;
        std::string           m_why{ };
    };

    void c_leftovers::fix( const arch::gprs_t& entry, const symbolic::bindings_t& left ) {
        const auto one{ [ this ]( const std::string& symbol, const std::uint64_t value ) {
            if ( m_clear.emplace( symbol, m_arena.constant( value, k_word ) ).second )
                m_memo.clear( );
        } };

        for ( std::size_t r{ }; r < arch::k_gpr_count; ++r )
            if ( replay::is_leftover( arch::k_gpr_names[ r ] ) )
                one( arch::k_gpr_names[ r ], entry[ r ] );

        for ( const auto& [ symbol, value ] : left )
            one( symbol, value );
    }

    void c_leftovers::add( const std::string& symbol ) {
        m_clear.emplace( symbol, m_arena.constant( 0, k_word ) );
    }

    void c_leftovers::name( const std::size_t calls ) {
        if ( calls < m_calls )
            return;

        m_calls = calls + 1;

        m_memo.clear( );

        for ( const auto* const r : arch::k_gpr_names )
            if ( replay::is_leftover( r ) )
                add( r );

        for ( std::size_t r{ }; r < arch::k_xmm_count; ++r )
            for ( const std::size_t half : { 0, 1 } )
                if ( const auto symbol{ model::xmm_name( r, half ) }; !xmm_argument_of( symbol ) )
                    add( symbol );

        for ( std::size_t c{ }; c < m_calls; ++c ) {
            const auto prefix{ replay::left_prefix( c ) };

            add( replay::left_flags( c ) );

            for ( const auto* const r : arch::k_gpr_names )
                add( prefix + r );

            for ( std::size_t r{ }; r < arch::k_xmm_count; ++r )
                for ( const std::size_t half : { 0, 1 } )
                    add( prefix + model::xmm_name( r, half ) );
        }
    }

    std::expected< void, std::string > c_leftovers::take_out(
        model::effect_run_t& run, const recorded_run_t& recorded ) {
        name( recorded.m_calls.size( ) );

        return c_taking_out{ *this, recorded }( run );
    }

    void c_leftovers::forget_state( ) {
        m_memo.clear( );

        std::erase_if( m_clear, []( const auto& c ) { return c.first.starts_with( 'v' ); } );
    }

} // namespace devmp::devirt::recovery
