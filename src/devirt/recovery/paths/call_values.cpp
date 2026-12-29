#include "call_values.hpp"

#include <cstdint>
#include <format>
#include <optional>
#include <set>

#include "arch/registers.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::effect_t;

        using arch::k_word;

        /// @brief what is known about bytes of memory from the reads and stores of a run so far
        class c_known_bytes {
        public:
            explicit c_known_bytes( symbolic::c_arena& arena ) : m_arena{ arena } {}

            /// @brief the @p size bytes at @p at have @p value
            void put( const binary::c_address at, const std::uint8_t size, const symbolic::id_t value ) {
                for ( std::uint8_t i{ }; i < size; ++i )
                    m_bytes.insert_or_assign( at + i, byte_t{ value, i } );
            }

            void lose( const binary::c_address at, const std::uint8_t size ) {
                for ( std::uint8_t i{ }; i < size; ++i )
                    m_bytes.erase( at + i );
            }

            void lose_all( ) { m_bytes.clear( ); }

            /// @brief these bytes, if they are consecutive bytes of one value
            [[nodiscard]] std::optional< symbolic::id_t > at( const binary::c_address at, const std::uint8_t size ) {
                const auto first{ m_bytes.find( at ) };

                if ( first == m_bytes.end( ) )
                    return std::nullopt;

                const auto [ value, from ]{ first->second };

                for ( std::uint8_t i{ 1 }; i < size; ++i )
                    if ( const auto b{ m_bytes.find( at + i ) };
                         b == m_bytes.end( ) || b->second.m_value != value || b->second.m_byte != from + i )
                        return std::nullopt;

                const auto shift{ m_arena.constant( 8ULL * from, m_arena.at( value ).m_width ) };

                return m_arena.extract( m_arena.binary( symbolic::e_kind::shr, value, shift ), size );
            }

        private:
            struct byte_t {
                symbolic::id_t m_value{ };
                std::uint8_t   m_byte{ };
            };

            symbolic::c_arena&                              m_arena;
            std::unordered_map< binary::c_address, byte_t > m_bytes{ };
        };

    } // namespace

    symbolic::id_t c_call_values::constant( const effect_t& load, names_t& known ) const {
        const auto address{ m_arena.substitute( load.m_address, known.m_names, known.m_memo ) };

        return m_arena.at( address ).m_kind == symbolic::e_kind::constant
                 ? m_arena.constant( m_image.read_number( load.m_at, load.m_size ).value_or( 0 ), load.m_size )
                 : m_arena.load( address, load.m_size );
    }

    const c_call_values::names_t& c_call_values::of_run( const std::size_t run ) {
        const auto [ it, added ]{ m_of_runs.try_emplace( run ) };
        auto& known{ it->second };

        if ( !added )
            return known;

        const auto resolved{
            [ & ]( const symbolic::id_t e ) { return m_arena.substitute( e, known.m_names, known.m_memo ); } };

        c_known_bytes memory{ m_arena };

        const auto read{ [ & ]( const effect_t& e ) {
            if ( is_constant( m_image, e.m_at, e.m_size ) )
                return constant( e, known );

            if ( const auto was{ memory.at( e.m_at, e.m_size ) } )
                return *was;

            memory.put( e.m_at, e.m_size, e.m_value );

            return e.m_value;
        } };

        // each effect is expressed by those before it
        for ( const auto& e : m_runs[ run ].m_effects )
            switch ( e.m_kind ) {
                case effect_t::e_kind::call:    memory.lose_all( ); break;
                case effect_t::e_kind::compute: // what it writes stays a symbol
                case effect_t::e_kind::reserve: // no run has it
                case effect_t::e_kind::leave:
                case effect_t::e_kind::raise:   break;
                case effect_t::e_kind::store:
                    if ( e.m_value != symbolic::k_none )
                        memory.put( e.m_at, e.m_size, resolved( e.m_value ) );
                    else
                        memory.lose( e.m_at, e.m_size );

                    break;
                case effect_t::e_kind::load: known.m_names[ m_arena.at( e.m_value ).m_symbol ] = read( e ); break;
                case effect_t::e_kind::arrive:
                    for ( const auto& s : e.m_state )
                        if ( s.m_symbol != symbolic::k_none )
                            known.m_names[ m_arena.at( s.m_symbol ).m_symbol ] = s.m_value != symbolic::k_none
                                                                                   ? resolved( s.m_value )
                                                                                   : m_arena.constant( 0, k_word );

                    break;
            }

        return known;
    }

    symbolic::id_t c_call_values::expanded( const std::size_t run, const std::size_t piece, const symbolic::id_t e ) {
        auto& known{ m_of_pieces[ { run, piece } ] };

        if ( const auto done{ known.m_memo.find( e ) }; done != known.m_memo.end( ) )
            return done->second;

        const auto& at{ m_runs[ run ].m_pieces[ piece ] };
        const auto& whole{ of_run( run ).m_names };

        std::set< std::string > used{ };

        m_arena.collect_symbols( e, used );

        for ( const auto& name : used ) {
            if ( known.m_names.contains( name ) )
                continue;

            const auto width{ width_of_input( name ).value_or( k_word ) };

            if ( const auto part{ model::state_part( name ) } ) {
                const auto& symbol{ at.m_state[ *part ] };

                // this visit may not have had such a part
                known.m_names[ name ] =
                    m_arena.extract( symbol.empty( ) ? m_arena.constant( 0, k_word ) : whole.at( symbol ), width );
            }
            else if ( const auto call{ number_after( name, "call" ) } ) {
                known.m_names[ name ] = m_arena.symbol( std::format( "call{}", *call + at.m_calls ), width );
            }
            else if ( const auto of_second{ model::call_of_second( name ) } ) {
                known.m_names[ name ] = m_arena.symbol( model::second_name( *of_second + at.m_calls ), width );
            }
            else if ( const auto half{ answer_of_xmm0( name ) } ) {
                known.m_names[ name ] =
                    m_arena.symbol( model::answer_name( half->m_call + at.m_calls, half->m_half ), width );
            }
            else if ( const auto load{ number_after( name, "m" ) } ) {
                const auto of_run_named{ std::format( "m{}_{}", *load + at.m_loads, width ) };
                const auto one{ whole.find( of_run_named ) };

                known.m_names[ name ] = one != whole.end( ) ? one->second : m_arena.symbol( of_run_named, width );
            }
        }

        return m_arena.substitute( e, known.m_names, known.m_memo );
    }

} // namespace devmp::devirt::recovery
