#include "wholes.hpp"

#include <algorithm>
#include <iterator>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "symbolic/expr/demanded.hpp"
#include "symbolic/expr/known_bits.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic {

    namespace {

        /// @brief which bits of the expressions are read, the last one made first: whatever reads an expression was
        ///        made after it, so by then all its readers were seen
        class c_reads {
        public:
            explicit c_reads( const c_arena& arena ) : m_arena{ arena } {}

            void add( const id_t e, const std::uint64_t bits ) {
                if ( const auto read{ bits & width_mask( m_arena.at( e ).m_width ) }; read != 0 )
                    m_left[ e ] |= read;
            }

            /// @brief adds what the bits @p bits of @p e are computed from
            void add_operands( const id_t e, const std::uint64_t bits ) {
                const auto& n{ m_arena.at( e ) };

                if ( is_leaf( n.m_kind ) )
                    return;

                for ( const auto& [ operand, asked ] :
                      std::views::zip( operands( n ), bits_of_operands( m_arena, m_nothing, n, bits ) ) )
                    if ( operand != k_none )
                        add( operand, asked );
            }

            [[nodiscard]] std::optional< std::pair< id_t, std::uint64_t > > next( ) {
                if ( m_left.empty( ) )
                    return std::nullopt;

                const auto last{ std::prev( m_left.end( ) ) };
                const auto out{ *last };

                m_left.erase( last );

                return out;
            }

        private:
            const c_arena&                  m_arena;
            c_known_bits                    m_nothing{ m_arena, 0 }; ///< bits nobody reads may change, so none is known
            std::map< id_t, std::uint64_t > m_left{ };
        };

        /// @brief the symbols and addresses that expressions depend on. equal sets are kept once
        class c_leaves {
        public:
            explicit c_leaves( const c_arena& arena ) : m_arena{ arena } {}

            /// @brief whether @p e depends on everything @p other does
            [[nodiscard]] bool has_all( const id_t e, const id_t other ) {
                return std::ranges::includes( of( e ), of( other ) );
            }

        private:
            using set_t = std::vector< id_t >; ///< ascending

            [[nodiscard]] const set_t& of( const id_t e ) {
                post_order(
                    e, [ this ]( const id_t x ) { return m_done.contains( x ); },
                    [ this ]( const id_t x ) { return operands( m_arena.at( x ) ); },
                    [ this ]( const id_t x ) { m_done.emplace( x, collected( x ) ); } );

                return *m_done.at( e );
            }

            /// @brief those of @p e from those of its operands
            [[nodiscard]] const set_t* collected( const id_t e ) {
                const auto& n{ m_arena.at( e ) };

                if ( is_leaf( n.m_kind ) ) {
                    const auto counts{ n.m_kind != e_kind::constant
                                       || m_arena.is_address( n, width_mask( n.m_width ) ) };

                    return kept( counts ? set_t{ e } : set_t{ } );
                }

                const auto* out{ kept( { } ) };

                for ( const auto o : operands( n ) )
                    if ( o != k_none )
                        out = joined( out, m_done.at( o ) );

                return out;
            }

            [[nodiscard]] const set_t* joined( const set_t* const a, const set_t* const b ) {
                if ( a == b || b->empty( ) )
                    return a;
                if ( a->empty( ) )
                    return b;

                auto& known{ m_joined[ { a, b } ] };

                if ( known == nullptr ) {
                    set_t all{ };

                    std::ranges::set_union( *a, *b, std::back_inserter( all ) );

                    known = kept( std::move( all ) );
                }

                return known;
            }

            /// @brief the one set equal to @p set, which stays where it is
            [[nodiscard]] const set_t* kept( set_t set ) { return &*m_sets.insert( std::move( set ) ).first; }

            const c_arena&                                                    m_arena;
            std::set< set_t >                                                 m_sets{ };
            std::map< std::pair< const set_t*, const set_t* >, const set_t* > m_joined{ };
            std::unordered_map< id_t, const set_t* >                          m_done{ };
        };

        class c_wholes {
        public:
            explicit c_wholes( c_arena& arena ) : m_arena{ arena }, m_leaves{ arena }, m_copies{ arena.copies( ) } {
                std::ranges::sort( m_copies );

                m_copies.erase( std::ranges::unique( m_copies ).begin( ), m_copies.end( ) );
            }

            /// @brief decides which expressions in @p all are copies to be replaced, and by which value
            void find( const std::span< const read_t > all ) {
                each_read( all, [ this ]( const id_t e, const std::uint64_t bits ) {
                    m_computed.insert( e );

                    for ( const auto& c : copies_at( e ) )
                        if ( is_like( c, bits ) )
                            ++m_times[ c.m_of ];

                    return e;
                } );

                each_read( all, [ this ]( const id_t e, const std::uint64_t bits ) {
                    const auto whole{ whole_of( e, bits ) };

                    if ( whole != e )
                        m_whole.emplace( e, whole );

                    return whole;
                } );
            }

            /// @brief @p root with the values in place of the copies
            [[nodiscard]] id_t replaced( const id_t root ) {
                post_order(
                    root, [ this ]( const id_t x ) { return m_made.contains( x ); },
                    [ this ]( const id_t x ) { return parts_of( x ) | std::views::reverse; },
                    [ this ]( const id_t x ) {
                        auto parts{ parts_of( x ) };

                        for ( auto& o : parts )
                            if ( o != k_none )
                                o = m_made.at( o );

                        m_made.emplace( x, m_whole.contains( x ) ? parts.front( ) : m_arena.with_operands( x, parts ) );
                    } );

                return m_made.at( root );
            }

        private:
            /// @brief calls @p visit with everything that is read for @p all and the bits read of it, readers first
            /// @param visit returns what to go on with, the same expression or an older one in its place
            void each_read( const std::span< const read_t > all, const auto& visit ) const {
                c_reads left{ m_arena };

                for ( const auto& r : all )
                    left.add( *r.m_e, r.m_bits );

                while ( const auto next{ left.next( ) } ) {
                    const auto [ e, bits ]{ *next };

                    if ( const auto other{ visit( e, bits ) }; other != e )
                        left.add( other, bits );
                    else
                        left.add_operands( e, bits );
                }
            }

            /// @brief what has to be done before @p x: the value in its place, or its operands
            [[nodiscard]] operands_t parts_of( const id_t x ) const {
                const auto whole{ m_whole.find( x ) };
                return whole != m_whole.end( ) ? operands_t{ whole->second } : operands( m_arena.at( x ) );
            }

            [[nodiscard]] std::span< const c_arena::copy_t > copies_at( const id_t e ) const {
                return std::ranges::equal_range( m_copies, e, { }, &c_arena::copy_t::m_copy );
            }

            /// @brief whether the copy and the value have the same bits @p bits
            [[nodiscard]] static bool is_like( const c_arena::copy_t& c, const std::uint64_t bits ) noexcept {
                return ( bits & ~c.m_bits ) == 0;
            }

            /// @brief the value to have in place of @p e, of which the bits @p bits are read. @p e if there is none
            [[nodiscard]] id_t whole_of( const id_t e, const std::uint64_t bits ) {
                for ( const auto& c : copies_at( e ) )
                    if ( is_like( c, bits )
                         && ( m_computed.contains( c.m_of ) || is_one_of_several( c ) )
                         && !m_arena.may_lack_value( c.m_of )
                         && m_leaves.has_all( e, c.m_of ) )
                        return c.m_of;

                return e;
            }

            /// @brief whether more copies of the value are computed, with the same operation as the value itself
            [[nodiscard]] bool is_one_of_several( const c_arena::copy_t& c ) const {
                const auto times{ m_times.find( c.m_of ) };

                return times != m_times.end( )
                    && times->second > 1
                    && m_arena.at( c.m_copy ).m_kind == m_arena.at( c.m_of ).m_kind;
            }

            c_arena&                                m_arena;
            c_leaves                                m_leaves;
            std::vector< c_arena::copy_t >          m_copies;
            std::unordered_set< id_t >              m_computed{ };
            std::unordered_map< id_t, std::size_t > m_times{ }; ///< how many copies of a value are computed
            std::unordered_map< id_t, id_t >        m_whole{ }; ///< what goes in place of a copy
            std::unordered_map< id_t, id_t >        m_made{ };
        };

    } // namespace

    void use_wholes( c_arena& arena, const std::span< const read_t > all ) {
        if ( arena.copies( ).empty( ) )
            return;

        c_wholes wholes{ arena };

        wholes.find( all );

        for ( const auto& r : all )
            *r.m_e = wholes.replaced( *r.m_e );
    }

} // namespace devmp::symbolic
