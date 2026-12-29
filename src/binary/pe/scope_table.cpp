#include "scope_table.hpp"

#include <algorithm>
#include <concepts>
#include <cstddef>
#include <ranges>
#include <span>
#include <string>
#include <tuple>
#include <utility>

#include "binary/bytes.hpp"

namespace devmp::binary::pe {

    namespace {

        constexpr std::uint32_t k_max_entries{ 0x1000 }; ///< a limit for broken files

        /// @brief the SCOPE_TABLE of C's handler. delphi's has the same fields
        struct entry_t {
            c_rva m_begin{ };
            c_rva m_end{ };
            // C: the __finally, or the filter of an __except, or k_always Delphi: k_finally, k_safecall, k_any, or
            // where a table of classes is
            c_rva m_what{ };
            // C: where the function goes on, 0 for a __finally Delphi: the __finally, or where the function goes on
            // after k_any
            c_rva m_code{ };
        };

        /// @brief Free Pascal's has them in another order
        struct pascal_entry_t {
            c_rva m_what{ }; ///< as for Delphi, but with numbers of its own
            c_rva m_begin{ };
            c_rva m_end{ }; ///< the function goes on here if the block catches
            // the __finally, or the end of the code that handles what was caught, which begins at m_end
            c_rva m_code{ };
        };

        static_assert( sizeof( pascal_entry_t ) == sizeof( entry_t ) );

        /// @brief a class that a block catches
        struct class_entry_t {
            c_rva m_class{ }; ///< Delphi: where its address is, 0 for any. Free Pascal: the class, k_any_class for any
            c_rva m_code{ };  ///< where the function goes on
        };

        // values of m_what
        constexpr c_rva k_always{ 1 };  ///< C: there is no filter
        constexpr c_rva k_finally{ 0 }; ///< Delphi and Free Pascal

        // of Delphi. anything larger is a table of classes
        constexpr c_rva k_safecall{ 1 };
        constexpr c_rva k_any{ 2 };

        // of Free Pascal. anything larger is a table of classes
        constexpr c_rva k_pascal_any{ 1 };
        constexpr c_rva k_pascal_safecall{ 2 };

        constexpr c_rva k_any_class{ UINT32_MAX };

        constexpr std::uint32_t k_count_size{ sizeof( std::uint32_t ) }; ///< every table begins with its length

        template < class T >
        [[nodiscard]] std::optional< std::vector< T > > counted_table( const c_image& image, const c_rva at ) {
            const auto count{ image.read< std::uint32_t >( at ) };

            return count && *count != 0 && *count <= k_max_entries ? image.read_table< T >( at + k_count_size, *count )
                                                                   : std::nullopt;
        }

        [[nodiscard]] std::optional< std::vector< entry_t > > entries_at(
            const c_image& image, const c_rva at, const e_scopes whose ) {
            if ( whose != e_scopes::free_pascal )
                return counted_table< entry_t >( image, at );

            const auto reorder{ []( const pascal_entry_t& e ) {
                return entry_t{ .m_begin = e.m_begin, .m_end = e.m_end, .m_what = e.m_what, .m_code = e.m_code };
            } };

            return counted_table< pascal_entry_t >( image, at ).transform( [ & ]( const auto& entries ) {
                return entries | std::views::transform( reorder ) | std::ranges::to< std::vector >( );
            } );
        }

        [[nodiscard]] catch_t catching( const c_rva type, const c_rva code ) {
            return { .m_code = code, .m_type = type, .m_in_function = true, .m_gives_object = true };
        }

        /// @brief the handlers of a table of classes, where @p any stands for all of them
        [[nodiscard]] std::optional< std::vector< catch_t > > catches_at(
            const c_image& image, const c_rva at, const c_rva any ) {
            const auto classes{ counted_table< class_entry_t >( image, at ) };
            const auto is_sound{ [ & ]( const class_entry_t& c ) {
                return image.is_code( c.m_code ) && ( c.m_class == any || image.section_at( c.m_class ) != nullptr );
            } };

            if ( !classes || !std::ranges::all_of( *classes, is_sound ) )
                return std::nullopt;

            std::vector< catch_t > out{ };

            for ( const auto& c : *classes )
                out.push_back( catching( c.m_class, c.m_code ) );

            return out;
        }

        /// @brief what a block does with an exception: it runs its __finally or asks its handlers
        struct outcome_t {
            destructor_t           m_finally{ };
            std::vector< catch_t > m_catches{ };
            c_rva                  m_handled{ }; ///< see scope_t
        };

        [[nodiscard]] std::optional< outcome_t > runs_finally(
            const c_image& image, const c_rva code, const destructor_t::e_given given ) {
            return image.is_code( code ) ? std::optional{ outcome_t{ .m_finally = { code, given } } } : std::nullopt;
        }

        [[nodiscard]] std::optional< outcome_t > outcome_for_c( const c_image& image, const entry_t& e ) {
            if ( e.m_code == c_rva{ } )
                return runs_finally( image, e.m_what, destructor_t::e_given::one_and_frame );

            if ( !image.is_code( e.m_code ) || ( e.m_what != k_always && !image.is_code( e.m_what ) ) )
                return std::nullopt;

            return outcome_t{ .m_catches = { { .m_code        = e.m_code,
                                               .m_in_function = true,
                                               .m_filter      = e.m_what != k_always ? e.m_what : c_rva{ } } } };
        }

        [[nodiscard]] std::optional< outcome_t > outcome_for_delphi( const c_image& image, const entry_t& e ) {
            if ( e.m_what == k_finally )
                return runs_finally( image, e.m_code, destructor_t::e_given::frame );

            if ( e.m_what == k_safecall || ( e.m_what == k_any && !image.is_code( e.m_code ) ) )
                return std::nullopt;

            if ( e.m_what == k_any )
                return outcome_t{ .m_catches = { catching( { }, e.m_code ) } };

            return catches_at( image, e.m_what, { } ).transform( []( std::vector< catch_t >&& catches ) {
                return outcome_t{ .m_catches = std::move( catches ) };
            } );
        }

        [[nodiscard]] std::optional< outcome_t > outcome_for_free_pascal( const c_image& image, const entry_t& e ) {
            if ( e.m_what == k_finally )
                return runs_finally( image, e.m_code, destructor_t::e_given::frame_register );

            if ( e.m_what == k_pascal_safecall || ( e.m_what == k_pascal_any && !image.is_code( e.m_end ) ) )
                return std::nullopt;

            if ( e.m_what == k_pascal_any )
                return outcome_t{ .m_catches = { catching( { }, e.m_end ) }, .m_handled = e.m_code };

            return catches_at( image, e.m_what, k_any_class )
                .transform( [ handled = e.m_code ]( std::vector< catch_t >&& catches ) {
                    return outcome_t{ .m_catches = std::move( catches ), .m_handled = handled };
                } );
        }

        [[nodiscard]] std::optional< outcome_t > outcome_of(
            const c_image& image, const entry_t& e, const e_scopes whose ) {
            switch ( whose ) {
                case e_scopes::c:           return outcome_for_c( image, e );
                case e_scopes::delphi:      return outcome_for_delphi( image, e );
                case e_scopes::free_pascal: return outcome_for_free_pascal( image, e );
            }

            std::unreachable( );
        }

    } // namespace

    std::optional< c_scope_table > c_scope_table::read(
        const c_image& image, const handler_t& handler, const e_scopes whose ) {
        const auto entries{ entries_at( image, handler.m_data, whose ) };

        if ( !entries )
            return std::nullopt;

        const auto function{ image.parts_of( handler.m_function ).back( ).m_begin };
        const auto is_inside{ [ & ]( const c_rva at ) { return image.whole_function_begin( at ) == function; } };

        c_scope_table out{ };

        out.m_whose = whose;
        out.m_at    = handler.m_data;
        out.m_scopes.reserve( entries->size( ) );

        for ( const auto& e : *entries ) {
            if ( e.m_begin > e.m_end || !is_inside( e.m_begin ) || !is_inside( c_rva{ e.m_end.value( ) - 1U } ) )
                return std::nullopt;

            // nothing can be thrown in an empty block, but Free Pascal's may tell something about the code behind it
            if ( e.m_begin == e.m_end && whose != e_scopes::free_pascal )
                continue;

            auto outcome{ outcome_of( image, e, whose ) };

            if ( !outcome )
                return std::nullopt;

            const auto is_elsewhere{ !outcome->m_catches.empty( )
                                     && std::ranges::none_of( outcome->m_catches, is_inside, &catch_t::m_code ) };

            out.m_scopes.push_back(
                { .m_begin          = e.m_begin,
                  .m_end            = e.m_end,
                  .m_finally        = outcome->m_finally,
                  .m_catches        = std::move( outcome->m_catches ),
                  .m_handled        = outcome->m_handled,
                  .m_goes_elsewhere = is_elsewhere } );
        }

        return out;
    }

    bool c_scope_table::ends_only_inner( const c_rva at ) const {
        const auto is_around{ [ at ]( const scope_t& s ) { return s.contains( at ); } };
        const auto is_catching{ [ & ]( const scope_t& s ) { return is_around( s ) && !s.m_goes_elsewhere; } };

        // the place where the function goes on has to be outside of every inner __finally and inside of every outer one
        for ( const auto& catching : m_scopes | std::views::filter( is_catching ) )
            for ( const auto& other : m_scopes | std::views::filter( is_around ) )
                for ( const auto& by : catching.m_catches )
                    if ( other.m_catches.empty( ) && other.contains( by.m_code ) == ( &other < &catching ) )
                        return false;

        return true;
    }

    bool c_scope_table::catches( ) const noexcept {
        return std::ranges::any_of( m_scopes, []( const scope_t& s ) { return !s.m_catches.empty( ); } );
    }

    std::vector< c_rva > c_scope_table::finally_blocks( ) const {
        std::vector< c_rva > out{ };

        for ( const auto& s : m_scopes )
            if ( s.m_catches.empty( ) && !std::ranges::contains( out, s.m_finally.m_code ) )
                out.push_back( s.m_finally.m_code );

        return out;
    }

    std::vector< c_scope_table::handling_t > c_scope_table::handling( ) const {
        std::vector< handling_t > out{ };

        for ( const auto& s : m_scopes )
            if ( s.catches_anything( ) && s.m_handled != c_rva{ } )
                out.push_back( { .m_begin = s.m_catches.front( ).m_code, .m_end = s.m_handled } );

        return out;
    }

    std::vector< c_rva > c_scope_table::places_in_code( ) const {
        std::vector< c_rva > out{ };

        for ( const auto& s : m_scopes ) {
            out.append_range( std::array{ s.m_begin, s.m_finally.m_code } );

            for ( const auto& by : s.m_catches )
                out.append_range( std::array{ by.m_code, by.m_filter } );
        }

        std::erase( out, c_rva{ } );

        return out;
    }

    bool c_scope_table::catches_in( const c_rva begin, const c_rva end ) const {
        const auto is_inside{ [ begin, end ]( const c_rva at ) { return at > begin && at < end; } };

        return std::ranges::any_of( m_scopes, [ & ]( const scope_t& s ) {
            return ( !s.m_catches.empty( ) && is_inside( s.m_begin ) )
                || std::ranges::any_of( s.m_catches, is_inside, &catch_t::m_code );
        } );
    }

    void c_scope_table::move_handling( const handling_t& from, const c_rva to ) {
        for ( auto& s : m_scopes )
            if ( s.catches_anything( ) && s.m_catches.front( ).m_code == from.m_begin && s.m_handled == from.m_end ) {
                s.m_catches.front( ).m_code = to;
                s.m_handled                 = c_rva{ };
                s.m_goes_elsewhere          = true;
            }
    }

    std::optional< std::vector< unwinding_t > > c_scope_table::steps_after( const c_rva at ) const {
        if ( m_whose == e_scopes::free_pascal && !ends_only_inner( at ) )
            return std::nullopt;

        std::vector< unwinding_t > out{ };

        for ( std::uint32_t k{ }; const auto& s : m_scopes ) {
            const auto index{ k++ };

            if ( at >= s.m_end && at < s.m_handled )
                out.push_back( { .m_destructor = { .m_given = destructor_t::e_given::caught } } );

            if ( !s.contains( at ) )
                continue;

            if ( s.m_catches.empty( ) )
                out.push_back( { .m_destructor = s.m_finally } );

            // one step for each: a table for C's handler has room for a single one in an entry
            for ( const auto& by : s.m_catches ) {
                out.push_back( { .m_try = { .m_table = m_at, .m_index = index }, .m_catches = { by } } );

                // the blocks around it never see the exception
                if ( by.takes_all( ) )
                    return out;
            }
        }

        return out;
    }

    namespace {

        /// @brief a number in a table of a block, or a reference with what is added to it. one without a name is to the
        ///        block itself
        struct field_t {
            std::uint32_t                m_value{ };
            std::optional< std::string > m_name{ };

            [[nodiscard]] bool is_reference( ) const noexcept { return m_name.has_value( ); }
        };

        /// @brief entry_t with references
        struct entry_fields_t {
            field_t m_begin{ };
            field_t m_end{ };
            field_t m_what{ };
            field_t m_code{ };
        };

        [[nodiscard]] field_t number( const c_rva value ) {
            return { .m_value = value.value( ) };
        }

        [[nodiscard]] field_t in_block( const std::size_t at ) {
            return { .m_value = static_cast< std::uint32_t >( at ), .m_name = std::string{ } };
        }

        class c_table_editor {
        public:
            explicit c_table_editor( object::block_t& block ) : m_block{ block } {}

            [[nodiscard]] std::span< const std::uint8_t > bytes( ) const noexcept { return m_block.m_bytes; }

            /// @brief moves the entries of a table for C's handler out of the block, with their references. none if
            ///        there is no such table
            [[nodiscard]] std::optional< std::vector< entry_fields_t > > take( const std::size_t table ) {
                const auto count{ binary::read< std::uint32_t >( m_block.m_bytes, table ) };

                if ( !count
                     || *count == 0
                     || *count > k_max_entries
                     || !fits( table + k_count_size, *count * sizeof( entry_t ), m_block.m_bytes.size( ) ) )
                    return std::nullopt;

                std::vector< entry_fields_t > out( *count );

                for ( auto at{ table + k_count_size }; auto& e : out )
                    for ( auto* const field : { &e.m_begin, &e.m_end, &e.m_what, &e.m_code } ) {
                        *field = take_field( at );

                        at += sizeof( std::uint32_t );
                    }

                return out;
            }

            /// @brief writes them back in the order that the handler of @p whose wants
            void put( const std::size_t table, const std::span< const entry_fields_t > entries, const e_scopes whose ) {
                for ( auto at{ table + k_count_size }; const auto& e : entries ) {
                    const auto fields{ whose == e_scopes::free_pascal
                                           ? std::array{ &e.m_what, &e.m_begin, &e.m_end, &e.m_code }
                                           : std::array{ &e.m_begin, &e.m_end, &e.m_what, &e.m_code } };

                    for ( const auto* const field : fields ) {
                        put_field( at, *field );

                        at += sizeof( std::uint32_t );
                    }
                }
            }

            /// @brief appends a table of the single class @p type, after which the function goes on at @p code
            [[nodiscard]] field_t add_class( const field_t& type, const field_t& code ) {
                const auto table{ align_up( m_block.m_bytes.size( ), sizeof( std::uint32_t ) ) };
                const auto entry{ table + k_count_size };

                m_block.m_bytes.resize( entry + sizeof( class_entry_t ) );

                put_field( table, { .m_value = 1 } );
                put_field( entry + offsetof( class_entry_t, m_class ), type );
                put_field( entry + offsetof( class_entry_t, m_code ), code );

                return in_block( table );
            }

        private:
            [[nodiscard]] field_t take_field( const std::size_t at ) {
                field_t out{ .m_value = binary::read< std::uint32_t >( m_block.m_bytes, at ).value_or( 0 ) };

                auto& references{ m_block.m_rva_references };

                if ( const auto found{ std::ranges::find( references, at, &object::symbol_t::m_at ) };
                     found != references.end( ) ) {
                    out.m_name = std::move( found->m_name );

                    references.erase( found );
                }

                return out;
            }

            void put_field( const std::size_t at, const field_t& field ) {
                std::ignore = binary::write( m_block.m_bytes, at, field.m_value );

                if ( field.is_reference( ) )
                    m_block.m_rva_references.push_back( { .m_name = *field.m_name, .m_at = at } );
            }

            object::block_t& m_block;
        };

        /// @brief rewrites every table of @p block for the handler of @p whose. false if there are none, or if @p
        ///        convert could not do one
        [[nodiscard]] bool convert_tables(
            object::block_t&                                                              block,
            const e_scopes                                                                whose,
            const std::predicate< c_table_editor&, std::vector< entry_fields_t >& > auto& convert ) {
            auto           has_tables{ false };
            c_table_editor editor{ block };

            for ( const auto& u : block.m_unwind )
                if ( const auto table{ block.handler_data( u ) } ) {
                    auto entries{ editor.take( *table ) };

                    if ( !entries || !convert( editor, *entries ) )
                        return false;

                    editor.put( *table, *entries, whose );

                    has_tables = true;
                }

            return has_tables;
        }

        [[nodiscard]] bool catches_class_or_all( const entry_fields_t& e ) {
            return e.m_what.is_reference( ) || e.m_what.m_value == k_always.value( );
        }

        [[nodiscard]] bool convert_entry_to_delphi( c_table_editor& editor, entry_fields_t& e ) {
            const auto is_finally{ !e.m_code.is_reference( ) };

            if ( is_finally ? !e.m_what.is_reference( ) : !catches_class_or_all( e ) )
                return false;

            if ( is_finally )
                e.m_code = std::exchange( e.m_what, number( k_finally ) );
            else
                e.m_what = e.m_what.is_reference( ) ? editor.add_class( e.m_what, e.m_code ) : number( k_any );

            return true;
        }

        /// @brief converts the blocks around one piece of code, inner ones first. each has to end where the function
        ///        goes on after it, so their ends move into the row of jumps behind the piece
        [[nodiscard]] bool convert_piece_to_free_pascal(
            c_table_editor&                   editor,
            const std::span< entry_fields_t > blocks,
            const jump_at_t&                  jump_at,
            const std::string_view            done_with ) {
            const auto end_of_piece{ blocks.front( ).m_end };
            auto       end{ std::size_t{ end_of_piece.m_value } }; ///< of the next block

            // the row begins with a jump over all of it
            if ( std::ranges::any_of( blocks, [ done_with ]( const entry_fields_t& e ) {
                     return e.m_code.is_reference( ) && e.m_what.m_name != done_with;
                 } ) ) {
                const auto over{ jump_at( editor.bytes( ), end ) };

                if ( !over )
                    return false;

                end = over->m_end;
            }

            for ( auto& e : blocks ) {
                if ( !e.m_code.is_reference( ) ) {
                    if ( !e.m_what.is_reference( ) )
                        return false;

                    e.m_end  = in_block( end );
                    e.m_code = std::exchange( e.m_what, number( k_finally ) );
                }
                else if ( e.m_what.m_name == done_with ) {
                    // an empty block, and the piece itself is the code that handles what was caught
                    e.m_end  = e.m_begin;
                    e.m_what = number( k_pascal_any );
                    e.m_code = end_of_piece;
                }
                else {
                    const auto jump{ jump_at( editor.bytes( ), end ) };

                    if ( !jump || jump->m_to != e.m_code.m_value || !catches_class_or_all( e ) )
                        return false;

                    e.m_end  = in_block( end );
                    e.m_what = e.m_what.is_reference( ) ? editor.add_class( e.m_what, e.m_end )
                                                        : number( k_pascal_any );

                    // the jump passes for the code that handles it: with nothing there the entry would look like one of
                    // the protector's, which have lost that code
                    e.m_code = in_block( jump->m_end );

                    end = jump->m_end;
                }
            }

            return true;
        }

    } // namespace

    bool convert_to_delphi( object::block_t& block ) {
        return convert_tables(
            block, e_scopes::delphi, []( c_table_editor& editor, std::vector< entry_fields_t >& entries ) {
                return std::ranges::all_of( entries, [ &editor ]( entry_fields_t& e ) {
                    return convert_entry_to_delphi( editor, e );
                } );
            } );
    }

    bool convert_to_free_pascal( object::block_t& block, const jump_at_t& jump_at, const std::string_view done_with ) {
        return convert_tables(
            block, e_scopes::free_pascal, [ & ]( c_table_editor& editor, std::vector< entry_fields_t >& entries ) {
                // LLVM lists all the blocks around one piece of code, then those around the next
                const auto is_same_piece{ []( const entry_fields_t& one, const entry_fields_t& next ) {
                    return one.m_begin.m_value == next.m_begin.m_value;
                } };

                return std::ranges::all_of( entries | std::views::chunk_by( is_same_piece ), [ & ]( const auto piece ) {
                    return convert_piece_to_free_pascal( editor, piece, jump_at, done_with );
                } );
            } );
    }

} // namespace devmp::binary::pe
