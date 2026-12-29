#include "exceptions.hpp"

#include <algorithm>
#include <cstddef>
#include <iterator>
#include <map>
#include <memory>
#include <ranges>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/pe/cxx_function.hpp"
#include "binary/pe/frame.hpp"
#include "binary/pe/scope_table.hpp"
#include "devirt/vmprotect/handler_behaviour.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using binary::destructor_t;
        using binary::unwinding_t;
        using binary::pe::c_call_sites;
        using binary::pe::c_cxx_function;
        using binary::pe::c_scope_table;
        using binary::pe::e_passing;
        using binary::pe::e_scopes;

        using steps_t = std::vector< unwinding_t >;

        [[nodiscard]] std::optional< c_call_sites > call_sites_of(
            const emulation::c_program& image, const binary::pe::handler_t& handler ) {
            const auto size{ static_cast< std::uint32_t >( handler.m_function.m_end - handler.m_function.m_begin ) };

            return c_call_sites::read( image.mapped( ).subspan( handler.m_data.value( ) ), size );
        }

        /// @brief the offset of the stack cookie in the frame, which a handler that checks it has in its data at @p at
        [[nodiscard]] std::uint32_t cookie_offset( const emulation::c_program& image, const binary::c_rva at ) {
            constexpr std::uint32_t k_flags{ 7 }; ///< in the low bits

            return image.read< std::uint32_t >( at ).value_or( UINT32_MAX ) & ~k_flags;
        }

        /// @brief the targets of the direct calls and jumps that the function at @p rva makes on its straight way
        [[nodiscard]] std::set< binary::c_rva > called_by( const emulation::c_program& image, binary::c_rva rva ) {
            constexpr std::size_t k_max_instructions{ 256 }; ///< such a handler hands over to another one and is short

            std::set< binary::c_rva > out{ };

            for ( std::size_t n{ }; n < k_max_instructions && image.section_at( rva ) != nullptr; ++n ) {
                const auto i{ instruction_at( image, rva ) };

                if ( !i )
                    break;

                rva += i->m_length;

                if ( const auto to{ target_of( *i, rva ) };
                     to && i->m_flow != arch::x64::e_control_flow::conditional_branch )
                    out.insert( *to );

                if ( !goes_on( *i ) )
                    break;
            }

            return out;
        }

        /// @brief the number that the function at @p rva always returns, none if it has branches or a result that
        ///        depends on something. it may begin with a jump, as with incremental linking
        [[nodiscard]] std::optional< std::int64_t > constant_result_of(
            const emulation::c_program& image, binary::c_rva rva ) {
            using arch::x64::e_control_flow;
            constexpr std::size_t k_max_instructions{ 32 };

            std::optional< std::int64_t > out{ };

            for ( std::size_t n{ }; n < k_max_instructions && image.section_at( rva ) != nullptr; ++n ) {
                const auto i{ instruction_at( image, rva ) };

                if ( !i || i->m_flow == e_control_flow::conditional_branch )
                    return std::nullopt;
                if ( i->m_flow == e_control_flow::ret )
                    return out;

                rva += i->m_length;

                if ( const auto to{ target_of( *i, rva ) }; to && i->m_flow == e_control_flow::unconditional_branch ) {
                    rva = *to;
                    continue;
                }

                if ( !goes_on( *i ) )
                    return std::nullopt;

                const auto  writes{ i->m_writes.m_registers.has_gpr( arch::k_rax ) };
                const auto& from{ i->m_operands[ 1 ] };

                if ( writes
                     && i->m_mnemonic == arch::x64::e_mnemonic::mov
                     && from.m_kind == arch::x64::e_operand_kind::immediate )
                    out = from.m_immediate;
                else if ( writes || i->m_flow == e_control_flow::call )
                    out.reset( );
            }

            return std::nullopt;
        }

        /// @brief of the function that @p handler is for, 0 if it is unknown
        [[nodiscard]] std::uint32_t frame_size(
            const emulation::c_program& image, const binary::pe::handler_t& handler ) {
            const auto frame{ binary::pe::frame_t::read( image.pe( ), handler.m_function.m_begin ) };

            return frame ? frame->m_size : 0;
        }

        /// @brief whether @p handler only checks a stack cookie. MSVC gives one to most functions with an array. it
        ///        never handles an exception, and its data is a place in the frame
        [[nodiscard]] bool only_checks_cookie(
            const emulation::c_program& image, const binary::pe::handler_t& handler ) {
            constexpr std::int64_t k_continue_search{ 1 };

            return cookie_offset( image, handler.m_data ) < frame_size( image, handler )
                && constant_result_of( image, handler.m_code ) == k_continue_search;
        }

        /// @brief the handler of the function that the code at @p rva belongs to
        [[nodiscard]] std::optional< binary::pe::handler_t > handler_for(
            const emulation::c_program& image, const binary::c_rva rva ) {
            const auto begin{ image.whole_function_begin( rva ) };

            return begin ? image.handler_of( *begin ) : std::nullopt;
        }

        /// @brief after_calls for the one that returns to @p at
        [[nodiscard]] std::optional< e_passing > after_call(
            const emulation::c_program& image, const binary::c_rva at ) {
            const auto begin{ image.whole_function_begin( at ) };

            if ( !begin )
                return std::nullopt;

            const auto handler{ image.handler_of( *begin ) };

            if ( !handler )
                return e_passing::passes;

            const auto sites{ call_sites_of( image, *handler ) };

            if ( !sites )
                return std::nullopt;

            return sites->is_sound( ) ? sites->after( static_cast< std::uint32_t >( at - *begin ) ) : e_passing::ends;
        }

        /// @brief MSVC's tables for the function with the code at @p rva, none if it has no such or not supported ones
        [[nodiscard]] std::optional< c_cxx_function > cxx_function_of(
            const emulation::c_program& image, const binary::c_rva rva ) {
            const auto handler{ handler_for( image, rva ) };
            auto       cxx{ handler ? c_cxx_function::read( image.pe( ), *handler ) : std::nullopt };

            return cxx && cxx->is_supported( ) ? std::move( cxx ) : std::nullopt;
        }

        [[nodiscard]] unwinder_t unwinder_for( const c_cxx_function& cxx ) noexcept {
            using enum unwinder_t::e_of;

            return { .m_of           = cxx.version( ) == c_cxx_function::e_version::third ? cxx_third : cxx_fourth,
                     .m_asynchronous = cxx.is_asynchronous( ),
                     .m_ends         = cxx.is_noexcept( ),
                     .m_catches      = cxx.catches( ) };
        }

        [[nodiscard]] constexpr unwinder_t::e_of unwinder_for( const e_scopes whose ) noexcept {
            switch ( whose ) {
                case e_scopes::c:           return unwinder_t::e_of::c;
                case e_scopes::delphi:      return unwinder_t::e_of::delphi;
                case e_scopes::free_pascal: return unwinder_t::e_of::free_pascal;
            }

            std::unreachable( );
        }

        /// @brief what an exception goes through that leaves the innermost handler of @p inside
        [[nodiscard]] std::optional< steps_t > steps_out_of(
            const emulation::c_program& image, const std::span< const binary::try_t > inside ) {
            steps_t out{ };

            for ( auto left{ inside.size( ) }; left-- != 0; ) {
                const auto cxx{ c_cxx_function::read_table( image.pe( ), inside[ left ] ) };

                if ( !cxx )
                    return std::nullopt;

                auto steps{ cxx->steps_out_of( inside[ left ].m_index ) };

                // one table of version 3 is for the whole function, with version 4 each handler has its own
                if ( cxx->version( ) == c_cxx_function::e_version::third )
                    return steps;

                for ( auto& step : steps )
                    step.m_depth += left;

                out.append_range( std::move( steps ) );
            }

            return out;
        }

        struct scope_handler_t {
            binary::c_rva m_at{ };
            e_scopes      m_scopes{ };
        };

        /// @brief the code of a program that only runs for exceptions
        struct exception_parts_t {
            /// catch blocks, with the functions whose tables name them
            std::map< binary::c_rva, std::set< binary::c_rva > > m_handlers{ };

            std::set< binary::c_rva > m_destructors{ }; ///< __finally blocks too
            std::set< binary::c_rva > m_moved{ };       ///< catch blocks that no table names any more

            /// by handler as functions are listed with it: the one that reads the table, which is itself or the one it
            /// hands over to after checking a stack cookie
            std::map< binary::c_rva, scope_handler_t > m_by_scopes{ };
        };

        /// @brief the handler at @p code, or the one it hands over to, if that reads a table of scopes
        [[nodiscard]] std::optional< scope_handler_t > scope_handler_at(
            const emulation::c_program& image, const binary::c_rva code ) {
            if ( const auto scopes{ scopes_read_by( image, code ) } )
                return scope_handler_t{ code, *scopes };

            for ( const auto to : called_by( image, code ) )
                if ( const auto scopes{ scopes_read_by( image, to ) } )
                    return scope_handler_t{ to, *scopes };

            return std::nullopt;
        }

        /// @brief adds the handlers that read a table of scopes, and the __finally blocks in the tables
        void find_scopes( const emulation::c_program& image, exception_parts_t& out ) {
            // a table does not say whose it is. so it is read in every way first, and then one run of the handler
            // decides
            std::map< binary::c_rva, std::map< e_scopes, std::set< binary::c_rva > > > finally{ };

            for ( const auto& f : image.functions( ) )
                if ( const auto handler{ image.handler_of( f ) } )
                    for ( const auto whose : binary::pe::k_all_scopes )
                        if ( const auto table{ c_scope_table::read( image.pe( ), *handler, whose ) } )
                            finally[ handler->m_code ][ whose ].insert_range( table->finally_blocks( ) );

            for ( auto& [ code, blocks ] : finally )
                if ( const auto handler{ scope_handler_at( image, code ) } ) {
                    out.m_by_scopes.emplace( code, *handler );
                    out.m_destructors.insert_range( blocks[ handler->m_scopes ] );
                }
        }

        [[nodiscard]] exception_parts_t find_parts( const emulation::c_program& image ) {
            exception_parts_t out{ };

            // with version 3 a catch block is listed with the table of its function. if some function with that table
            // has the try block, the others are handlers
            std::set< binary::c_rva > tables_with_try{ };

            struct candidate_t {
                binary::c_rva m_table{ };
                binary::c_rva m_begin{ };
            };

            std::vector< candidate_t >   without_try{ };
            std::vector< binary::c_rva > handlers{ };

            for ( const auto& f : image.functions( ) ) {
                const auto handler{ image.handler_of( f ) };
                const auto cxx{ handler ? c_cxx_function::read( image.pe( ), *handler ) : std::nullopt };

                if ( !cxx )
                    continue;

                for ( const auto& destructor : cxx->destructors( ) )
                    if ( destructor.m_given == destructor_t::e_given::frame )
                        out.m_destructors.insert( destructor.m_code );

                for ( const auto at : cxx->handlers( ) )
                    out.m_handlers[ at ].insert( f.m_begin );

                const auto table{ image.read< binary::c_rva >( handler->m_data ).value_or( binary::c_rva{ } ) };

                if ( cxx->describes_handler( ) )
                    out.m_handlers.try_emplace( f.m_begin );
                else if ( cxx->has_handler_code( f ) )
                    handlers.push_back( f.m_begin );
                else if ( cxx->has_try_code( f ) )
                    tables_with_try.insert( table );
                else if ( cxx->catches( ) )
                    without_try.push_back( { table, f.m_begin } );
            }

            for ( const auto& f : without_try )
                if ( tables_with_try.contains( f.m_table ) )
                    handlers.push_back( f.m_begin );

            for ( const auto begin : handlers )
                if ( out.m_handlers.try_emplace( begin ).second )
                    out.m_moved.insert( begin );

            find_scopes( image, out );

            return out;
        }

        [[nodiscard]] std::shared_ptr< const exception_parts_t > parts_of( const emulation::c_program& image ) {
            return image.facts( ).get< exception_parts_t >( [ &image ] { return find_parts( image ); } );
        }

        [[nodiscard]] std::optional< scope_handler_t > scope_handler_of(
            const emulation::c_program& image, const binary::pe::handler_t& handler ) {
            const auto parts{ parts_of( image ) };
            const auto at{ parts->m_by_scopes.find( handler.m_code ) };

            return at != parts->m_by_scopes.end( ) ? std::optional{ at->second } : std::nullopt;
        }

        /// @brief the table that @p handler reads, none if it is another kind of handler or the table is broken
        [[nodiscard]] std::optional< c_scope_table > scopes_of(
            const emulation::c_program& image, const binary::pe::handler_t& handler ) {
            const auto reader{ scope_handler_of( image, handler ) };
            auto       out{ reader ? c_scope_table::read( image.pe( ), handler, reader->m_scopes ) : std::nullopt };

            if ( !out )
                return std::nullopt;

            // the protector's tables still have the code it has lost, see with_left_code, but only its end is right. as
            // the beginning they name the end of what the protector wrote last of the block, or the end again
            for ( const auto& code : out->handling( ) ) {
                const auto left{ std::ranges::find( image.left_code( ), code.m_end, &emulation::left_code_t::m_next ) };

                if ( left != image.left_code( ).end( ) ) {
                    if ( left->m_begin != code.m_begin )
                        out->move_handling( code, left->m_begin );
                }
                else if ( code.m_begin == code.m_end ) {
                    return std::nullopt;
                }
            }

            return out;
        }

    } // namespace

    e_handling handling_of( const emulation::c_program& image, const binary::c_rva rva ) {
        const auto handler{ image.handler_of( rva ) };

        if ( !handler )
            return e_handling::none;
        if ( const auto sites{ call_sites_of( image, *handler ) }; sites && sites->is_sound( ) )
            return e_handling::call_sites;
        if ( const auto cxx{ c_cxx_function::read( image.pe( ), *handler ) } )
            return cxx->is_supported( ) ? e_handling::steps : e_handling::other;
        if ( scopes_of( image, *handler ) )
            return e_handling::steps;

        return only_checks_cookie( image, *handler ) ? e_handling::none : e_handling::other;
    }

    std::optional< e_passing > after_calls(
        const emulation::c_program& image, const std::set< binary::c_address >& places ) {
        std::optional< e_passing > out{ };

        for ( const auto place : places ) {
            const auto at{ image.rva_of( place ) };
            const auto passing{ at ? after_call( image, *at ) : std::nullopt };

            if ( !passing || ( out && *out != *passing ) )
                return std::nullopt;

            out = passing;
        }

        return out.value_or( e_passing::passes );
    }

    std::optional< unwinder_t > unwinder_of( const emulation::c_program& image, const binary::c_rva rva ) {
        if ( const auto cxx{ cxx_function_of( image, rva ) } )
            return unwinder_for( *cxx );

        const auto handler{ handler_for( image, rva ) };
        const auto reader{ handler ? scope_handler_of( image, *handler ) : std::nullopt };
        const auto scopes{ reader ? scopes_of( image, *handler ) : std::nullopt };

        if ( !scopes )
            return std::nullopt;

        return unwinder_t{ .m_of           = unwinder_for( reader->m_scopes ),
                           .m_asynchronous = true,
                           .m_catches      = scopes->catches( ) };
    }

    bool unwound_alike(
        const emulation::c_program& image, const unwinder_t& unwinder, const std::set< binary::c_address >& places ) {
        return std::ranges::all_of( places, [ & ]( const binary::c_address place ) {
            const auto at{ image.rva_of( place ) };

            return at && unwinder_of( image, *at ) == unwinder;
        } );
    }

    bool is_a_handler( const emulation::c_program& image, const binary::c_rva rva ) {
        return parts_of( image )->m_handlers.contains( rva );
    }

    bool was_a_handler( const emulation::c_program& image, const binary::c_rva rva ) {
        return parts_of( image )->m_moved.contains( rva );
    }

    bool is_handler_of_native( const emulation::c_program& image, const binary::c_rva rva ) {
        const auto parts{ parts_of( image ) };
        const auto handler{ parts->m_handlers.find( rva ) };

        const auto* const vm{ identify_vm_section( image ) };

        if ( handler == parts->m_handlers.end( ) || vm == nullptr )
            return false;

        // with version 3 the tables of other handlers name it too
        auto functions{ handler->second | std::views::filter( [ &parts ]( const binary::c_rva f ) {
                            return !parts->m_handlers.contains( f );
                        } ) };

        return !functions.empty( ) && std::ranges::none_of( functions, [ & ]( const binary::c_rva f ) {
            return vm->contains( f ) || has_lost_its_code( image, f );
        } );
    }

    std::vector< binary::c_rva > named_by_tables_of(
        const emulation::c_program& image, const binary::pe::function_t& f ) {
        const auto handler{ image.handler_of( f ) };

        if ( !handler )
            return { };
        if ( const auto cxx{ c_cxx_function::read( image.pe( ), *handler ) } )
            return cxx->places_in_code( );

        const auto scopes{ scopes_of( image, *handler ) };

        return scopes ? scopes->places_in_code( ) : std::vector< binary::c_rva >{ };
    }

    bool is_run_by_exceptions( const emulation::c_program& image, const binary::c_rva at ) {
        const auto parts{ parts_of( image ) };

        if ( const auto begin{ image.whole_function_begin( at ) } )
            return parts->m_handlers.contains( *begin ) || parts->m_destructors.contains( *begin );

        // a destructor that does not touch the stack is not listed
        const auto after{ parts->m_destructors.upper_bound( at ) };

        return after != parts->m_destructors.begin( ) && at < end_of_unlisted( image, *std::prev( after ) );
    }

    namespace {

        /// @brief unwinding_after for every kind of exception, as the tables have it
        [[nodiscard]] std::optional< steps_t > steps_after(
            const emulation::c_program& image, const binary::c_rva at, const std::span< const binary::try_t > inside ) {
            const auto begin{ image.whole_function_begin( at ) };
            const auto handler{ handler_for( image, at ) };

            // a catch block that has nothing to do for exceptions itself is listed without a table
            if ( !inside.empty( ) && begin && !handler )
                return steps_out_of( image, inside );

            if ( const auto scopes{ handler && inside.empty( ) ? scopes_of( image, *handler ) : std::nullopt } )
                return scopes->steps_after( at );

            const auto cxx{ cxx_function_of( image, at ) };

            // the places in tables of version 4 count from the beginning of the listed part
            if ( !cxx
                 || ( cxx->version( ) == c_cxx_function::e_version::fourth
                      && image.function_begin( at ) != image.whole_function_begin( at ) ) )
                return std::nullopt;

            auto steps{ cxx->steps_after( at ) };

            if ( cxx->describes_handler( ) ) {
                auto out{ inside.empty( ) ? std::nullopt : steps_out_of( image, inside ) };

                if ( out ) {
                    for ( auto& step : steps )
                        step.m_depth += inside.size( );

                    out->insert_range( out->begin( ), std::move( steps ) );
                }

                return out;
            }

            const auto depth{ cxx->depth_at( at ) };

            // the compiler knows that this call throws nothing, and the table still has what was valid before it
            if ( !inside.empty( ) && ( steps.empty( ) || depth < inside.size( ) ) )
                return steps_out_of( image, inside );

            return steps.empty( ) || depth == inside.size( ) ? std::optional{ std::move( steps ) } : std::nullopt;
        }

    } // namespace

    std::optional< steps_t > unwinding_after(
        const emulation::c_program&            image,
        const binary::c_address                place,
        const std::span< const binary::try_t > inside,
        const binary::e_exception              what ) {
        const auto at{ image.rva_of( place ) };
        const auto unwinder{ at ? unwinder_of( image, *at ) : std::nullopt };

        if ( what == binary::e_exception::raised && unwinder && !unwinder->m_asynchronous )
            return steps_t{ };

        auto out{ at ? steps_after( image, *at, inside ) : std::nullopt };

        if ( !out )
            return std::nullopt;

        for ( auto& step : *out )
            std::erase_if( step.m_catches, [ what ]( const binary::catch_t& c ) { return !c.takes( what ); } );

        std::erase_if( *out, []( const unwinding_t& step ) {
            return step.m_catches.empty( ) && !step.m_destructor.is_there( );
        } );

        // a throw that nobody catches there ends the program before anything is destroyed
        if ( unwinder && unwinder->m_ends && !unwinder->m_asynchronous )
            while ( !out->empty( ) && out->back( ).m_catches.empty( ) )
                out->pop_back( );

        return out;
    }

    std::optional< binary::passage_t > passage_at(
        const emulation::c_program& image, const binary::c_address place, const binary::e_exception what ) {
        const auto is_raised{ what == binary::e_exception::raised };
        const auto at{ image.rva_of( place ) };

        if ( !at )
            return std::nullopt;

        const auto begin{ image.whole_function_begin( *at ) };
        const auto handler{ begin ? image.handler_of( *begin ) : std::nullopt };

        if ( !handler || handling_of( image, *begin ) == e_handling::none )
            return binary::passage_t{ };

        if ( call_sites_of( image, *handler ) ) {
            // the handler of these tables ignores all exceptions but its own
            if ( is_raised )
                return binary::passage_t{ };

            const auto passing{ after_call( image, *at ) };

            return passing && *passing != e_passing::lands
                     ? std::optional{ binary::passage_t{ .m_ends = *passing == e_passing::ends } }
                     : std::nullopt;
        }

        const auto unwinder{ unwinder_of( image, *at ) };
        auto       steps{ unwinder ? unwinding_after( image, place, { }, what ) : std::nullopt };

        if ( !steps )
            return std::nullopt;

        return binary::passage_t{ .m_steps          = *std::move( steps ),
                                  .m_ends           = unwinder->m_ends && !is_raised,
                                  .m_frame_register = frame_register_of( image, *at ) };
    }

    std::optional< std::uint32_t > frame_register_of( const emulation::c_program& image, const binary::c_rva at ) {
        const auto unwinder{ unwinder_of( image, at ) };

        // a __finally block runs with the rbp of the function it belongs to
        if ( !unwinder || unwinder->m_of != unwinder_t::e_of::free_pascal || is_run_by_exceptions( image, at ) )
            return std::nullopt;

        const auto frame{ binary::pe::frame_t::read( image.pe( ), at ) };

        if ( !frame )
            return std::nullopt;

        const auto saved{ std::ranges::find( frame->m_gprs, arch::k_rbp, &binary::pe::frame_t::saved_t::m_register ) };

        return saved != frame->m_gprs.end( ) ? std::optional{ saved->m_at } : std::nullopt;
    }

    std::optional< binary::c_rva > unwinder_code( const emulation::c_program& image, const binary::c_rva rva ) {
        const auto handler{ image.handler_of( rva ) };

        if ( const auto reader{ handler ? scope_handler_of( image, *handler ) : std::nullopt } )
            return reader->m_at;
        if ( !handler || !c_cxx_function::read( image.pe( ), *handler ) )
            return std::nullopt;

        // if some other function is listed with a handler that this one calls, that is the one behind the check
        const auto called{ called_by( image, handler->m_code ) };

        for ( const auto& f : image.functions( ) )
            if ( const auto other{ image.handler_of( f ) };
                 other && called.contains( other->m_code ) && c_cxx_function::read( image.pe( ), *other ) )
                return other->m_code;

        // the offset of the cookie would follow the table, and the cookie would be above the home of callees' arguments
        const auto cookie{ cookie_offset( image, handler->m_data + sizeof( binary::c_rva ) ) };

        if ( cookie >= frame_size( image, *handler )
             || cookie < arch::k_win64.home_slots( ) * arch::c_calling_convention::k_slot )
            return handler->m_code;

        // nobody else has the handler behind the check. a handler without calls has none
        if ( const auto behind{ handed_over_by( image, handler->m_code ) } )
            return behind;

        return called.empty( ) ? std::optional{ handler->m_code } : std::nullopt;
    }

} // namespace devmp::devirt::vmprotect
