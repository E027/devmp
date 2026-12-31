#include "callees.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <format>

#include "arch/calling_convention.hpp"
#include "arch/x64/decoder.hpp"
#include "devirt/vmprotect/callers.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/kept_registers.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/register_arguments.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "devirt/vmprotect/stack_arguments.hpp"

namespace devmp::devirt::vmprotect {

    using arch::c_register_set;
    using arch::x64::e_control_flow;
    using arch::x64::instruction_t;

    namespace {

        /// @brief whether some instruction that ends at @p at is a call
        [[nodiscard]] bool follows_a_call( const emulation::c_program& image, const binary::c_rva at ) {
            constexpr std::uint32_t k_min_size{ 2 };
            constexpr std::uint32_t k_max_size{ 8 };

            for ( auto size{ k_min_size }; size <= k_max_size && size <= at.value( ); ++size )
                if ( const auto i{ instruction_at( image, binary::c_rva{ at.value( ) - size } ) };
                     i && i->m_length == size && i->m_flow == e_control_flow::call )
                    return true;

            return false;
        }

        /// @brief whether @p at lies in the code of a function that begins at @p begin and is not in the exception
        ///        table
        [[nodiscard]] bool is_in_unlisted(
            const emulation::c_program& image, const binary::c_rva begin, const binary::c_rva at ) {
            return at >= begin && at < end_of_unlisted( image, begin );
        }

        /// @brief what @p known has for @p at, from @p work_out if that was not asked for before
        template < typename Value >
        [[nodiscard]] const Value& remembered(
            std::map< binary::c_rva, Value >& known, const binary::c_rva at, const auto& work_out ) {
            const auto [ entry, is_new ]{ known.try_emplace( at ) };

            if ( is_new )
                entry->second = work_out( );

            return entry->second;
        }

    } // namespace

    bool is_return_address( const emulation::c_program& image, const binary::c_address at ) {
        const auto rva{ image.rva_of( at ) };

        if ( !rva )
            return false;

        return is_protector_code( image, *rva )
            || ( is_program_code( image, *rva )
                 && image.function_begin( *rva ) != *rva
                 && follows_a_call( image, *rva ) );
    }

    std::string why_not_called( const std::string_view name ) {
        if ( arch::is_vectorcall( name ) )
            return std::format( "it calls {}, which takes whole vectors", name );

        // compilers give it the frame of its caller as well, and longjmp unwinds to that one. the new code has another
        if ( name.contains( "setjmp" ) )
            return std::format( "it calls {}, which comes back a second time", name );

        return { };
    }

    c_callees::c_callees( const emulation::c_program& image, const emulation::c_program* const before )
        : m_image{ image },
          m_known{ before != nullptr ? *before : image },
          m_names{ image } {
        for ( const auto& s : image.sections( ) )
            if ( is_program_code( s ) )
                m_code.emplace_back( image.address_of( s.m_rva ), image.address_of( s.m_rva ) + s.m_virtual_size );
    }

    const std::set< std::string >& c_callees::never_return( ) {
        const std::scoped_lock lock{ m_mutex };

        return no_return( ).names( );
    }

    bool c_callees::is_called( const binary::c_address at, const emulation::arrival_t& how ) {
        const auto rva{ m_image.rva_of( at ) };

        if ( !rva
             || !is_program_code( m_image, *rva )
             || loses_return_address( m_image, *rva )
             || is_for_an_exception( *rva )
             || is_jumped_to( *rva, how ) )
            return false;

        // where the jump arrives, the name shows what it is
        if ( const auto import{ m_names.jumps_to( *rva ) }; import && !why_not_called( *import ).empty( ) )
            return false;

        const std::scoped_lock lock{ m_mutex };

        if ( how.m_returns_to ) {
            const auto place{ m_image.rva_of( *how.m_returns_to ) };

            if ( !place || !is_of_the_function( *place, how.m_entry ) || is_a_piece_called( *rva, *place ) )
                return false;
        }
        else if ( !m_image.is_called_at( *rva ) && !is_another( *rva, how.m_entry ) ) {
            return false;
        }

        // one the exception table does not list is a leaf, and nothing tells where that begins
        const auto may_begin_here{ !m_image.function_begin( *rva ) || m_image.is_called_at( *rva ) };

        return may_begin_here && taken( ).takes_only_arguments( *rva );
    }

    c_register_set c_callees::vectors_of( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva || !is_program_code( m_known, *rva ) )
            return { };

        const std::scoped_lock lock{ m_mutex };

        return taken( ).whole_vectors( *rva );
    }

    std::optional< std::size_t > c_callees::arguments_of( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return std::nullopt;

        const std::scoped_lock lock{ m_mutex };

        return remembered( m_arguments, *rva, [ & ] { return arguments_taken( m_known, *rva, no_return( ) ); } );
    }

    c_register_set c_callees::kept_over( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return { };

        const std::scoped_lock lock{ m_mutex };

        return kept_at( *rva );
    }

    bool c_callees::gives_second( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return m_known.import_at( at ) == nullptr && pointed_to_gives_second( );

        const std::scoped_lock lock{ m_mutex };

        return !second_at( *rva ).empty( );
    }

    bool c_callees::pointed_to_gives_second( ) const {
        return c_callers{ m_known }.gives_seconds( );
    }

    c_register_set c_callees::unread_by( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return { };

        const std::scoped_lock lock{ m_mutex };

        const auto left_by_call{
            [ this ]( const instruction_t& call, const binary::c_rva next ) -> std::optional< c_register_set > {
                if ( no_return( ).ends_in( call, next ) )
                    return std::nullopt;

                // the register of a second result may still hold what the function was given
                const auto to{ target_of( call, next ) };
                return to ? kept_at( *to ) | second_at( *to ) : c_register_set{ };
            } };

        return remembered( m_unread, *rva, [ & ] {
            return arguments_unread( m_known, *rva, second_at( *rva ), left_by_call );
        } );
    }

    c_register_set c_callees::xmms_read_by( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return { };

        const std::scoped_lock lock{ m_mutex };

        return remembered( m_xmms_read, *rva, [ & ] {
            const c_callers callers{ m_known };
            c_register_set  out{ };

            for ( std::size_t k{ }; k < arch::c_calling_convention::k_registers; ++k )
                if ( const auto xmm{ c_register_set::xmm( k ) }; callers.takes( *rva, xmm ) )
                    out |= xmm;

            return out;
        } );
    }

    bool c_callees::gives_vector( const binary::c_address at ) {
        const auto rva{ m_known.rva_of( at ) };

        if ( !rva )
            return false;

        const std::scoped_lock lock{ m_mutex };

        return std::ranges::any_of( c_callers{ m_known }.places_behind( *rva ), [ this ]( const binary::c_rva place ) {
            return taken( ).takes_vector( place );
        } );
    }

    const c_no_return& c_callees::no_return( ) {
        if ( !m_no_return )
            m_no_return.emplace( m_known );

        return *m_no_return;
    }

    c_taken_registers& c_callees::taken( ) {
        if ( !m_taken )
            m_taken.emplace( m_known, no_return( ) );

        return *m_taken;
    }

    c_register_set c_callees::kept_at( const binary::c_rva at ) {
        return remembered( m_kept, at, [ & ] { return kept_by( m_known, at ); } );
    }

    c_register_set c_callees::second_at( const binary::c_rva at ) {
        return remembered( m_second, at, [ & ] {
            constexpr auto  k_second{ c_register_set::gpr( arch::k_win64.second_result( ) ) };
            const c_callers callers{ m_known };

            // what follows the call of a function that never returns does not read its result
            const auto has_one{ ( callers.gives_seconds( ) || callers.is_read_behind( at, k_second ) )
                                && !kept_at( at ).meets( k_second )
                                && !no_return( ).names( ).contains( emulation::name_of( { .m_own = at } ) ) };

            return has_one ? k_second : c_register_set{ };
        } );
    }

    bool c_callees::goes_back_to_vm( const binary::c_rva at ) {
        return remembered( m_go_back, at, [ & ] { return leads_to_vm( m_image, at ); } );
    }

    bool c_callees::is_another( const binary::c_rva at, const binary::c_address entry ) {
        const auto from{ m_image.rva_of( entry ) };

        // all code of a listed function is listed too, and a function that runs in the VM has none here
        return from
            && ( m_image.function_begin( *from ) || goes_back_to_vm( *from ) || !is_in_unlisted( m_image, *from, at ) )
            && !taken( ).leads_to_vm( at );
    }

    bool c_callees::is_of_the_function( const binary::c_rva place, const binary::c_address entry ) {
        if ( is_protector_code( m_image, place ) )
            return true;
        if ( !is_program_code( m_image, place ) )
            return false;
        if ( goes_back_to_vm( place ) || is_for_an_exception( place ) )
            return true;

        const auto function{ m_image.whole_function_begin( place ) };
        const auto at{ m_image.rva_of( entry ) };

        // nobody calls a part that the compiler moved away, only its own function gets there
        if ( function && !m_image.is_called_at( *function ) )
            return true;

        return function && at && function == m_image.whole_function_begin( *at );
    }

    bool c_callees::is_a_piece_called( const binary::c_rva at, const binary::c_rva returns_to ) {
        const auto called{ called_before( m_image, returns_to ) };

        return called
            && ( *called == at || is_protector_code( m_image, *called ) )
            && ( is_protector_code( m_image, returns_to ) || goes_back_to_vm( returns_to ) )
            && taken( ).leads_to_vm( at );
    }

    bool c_callees::is_jumped_to( const binary::c_rva at, const emulation::arrival_t& how ) const {
        const auto from{ how.m_from ? m_image.rva_of( *how.m_from ) : std::nullopt };
        const auto i{ from ? program_instruction_at( m_image, *from ) : std::nullopt };

        if ( !i || target_of( *i, *from + i->m_length ) != at )
            return false;
        if ( is_between_pieces( m_image, *from, at ) )
            return true;
        if ( i->m_flow == e_control_flow::call || m_image.is_called_at( at ) || is_for_an_exception( *from ) )
            return false;

        const auto entry{ m_image.rva_of( how.m_entry ) };
        const auto begin{ m_image.whole_function_begin( *from ) };

        if ( !entry || begin != m_image.whole_function_begin( *entry ) )
            return true;

        return !begin && !is_in_unlisted( m_image, *entry, *from );
    }

    bool c_callees::is_for_an_exception( const binary::c_rva at ) const {
        return is_run_by_exceptions( m_image, at ) || ( &m_known != &m_image && is_run_by_exceptions( m_known, at ) );
    }

} // namespace devmp::devirt::vmprotect
