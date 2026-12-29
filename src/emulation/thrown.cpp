#include "thrown.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/windows/exception.hpp"
#include "emulation/processor/layout.hpp"

namespace devmp::emulation {

    namespace {

        using arch::k_word;

        constexpr std::size_t k_frame_argument{ 1 }; // destructors, filters and handlers get the frame there

    } // namespace

    c_passing_exception::c_passing_exception(
        c_machine& machine, const binary::pe::c_image& image, const passage_of_t& passage_of, const throw_t& what )
        : m_machine{ machine },
          m_image{ image },
          m_passage_of{ passage_of },
          m_kind{ binary::e_exception::thrown },
          m_what{ what },
          m_in{ machine, image, machine.address_in( e_register::rsp ) },
          m_terminates{ is_stopped_by_noexcept( ) } {}

    c_passing_exception::c_passing_exception(
        c_machine&                 machine,
        const binary::pe::c_image& image,
        const passage_of_t&        passage_of,
        const throw_t&             what,
        c_caller                   in )
        : m_machine{ machine },
          m_image{ image },
          m_passage_of{ passage_of },
          m_kind{ binary::e_exception::raised },
          m_what{ what },
          m_in{ in } {}

    bool c_passing_exception::is_stopped_by_noexcept( ) const {
        auto in{ m_in };
        auto left{ m_what.m_handler };

        do {
            const auto passage{ m_passage_of( in.place( ), m_kind ) };

            if ( !passage )
                return false;

            for ( const auto& step : passage->m_steps ) {
                if ( left < step.m_catches.size( ) )
                    return false;

                left -= step.m_catches.size( );
            }

            if ( passage->m_ends )
                return true;
        } while ( in.go_up( ) );

        return false;
    }

    void c_passing_exception::read_passage( ) {
        m_passage = m_passage_of( place( ), m_kind );

        if ( !m_passage )
            throw passage_error_t( std::format( "no table says what an exception does at {:#x}", place( ) ) );

        // under a virtual machine rbp is only known as it was at the start of the function. the compiler's rule for it
        // is better than that
        if ( const auto& in_frame{ m_passage->m_frame_register }; in_frame && m_in.is_in_vm( ) )
            m_in.point_into_frame( arch::k_rbp, *in_frame );
    }

    c_passing_exception::e_next c_passing_exception::go_on( const std::uint64_t returned ) {
        if ( m_terminates )
            return e_next::terminates;

        if ( !m_passage )
            read_passage( );

        m_in.put_registers( m_machine );

        if ( m_caught_by ) {
            const auto to{ m_caught_by->goes_on_at( returned, m_image.base( ) ) };

            if ( !to )
                throw passage_error_t(
                    std::format( "a handler returned {:#x}, which is no place to go on", returned ) );

            m_over = true;
            return_to( *to, m_in.rsp( ) );
            return e_next::runs;
        }

        for ( ; m_passage && m_next < m_passage->m_steps.size( ); ++m_next, m_looked_at = 0 )
            if ( run_step( m_passage->m_steps[ m_next ] ) )
                return e_next::runs;

        return e_next::leaves;
    }

    bool c_passing_exception::run_step( const binary::unwinding_t& step ) {
        if ( step.m_destructor.m_code != binary::c_rva{ } ) {
            run_destructor( step.m_destructor );

            ++m_next;

            return true;
        }

        if ( step.m_destructor.is_there( ) ) {
            m_asked.emplace_back( );
            return false;
        }

        while ( m_looked_at < step.m_catches.size( ) )
            if ( const auto filter{ step.m_catches[ m_looked_at++ ].m_filter }; filter != binary::c_rva{ } ) {
                run_filter( filter );
                return true;
            }

        if ( const auto k{ m_what.m_handler - m_passed };
             k < step.m_catches.size( ) || std::ranges::any_of( step.m_catches, &binary::catch_t::takes_all ) ) {
            m_caught_by = step.m_catches[ std::min( k, step.m_catches.size( ) - 1 ) ];
            run_handler( *m_caught_by );
            return true;
        }

        m_passed += step.m_catches.size( );

        return false;
    }

    void c_passing_exception::leave( ) {
        if ( const auto from{ place( ) }; !m_in.go_up( ) )
            throw passage_error_t( std::format( "it is unknown who called the function at {:#x}", from ) );

        m_in.put_registers( m_machine );
        m_passage.reset( );

        m_next      = 0;
        m_looked_at = 0;
    }

    void c_passing_exception::return_to( const binary::c_address to, const binary::c_address rsp ) {
        const auto at{ rsp - k_word };

        if ( !m_machine.put( at, to.value( ) ) )
            throw passage_error_t( std::format( "no stack for an exception to go to {:#x}", to ) );

        m_machine.set( e_register::rsp, at );
    }

    void c_passing_exception::call(
        const binary::c_rva function, const std::size_t index, const std::uint64_t argument ) {
        const auto rsp{ m_in.rsp( ) - k_handler_depth };

        if ( !m_machine.put( rsp, layout::k_step_done.value( ) ) )
            throw passage_error_t( std::format( "no stack to call {:#x} on", function ) );

        m_machine.set_gpr( arch::k_win64.register_of( index ), argument );

        return_to( m_image.address_of( function ), rsp );
    }

    void c_passing_exception::run_destructor( const binary::destructor_t& destructor ) {
        using enum binary::destructor_t::e_given;

        const auto& [ code, given, offset ]{ destructor };
        const auto frame_at{ m_in.frame( ) };
        const auto object_at{ frame_at + offset };

        if ( given == one_and_frame )
            m_machine.set_gpr( arch::k_win64.register_of( 0 ), 1 );

        switch ( given ) {
            case frame:
            case one_and_frame:  call( code, k_frame_argument, frame_at.value( ) ); break;
            case object:         call( code, 0, object_at.value( ) ); break;
            case pointer:        call( code, 0, m_machine.get< std::uint64_t >( object_at ).value_or( 0 ) ); break;
            case frame_register: call( code, 0, m_in.gpr( arch::k_rbp ) ); break;
            case caught:         std::unreachable( ); // it has no code
        }
    }

    void c_passing_exception::run_filter( const binary::c_rva filter ) {
        constexpr std::uint64_t k_cxx_magic{ 0x1993'0520 };

        // EXCEPTION_POINTERS, then the two structures it points to
        constexpr auto k_record{ layout::k_exception + std::uint64_t{ 2 } * k_word };
        constexpr auto k_context{ k_record + sizeof( binary::windows::exception_record_t ) };

        binary::windows::exception_record_t record{ .m_code = m_what.m_code };

        if ( m_what.m_code == k_cxx_exception ) {
            record.m_count          = 4;
            record.m_parameter[ 0 ] = k_cxx_magic;
            record.m_parameter[ 1 ] = m_what.m_object;
        }

        if ( !m_machine.put( layout::k_exception, std::array{ k_record.value( ), k_context.value( ) } )
             || !m_machine.put( k_record, record ) )
            throw passage_error_t( "no memory for the record of an exception" );

        m_asked.push_back( filter );
        m_machine.set_gpr( arch::k_win64.register_of( 0 ), layout::k_exception.value( ) );

        call( filter, k_frame_argument, m_in.frame( ).value( ) );
    }

    void c_passing_exception::run_handler( const binary::catch_t& by ) {
        if ( by.m_in_function ) {
            m_over = true;

            m_machine.set_gpr(
                arch::k_win64.result( ), by.m_gives_object ? m_what.m_object : std::uint64_t{ m_what.m_code } );

            return_to( m_image.address_of( by.m_code ), m_in.rsp( ) );
            return;
        }

        const auto frame{ m_in.frame( ) };

        if ( by.m_object != 0 ) {
            // caught by value, only the first word is copied: the tables do not say how large the object is
            const auto is_copy{ ( by.m_how & binary::catch_t::k_by_reference ) == 0 };
            const auto caught{
                is_copy ? m_machine.get< std::uint64_t >( binary::c_address{ m_what.m_object } ).value_or( 0 )
                        : m_what.m_object };

            if ( !m_machine.put( frame + by.m_object, caught ) )
                throw passage_error_t( std::format( "no place for what is caught at {:#x}", by.m_object ) );
        }

        call( by.m_code, k_frame_argument, frame.value( ) );
    }

} // namespace devmp::emulation
