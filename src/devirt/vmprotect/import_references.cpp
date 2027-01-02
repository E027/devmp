#include "import_references.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <utility>

#include "arch/x64/branches.hpp"
#include "arch/x64/encoder.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/processor/machine.hpp"
#include "random.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_mnemonic;
        using arch::x64::k_branch_through_size;
        using arch::x64::k_load_through_size;
        using emulation::c_machine;
        using emulation::e_register;
        using emulation::layout::k_stack_base;
        using emulation::layout::k_stack_size;
        using kind_t = import_reference_t::e_kind;

        /// @brief runs what the protector has put over an instruction
        class c_runner {
        public:
            /// @param code the sections of the program itself
            c_runner( const emulation::c_program& image, const std::span< const binary::pe::section_t* const > code )
                : m_image{ image },
                  m_machine{ { .m_mode = emulation::e_mode::record } } {
                constexpr auto k_code{ emulation::k_read | emulation::k_execute };

                // a run that writes to the image ends there, so the next one finds it as it was
                if ( !m_machine.map( image.base( ), image.mapped( ), k_code )
                     || !m_machine.map( k_stack_base, k_stack_size, emulation::k_read | emulation::k_write )
                     || !m_machine.map(
                         emulation::k_import_stubs,
                         emulation::page_up(
                             std::max< std::uint64_t >( image.imports( ).size( ), 1 ) * emulation::k_import_stride ),
                         k_code ) )
                    throw std::runtime_error( "the image cannot be mapped to look for its imports" );

                m_machine.on_run_at(
                    emulation::k_import_stubs,
                    emulation::k_import_stubs + emulation::k_max_imports * emulation::k_import_stride,
                    [ this ]( const binary::c_address at ) { end_at( at ); } );

                // the protector puts parts of its code into the bodies of virtualized functions, so a run that is in a
                // section of the program need not be back yet
                for ( const auto* const s : code )
                    m_machine.on_run_at(
                        image.address_of( s->m_rva ), image.address_of( s->m_rva + s->m_virtual_size ),
                        [ this ]( const binary::c_address at ) {
                            if ( at == m_from + k_load_through_size )
                                end_at( at );
                            else if ( at > m_call && at < m_from + k_load_through_size )
                                m_machine.stop( ); // an ordinary call, what follows it is an instruction too
                            else if ( at < m_from || at > m_call )
                                m_passed.push_back( at );
                        } );
            }

            /// @brief the instruction that was at @p from. none if what is there now does anything else
            /// @param call where its call of the protector's code is. a push or pop of a register may be before it
            [[nodiscard]] std::optional< import_reference_t > replaced(
                const binary::c_rva from, const binary::c_rva call ) {
                constexpr std::uint64_t k_runs{ 3 };

                m_passed.clear( );

                const auto out{ seen( from, call, 0 ) };

                for ( std::uint64_t i{ 1 }; out && i < k_runs; ++i )
                    if ( seen( from, call, i ) != out )
                        return std::nullopt;

                if ( out )
                    m_inner.insert( m_passed.begin( ), m_passed.end( ) );

                return out;
            }

            /// @brief whether @p at belongs to what the protector does for one of the instructions found so far
            [[nodiscard]] bool is_inner( const binary::c_rva at ) const {
                return m_inner.contains( m_image.address_of( at ) );
            }

        private:
            const emulation::c_program&        m_image;
            c_machine                          m_machine;
            binary::c_address                  m_from{ };
            binary::c_address                  m_call{ };
            std::optional< binary::c_address > m_end{ };    ///< where the last run got to
            std::vector< binary::c_address >   m_passed{ }; ///< by the runs of one place, in sections of the program
            std::set< binary::c_address >      m_inner{ };

            void end_at( const binary::c_address at ) {
                m_end = at;

                m_machine.stop( );
            }

            /// @brief what one run with registers of its own looks like from outside
            [[nodiscard]] std::optional< import_reference_t > seen(
                const binary::c_rva from, const binary::c_rva call, const std::uint64_t run ) {
                constexpr std::uint64_t     k_max_steps{ 2000 };
                constexpr binary::c_address k_rsp{ k_stack_base + k_stack_size / 2 };

                c_random random{ run };

                arch::gprs_t before{ };
                std::ranges::generate( before, [ & ] { return random( ); } );
                before[ arch::k_rsp ] = k_rsp.value( );

                for ( std::size_t i{ }; i < before.size( ); ++i )
                    m_machine.set_gpr( i, before[ i ] );

                m_machine.set( e_register::flags, arch::k_user_flags | ( random( ) & arch::k_arithmetic_flags ) );

                // a pop can come first. what it takes has to be back at the end
                const auto top{ random( ) };

                if ( !m_machine.write( k_rsp, std::bit_cast< std::array< std::uint8_t, arch::k_word > >( top ) ) )
                    return std::nullopt;

                m_from = m_image.address_of( from );
                m_call = m_image.address_of( call );

                m_end.reset( );

                const auto r{ m_machine.run(
                    { .m_from      = m_from,
                      .m_until     = emulation::layout::k_return,
                      .m_max_steps = k_max_steps,
                      .m_record    = true } ) };

                if ( !m_end
                     || !reads_one_address( r.m_accesses, k_rsp + arch::k_word )
                     || m_machine.get< std::uint64_t >( k_rsp ) != top )
                    return std::nullopt;

                auto out{ reference( before, m_machine.gprs( ) ) };

                if ( out )
                    out->m_rva = from;

                return out;
            }

            /// @brief whether the run has used nothing but the stack below @p end and one address in the image
            [[nodiscard]] bool reads_one_address(
                const std::span< const emulation::access_t > accesses, const binary::c_address end ) const {
                std::optional< binary::c_rva > place{ };

                for ( const auto& a : accesses ) {
                    if ( a.m_address >= k_stack_base && a.m_address + a.m_size <= end )
                        continue;

                    const auto at{ m_image.rva_of( a.m_address ) };

                    if ( a.m_write || a.m_size != arch::k_word || !at || ( place && place != at ) )
                        return false;

                    place = at;
                }

                return place.has_value( );
            }

            /// @brief the instruction that changes the registers from @p before to @p after and goes on at m_end
            [[nodiscard]] std::optional< import_reference_t > reference(
                arch::gprs_t before, const arch::gprs_t& after ) const {
                const auto stack{ before[ arch::k_rsp ] - after[ arch::k_rsp ] };

                const auto* const at_import{ m_image.import_at( *m_end ) };

                before[ arch::k_rsp ] = after[ arch::k_rsp ];

                const auto [ was, is ]{ std::ranges::mismatch( before, after ) };

                import_reference_t out{ };

                if ( at_import != nullptr ) {
                    const auto back{ m_machine.get< binary::c_address >( m_machine.address_in( e_register::rsp ) ) };

                    if ( was != before.end( )
                         || ( stack != 0 && ( stack != arch::k_word || back != m_from + k_branch_through_size ) ) )
                        return std::nullopt;

                    out.m_kind   = stack == 0 ? kind_t::jump : kind_t::call;
                    out.m_import = index_of( *at_import );

                    return out;
                }

                if ( stack != 0 || was == before.end( ) )
                    return std::nullopt;

                const auto* const loaded{ m_image.import_at( binary::c_address{ *is } ) };

                if ( loaded == nullptr || !std::ranges::equal( was + 1, before.end( ), is + 1, after.end( ) ) )
                    return std::nullopt;

                out.m_kind   = kind_t::load;
                out.m_to     = static_cast< arch::e_gpr >( is - after.begin( ) );
                out.m_import = index_of( *loaded );

                return out;
            }

            [[nodiscard]] std::size_t index_of( const emulation::import_t& import ) const {
                return static_cast< std::size_t >( &import - m_image.imports( ).data( ) );
            }
        };

        /// @brief where the code of the protector may begin whose call is at @p call: there, or at a push or pop before
        ///        it. in order
        [[nodiscard]] std::vector< binary::c_rva > beginnings(
            const emulation::c_program& image, const binary::c_rva call ) {
            std::vector< binary::c_rva > out{ };

            for ( const auto before : { 2U, 1U } ) {
                const binary::c_rva at{ call.value( ) - before };
                const auto          i{ instruction_at( image, at ) };

                if ( !i || ( i->m_mnemonic != e_mnemonic::push && i->m_mnemonic != e_mnemonic::pop ) )
                    continue;

                // two bytes are for r8 to r15. any other prefix belongs to the instruction that was there
                if ( const auto of{ i->m_operands[ 0 ].m_register.gpr( ) };
                     of
                     && i->m_length == before
                     && ( before == 2 ) == ( of->m_index >= static_cast< std::size_t >( arch::e_gpr::r8 ) ) )
                    out.push_back( at );
            }

            out.push_back( call );

            return out;
        }

        /// @brief where the calls and jumps in all code of the image lead, sorted
        [[nodiscard]] std::vector< binary::c_rva > branched_to( const emulation::c_program& image ) {
            std::vector< binary::c_rva > out{ };

            for ( const auto& s : image.sections( ) )
                if ( s.executable( ) )
                    for ( const auto branch : arch::x64::direct_branches( image.bytes_of( s ), s.m_rva ) )
                        if ( branch.m_target && image.is_code( *branch.m_target ) )
                            out.push_back( *branch.m_target );

            std::ranges::sort( out );

            return out;
        }

        /// @brief goes through the instructions of a section to tell which places are in the middle of one
        /// @pre it is asked about them in order
        class c_boundaries {
        public:
            /// @param targets see branched_to
            c_boundaries(
                const emulation::c_program&            image,
                const binary::pe::section_t&           section,
                const std::span< const binary::c_rva > targets )
                : m_image{ image },
                  m_targets{ targets },
                  m_next{ section.m_rva } {}

            /// @brief whether an instruction begins at @p place, or behind a prefix that the protector has left
            [[nodiscard]] bool is_at( const binary::c_rva place ) {
                // there may be data before it
                if ( std::ranges::binary_search( m_targets, place ) )
                    m_next = std::max( m_next, place );

                if ( const auto function{ m_image.function_begin( place ) } )
                    m_next = std::max( m_next, *function );

                while ( m_next < place ) {
                    if ( m_next + 1 == place && m_image.read< std::uint8_t >( m_next ) == arch::x64::k_rex_w )
                        return true;

                    const auto i{ instruction_at( m_image, m_next ) };

                    m_next += i ? i->m_length : 1U;
                }

                return m_next == place;
            }

            /// @brief goes on at @p next, because what is before it need not read as instructions
            void skip_to( const binary::c_rva next ) { m_next = next; }

        private:
            const emulation::c_program&      m_image;
            std::span< const binary::c_rva > m_targets;
            binary::c_rva                    m_next;
        };

    } // namespace

    std::uint32_t import_reference_t::size( ) const noexcept {
        return m_kind == e_kind::load ? k_load_through_size : k_branch_through_size;
    }

    std::vector< import_reference_t > import_references( const emulation::c_program& image ) {
        const auto code{ code_sections( image, identify_vm_section( image ) ) };

        // most calls lead to functions of the program, which need no run. what the protector puts into the bodies of
        // virtualized ones may begin where a listed function did
        const auto is_function{ [ & ]( const binary::c_rva at ) {
            return std::ranges::binary_search( image.functions( ), at, { }, &binary::pe::function_t::m_begin )
                && !has_lost_its_code( image, at )
                && !loses_return_address( image, at );
        } };

        const auto                        targets{ branched_to( image ) };
        c_runner                          runner{ image, code };
        std::vector< import_reference_t > out{ };

        for ( const auto* const s : code ) {
            c_boundaries boundaries{ image, *s, targets };

            for ( const auto call : arch::x64::direct_branches( image.bytes_of( *s ), s->m_rva ) ) {
                if ( !call.m_call
                     || !call.m_target
                     || !image.is_code( *call.m_target )
                     || is_function( *call.m_target ) )
                    continue;

                for ( const auto from : beginnings( image, call.m_at ) ) {
                    const auto found{ runner.replaced( from, call.m_at ) };

                    if ( found && boundaries.is_at( from ) ) {
                        boundaries.skip_to( from + found->size( ) );
                        out.push_back( *found );
                        break;
                    }
                }
            }
        }

        std::erase_if( out, [ &runner ]( const import_reference_t& r ) { return runner.is_inner( r.m_rva ); } );

        return out;
    }

} // namespace devmp::devirt::vmprotect
