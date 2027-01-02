#include "reach.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <set>
#include <utility>

#include "arch/x64/branches.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "devirt/vmprotect/split.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;

        /// @brief the code whose address is anywhere outside the VM, aligned or not
        [[nodiscard]] std::vector< binary::c_rva > addresses_in_data(
            const emulation::c_program& image, const binary::pe::section_t& vm ) {
            const auto                   code{ code_sections( image, &vm ) };
            std::vector< binary::c_rva > out{ };

            for ( const auto& s : image.sections( ) ) {
                if ( is_vm_or_loader( image, vm, s ) )
                    continue;

                for ( auto at{ s.m_rva }; s.contains( at, sizeof( std::uint64_t ) ); at += 1 ) {
                    const binary::c_address address{ image.read< std::uint64_t >( at ).value_or( 0 ) };

                    if ( const auto to{ image.rva_of( address ) };
                         to && std::ranges::contains( code, image.section_at( *to ) ) )
                        out.push_back( *to );
                }
            }

            return out;
        }

        void sort_and_deduplicate( std::vector< binary::c_rva >& places ) {
            std::ranges::sort( places );

            places.erase( std::ranges::unique( places ).begin( ), places.end( ) );
        }

        class c_walk {
        public:
            c_walk(
                const emulation::c_program&            image,
                const binary::pe::section_t&           vm,
                const std::span< const binary::c_rva > replaced )
                : m_image{ image },
                  m_vm{ vm },
                  m_replaced{ replaced },
                  m_code{ code_sections( image, &vm ) },
                  m_splitter{ image, vm },
                  m_seen( image.size( ) ) {}

            [[nodiscard]] bool is_protectors( const binary::c_rva at ) const {
                const auto* const s{ m_image.section_at( at ) };

                return s != nullptr && is_vm_or_loader( m_image, m_vm, *s );
            }

            /// @brief something at @p from leads to @p to
            void lead( const binary::c_rva from, const binary::c_rva to ) {
                if ( is_protectors( to ) ) {
                    if ( !m_out.m_enters_vm )
                        m_out.m_enters_vm = from;
                }
                else if ( std::ranges::contains( m_code, m_image.section_at( to ) ) ) {
                    m_out.m_led_to.push_back( to );
                    m_to_do.push_back( to );
                }
            }

            /// @brief a listed function. all of it may run, no matter what leads to its parts
            void enter( const binary::pe::function_t& f ) {
                lead( f.m_begin, f.m_begin );

                // the parts that its handler runs are named in a table only the handler can read
                if ( !enter_everywhere( f ) && m_image.handler_of( f.m_begin ) )
                    read_branches( f.m_begin, f.m_end );

                // what only exceptions run is still listed after the function around it got new code
                if ( !is_run_by_exceptions( m_image, f.m_begin ) )
                    enter_named_by_tables( f );
            }

            /// @brief whether the listed function at @p at is just a piece the protector left: it goes on in the VM and
            ///        no number names it. it is still followed if some code leads there
            [[nodiscard]] bool is_left_over( const binary::c_rva at ) const {
                return leads_to_vm( m_image, at ) && !m_splitter.is_named( at );
            }

            /// @brief a listed part of a function, which runs from the places in it that numbers name
            void enter_named( const binary::pe::function_t& f ) {
                for ( const auto at : m_splitter.named_in( f.m_begin, f.m_end ) )
                    lead( f.m_begin, at );
            }

            [[nodiscard]] reach_t run( ) && {
                while ( !m_to_do.empty( ) ) {
                    const auto at{ m_to_do.back( ) };

                    m_to_do.pop_back( );

                    follow( at );
                }

                sort_and_deduplicate( m_out.m_led_to );

                return std::move( m_out );
            }

        private:
            /// @brief goes through the code at @p at until it ends or was seen before
            void follow( binary::c_rva at ) {
                while ( at.value( ) < m_seen.size( )
                        && !m_seen[ at.value( ) ]
                        && !std::ranges::binary_search( m_replaced, at ) ) {
                    m_seen[ at.value( ) ] = true;

                    const auto i{ instruction_at( m_image, at ) };

                    if ( !i )
                        return;

                    const auto next{ at + i->m_length };

                    if ( const auto to{ place_named_by( *i, next ) } )
                        lead( at, *to );

                    if ( i->m_flow == e_control_flow::unconditional_branch ) {
                        // one through memory relative to rip goes to an import or a known pointer
                        if ( i->jumps_to_value( ) && !i->m_operands[ 0 ].rip_relative( ) )
                            jump_anywhere( at, next );

                        return;
                    }

                    if ( i->m_flow == e_control_flow::ret || i->m_flow == e_control_flow::interrupt )
                        return;

                    at = next;
                }
            }

            /// @brief an exception in @p function runs its catch blocks and destructors, which may have such tables
            ///        too. the protector can have moved any of them into the VM
            void enter_named_by_tables( const binary::pe::function_t& function ) {
                std::vector to_do{ function };

                while ( !to_do.empty( ) ) {
                    const auto f{ to_do.back( ) };

                    to_do.pop_back( );

                    if ( !m_with_tables.insert( f.m_begin ).second )
                        continue;

                    for ( const auto at : named_by_tables_of( m_image, f ) ) {
                        lead( f.m_begin, at );

                        const auto* const listed{ m_image.pe( ).function_at( at ) };

                        if ( listed != nullptr
                             && listed->m_begin == at
                             && !std::ranges::binary_search( m_replaced, at ) )
                            to_do.push_back( *listed );
                    }
                }
            }

            /// @brief the jmp at @p from goes to some unknown place of its function
            void jump_anywhere( const binary::c_rva from, const binary::c_rva next ) {
                const auto& listed{ m_image.functions( ) };
                const auto  f{ std::ranges::find_if( listed, [ from ]( const binary::pe::function_t& one ) {
                    return one.m_begin <= from && from < one.m_end;
                } ) };

                if ( f == listed.end( ) )
                    read_branches( next, end_of_unlisted( m_image, next ) );
                else if ( !enter_everywhere( *f ) )
                    read_branches( next, f->m_end );
            }

            /// @brief follows every instruction of @p f and every place in it that a number names
            /// @return whether these are all there are
            [[nodiscard]] bool enter_everywhere( const binary::pe::function_t& f ) {
                const auto split{ m_splitter.split( f ) };

                m_to_do.append_range( split.m_starts );

                enter_named( f );

                return split.m_sure;
            }

            /// @brief takes every place from @p begin up to @p end that reads as a branch for one
            void read_branches( const binary::c_rva begin, const binary::c_rva end ) {
                if ( begin >= end )
                    return;

                const auto bytes{
                    m_image.mapped( ).subspan( begin.value( ), static_cast< std::size_t >( end - begin ) ) };

                for ( const auto branch : arch::x64::direct_branches( bytes, begin ) )
                    if ( branch.m_target )
                        lead( branch.m_at, *branch.m_target );
            }

            const emulation::c_program&                 m_image;
            const binary::pe::section_t&                m_vm;
            std::span< const binary::c_rva >            m_replaced;
            std::vector< const binary::pe::section_t* > m_code;
            c_splitter                                  m_splitter;
            std::vector< bool >                         m_seen;           ///< by the first byte of an instruction
            std::set< binary::c_rva >                   m_with_tables{ }; ///< functions whose tables were followed
            std::vector< binary::c_rva >                m_to_do{ };
            reach_t                                     m_out{ };
        };

    } // namespace

    reach_t reach_of(
        const emulation::c_program&            image,
        const binary::pe::section_t&           vm,
        const std::span< const binary::c_rva > replaced,
        const std::span< const binary::c_rva > more ) {
        c_walk     walk{ image, vm, replaced };
        const auto in_data{ addresses_in_data( image, vm ) };
        const auto exported{ image.exported_functions( ) };

        const auto entry{ image.loader( ) != nullptr ? image.loader( )->m_entry : image.entry( ) };

        // in a packed file that is the loader, which has no section of the program
        walk.lead( entry, entry );

        for ( const auto places : { std::span{ in_data }, std::span{ exported }, more } )
            for ( const auto at : places )
                walk.lead( at, at );

        for ( const auto& f : image.functions( ) ) {
            // the parts of a replaced function are not needed any more either, and a table that nobody reads may still
            // name what was a handler
            if ( walk.is_protectors( f.m_begin )
                 || std::ranges::binary_search( replaced, image.pe( ).parts_of( f ).back( ).m_begin )
                 || was_a_handler( image, f.m_begin ) )
                continue;

            if ( image.is_called_at( f.m_begin ) && !walk.is_left_over( f.m_begin ) )
                walk.enter( f );
            else
                walk.enter_named( f );
        }

        return std::move( walk ).run( );
    }

    std::vector< binary::c_rva > addresses_taken( const emulation::c_program& image, const binary::pe::section_t& vm ) {
        const auto code{ code_sections( image, &vm ) };
        auto       out{ addresses_in_data( image, vm ) };

        out.append_range( image.exported_functions( ) );

        for ( const auto* const s : code )
            for ( const auto to : arch::x64::addresses_taken_in( image.bytes_of( *s ), s->m_rva ) )
                if ( to && std::ranges::contains( code, image.section_at( *to ) ) )
                    out.push_back( *to );

        sort_and_deduplicate( out );

        return out;
    }

} // namespace devmp::devirt::vmprotect
