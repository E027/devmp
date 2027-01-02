#include "restored_imports.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <future>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/encoder.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/pe/editor.hpp"
#include "devirt/judge/moved_image.hpp"
#include "devirt/own_tables.hpp"
#include "devirt/vmprotect/import_references.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/processor/layout.hpp"
#include "emulation/windows/loader.hpp"
#include "emulation/windows/process.hpp"

namespace devmp::devirt {

    namespace {

        using arch::k_word;
        using emulation::import_t;
        using written_t = emulation::loader_t::written_t;

        constexpr std::string_view k_import_section{ ".idata" };

        /// @brief what @p after has in other bytes than @p before
        [[nodiscard]] std::vector< written_t > changes(
            const std::span< const std::uint8_t > before, const std::span< const std::uint8_t > after ) {
            std::vector< written_t > out{ };

            for ( std::uint32_t at{ }; at < before.size( ); ++at ) {
                if ( before[ at ] == after[ at ] )
                    continue;

                if ( out.empty( )
                     || out.back( ).m_rva + static_cast< std::uint32_t >( out.back( ).m_bytes.size( ) )
                            != binary::c_rva{ at } )
                    out.push_back( { .m_rva = binary::c_rva{ at } } );

                out.back( ).m_bytes.push_back( after[ at ] );
                out.back( ).m_before.push_back( before[ at ] );
            }

            return out;
        }

        /// @brief the word around the byte at @p at that holds the address of an import. slots need not be aligned
        [[nodiscard]] std::optional< binary::c_rva > slot_with(
            const emulation::c_program& loaded, const binary::c_rva at ) {
            for ( std::uint32_t before{ }; before < k_word && before <= at.value( ); ++before ) {
                const binary::c_rva rva{ at.value( ) - before };
                const auto          held{ loaded.read< binary::c_address >( rva ) };

                if ( held && loaded.import_at( *held ) != nullptr )
                    return rva;
            }

            return std::nullopt;
        }

        /// @brief the slots of the program's own import table that the loader has filled. an import the program uses in
        ///        any other way than by a call, a jump or a load keeps its slot there
        /// @return an error if the loader has changed anything else of the program
        [[nodiscard]] std::expected< std::set< binary::c_rva >, std::string > slots_filled(
            const emulation::c_program& loaded, const std::span< const written_t > written ) {
            std::set< binary::c_rva > out{ };

            for ( const auto& [ rva, bytes, before ] : written ) {
                const auto* const s{ loaded.section_at( rva ) };

                // it keeps words of its own in the bodies it has emptied
                if ( s == nullptr || s->executable( ) || vmprotect::is_of_protector( loaded, *s ) )
                    continue;

                const auto end{ rva + static_cast< std::uint32_t >( bytes.size( ) ) };

                for ( auto at{ rva }; at < end; ) {
                    const auto slot{ slot_with( loaded, at ) };

                    if ( !slot )
                        return std::unexpected( std::format( "its loader changes {} at {:#x}", s->m_name, at ) );

                    out.insert( *slot );

                    at = *slot + k_word;
                }
            }

            if ( !out.empty( ) && loaded.section_at( *out.begin( ) ) != loaded.section_at( *out.rbegin( ) ) )
                return std::unexpected( "its imports are in more than one section" );

            return out;
        }

        /// @brief whether @p i only reads from the memory it names
        [[nodiscard]] bool only_reads( const arch::x64::instruction_t& i ) {
            return i.m_mnemonic != arch::x64::e_mnemonic::lea
                && !i.operands( ).empty( )
                && i.operands( ).front( ).m_kind == arch::x64::e_operand_kind::reg;
        }

        /// @brief a place in the section of the program's import table, if the program may write there but its code
        ///        does nothing in it other than read and use @p slots. some compilers put the table into a writable
        ///        section of its own, and the protector puts bytecode where it was
        /// @note what no function of the exception table has is passed over: some compilers put a lot of data between
        ///       functions, and a few bytes of it look like a write
        [[nodiscard]] std::optional< binary::c_rva > constant_although_writable(
            const emulation::c_program& loaded, const std::set< binary::c_rva >& slots ) {
            const auto table{
                std::ranges::find( loaded.sections( ), k_import_section, &binary::pe::section_t::m_name ) };

            if ( table == loaded.sections( ).end( ) || !table->writable( ) )
                return std::nullopt;

            const auto has_table{ !loaded.functions( ).empty( ) };

            for ( const auto* const s : vmprotect::code_sections( loaded, vmprotect::identify_vm_section( loaded ) ) ) {
                const auto end{ s->m_rva + s->m_virtual_size };

                for ( auto at{ s->m_rva }; at < end; ) {
                    if ( has_table && !loaded.function_begin( at ) ) {
                        at += 1U;
                        continue;
                    }

                    const auto i{ vmprotect::instruction_at( loaded, at ) };

                    at += i ? i->m_length : 1U;

                    const auto named{ i && !only_reads( *i ) ? vmprotect::place_named_by( *i, at ) : std::nullopt };

                    if ( named && table->contains( *named ) && !slots.contains( *named ) )
                        return std::nullopt;
                }
            }

            return table->m_rva;
        }

        /// @brief what the loader has left outside the image, without the DLLs it has looked through
        [[nodiscard]] std::vector< emulation::process_region_t > left_outside( const emulation::c_program& loaded ) {
            using namespace emulation::layout;

            const auto is_dll{ []( const emulation::process_region_t& r ) {
                return ( r.m_address >= k_modules && r.m_address < k_modules + k_modules_size )
                    || r.m_address >= k_views;
            } };

            auto out{ loaded.process_memory( ) };

            std::erase_if( out, is_dll );

            return out;
        }

        /// @brief the imports of a program, each with one slot
        class c_slots {
        public:
            /// @param own the slots of the program that are in use
            /// @param added where the slots for all others will be
            c_slots(
                const emulation::c_program&                            loaded,
                const std::set< binary::c_rva >&                       own,
                const std::span< const vmprotect::import_reference_t > references,
                const binary::c_rva                                    added )
                : m_imports{ loaded.imports( ) },
                  m_added{ added } {
                for ( auto& i : m_imports )
                    i.m_slot_rva = { };

                unify_names( );

                for ( const auto at : own )
                    fill_own( at, *loaded.import_at( *loaded.read< binary::c_address >( at ) ) );

                std::set< std::size_t > referred{ };

                for ( const auto& r : references )
                    referred.insert( r.m_import );

                add_others( referred );

                m_used.assign( own.begin( ), own.end( ) );

                for ( const auto i : referred )
                    m_used.push_back( m_imports[ i ].m_slot_rva );

                std::ranges::sort( m_used );

                m_used.erase( std::ranges::unique( m_used ).begin( ), m_used.end( ) );
            }

            [[nodiscard]] const std::vector< import_t >& imports( ) const noexcept { return m_imports; }

            /// @brief of the added ones
            [[nodiscard]] std::size_t size( ) const noexcept { return std::size_t{ m_count } * k_slot; }

            /// @brief those the program itself uses, sorted
            [[nodiscard]] const std::vector< binary::c_rva >& used( ) const noexcept { return m_used; }

        private:
            static constexpr std::uint32_t k_slot{ k_word };

            /// @brief gives every DLL one name. those the protector's own table names are spelled as in there
            void unify_names( ) {
                std::map< std::string, std::string > names{ };

                for ( auto& i : m_imports )
                    i.m_dll = names.try_emplace( emulation::windows::module_key( i.m_dll ), i.m_dll ).first->second;
            }

            /// @brief the program keeps its slot at @p rva for @p import, which may have more than one
            void fill_own( const binary::c_rva rva, const import_t& import ) {
                const auto index{ static_cast< std::size_t >(
                    ( import.m_stub - emulation::k_import_stubs ) / emulation::k_import_stride ) };

                if ( m_imports[ index ].m_slot_rva != binary::c_rva{ } ) {
                    m_imports.push_back( m_imports[ index ] );
                    m_imports.back( ).m_stub     = emulation::k_import_stubs
                                                 + ( m_imports.size( ) - 1 ) * emulation::k_import_stride;
                    m_imports.back( ).m_slot_rva = rva;
                }
                else {
                    m_imports[ index ].m_slot_rva = rva;
                }
            }

            /// @brief first the imports that the program refers to, then the others, which new code may need. those of
            ///        one DLL are together
            void add_others( const std::set< std::size_t >& referred ) {
                std::vector< std::size_t > order{ };

                for ( std::size_t i{ }; i < m_imports.size( ); ++i )
                    if ( m_imports[ i ].m_slot_rva == binary::c_rva{ } )
                        order.push_back( i );

                std::ranges::sort( order, { }, [ this ]( const std::size_t i ) {
                    return std::pair{ std::string_view{ m_imports[ i ].m_dll }, i };
                } );
                std::ranges::stable_partition( order, [ & ]( const std::size_t i ) { return referred.contains( i ); } );

                for ( const auto i : order )
                    m_imports[ i ].m_slot_rva = m_added + m_count++ * k_slot;
            }

            std::vector< import_t >      m_imports;
            binary::c_rva                m_added;
            std::uint32_t                m_count{ };
            std::vector< binary::c_rva > m_used{ };
        };

        /// @brief writes the instruction that the compiler had put at @p r
        [[nodiscard]] std::expected< void, std::string > write_reference(
            binary::pe::c_editor& edit, const vmprotect::import_reference_t& r, const binary::c_rva slot ) {
            using enum vmprotect::import_reference_t::e_kind;

            const auto put{ [ & ]( const auto& code ) -> std::expected< void, std::string > {
                return code ? edit.write( r.m_rva, *code )
                            : std::unexpected( std::format( "{:#x}: its import is out of reach", r.m_rva ) );
            } };

            switch ( r.m_kind ) {
                case call: return put( arch::x64::call_through( r.m_rva, slot ) );
                case jump: return put( arch::x64::jump_through( r.m_rva, slot ) );
                case load: return put( arch::x64::load_through( r.m_rva, r.m_to, slot ) );
            }

            std::unreachable( );
        }

        /// @brief whether the VM may go through the last byte of what the protector has put at @p r. it has a ret in
        ///        many such places, far more than by chance
        [[nodiscard]] bool ends_in_a_ret( const emulation::c_program& loaded, const vmprotect::import_reference_t& r ) {
            const auto last{ vmprotect::instruction_at( loaded, r.m_rva + ( r.size( ) - 1 ) ) };

            return last && last->m_flow == arch::x64::e_control_flow::ret && last->m_length == 1;
        }

        /// @brief what its loader does to @p image
        [[nodiscard]] emulation::loader_t loader_of(
            const emulation::c_program&         image,
            const emulation::windows::loaded_t& run,
            const emulation::computer_t&        computer ) {
            return { .m_entry    = run.m_stop_rva,
                     .m_written  = changes( image.mapped( ), run.m_image.mapped( ) ),
                     .m_process  = left_outside( run.m_image ),
                     .m_computer = computer };
        }

        /// @brief what it does on another computer, where the image is loaded somewhere else if it can be. null if that
        ///        fails
        [[nodiscard]] std::shared_ptr< emulation::loader_t > loader_elsewhere(
            const emulation::c_program& image, const std::filesystem::path& program ) {
            const auto  moved{ image.elsewhere( judge::k_moved_by ) };
            const auto& there{ moved ? *moved : image };
            const auto  run{ emulation::windows::run_loader(
                there, { .m_program = program, .m_computer = emulation::k_another_computer } ) };

            if ( !run )
                return nullptr;

            auto out{ loader_of( there, *run, emulation::k_another_computer ) };

            out.m_distance = there.base( ) - image.base( );

            return std::make_shared< emulation::loader_t >( std::move( out ) );
        }

    } // namespace

    bool hides_imports( const binary::pe::c_file& file, const emulation::c_program& image ) {
        const auto* const s{ image.section_at( image.entry( ) ) };

        // nothing but a protector puts the import table next to code that runs first
        return s != nullptr
            && vmprotect::is_protector_code( *s )
            && s->contains( file.directory( binary::pe::e_directory::imports ).m_rva );
    }

    std::expected< restored_t, std::string > restore_imports(
        const binary::pe::c_file& file, const emulation::c_program& image, const std::filesystem::path& program ) {
        auto elsewhere{ std::async( std::launch::async, [ & ] { return loader_elsewhere( image, program ); } ) };

        const auto run{ emulation::windows::run_loader( image, { .m_program = program } ) };

        if ( !run )
            return std::unexpected( "its loader does not get to the program: " + run.error( ) );

        const auto& loaded{ run->m_image };
        const auto  entry{ run->m_stop_rva };

        if ( entry == binary::c_rva{ } && !image.is_dll( ) )
            return std::unexpected( "its loader never gets to the program" );

        if ( entry != binary::c_rva{ } && !file.offset_of( entry, 1 ) )
            return std::unexpected( "it is packed, and devmp does not unpack" );

        auto       loader{ loader_of( image, *run, { } ) };
        const auto own{ slots_filled( loaded, loader.m_written ) };

        if ( !own )
            return std::unexpected( own.error( ) );

        binary::pe::c_editor edit{ file, arch::x64::k_int3 };

        const auto    references{ vmprotect::import_references( loaded ) };
        const c_slots slots{ loaded, *own, references, edit.next_section( ) };

        std::vector< emulation::hidden_reference_t > hidden{ };

        for ( const auto& r : references ) {
            if ( const auto done{ write_reference( edit, r, slots.imports( )[ r.m_import ].m_slot_rva ) }; !done )
                return std::unexpected( done.error( ) );

            if ( ends_in_a_ret( loaded, r ) )
                hidden.push_back(
                    { .m_rva   = r.m_rva,
                      .m_bytes = { std::from_range, loaded.mapped( ).subspan( r.m_rva.value( ), r.size( ) ) } } );
        }

        if ( const auto added{ edit.append_section(
                 k_import_section, std::vector< std::uint8_t >( slots.size( ) ),
                 binary::pe::k_initialized | binary::pe::k_read | binary::pe::k_write ) };
             !added )
            return std::unexpected( added.error( ) );

        auto made{ binary::pe::c_file::parse( std::move( edit ).finish( ) ) };

        if ( !made )
            return std::unexpected( made.error( ) );

        auto tables{ own_tables( file, loaded ) };

        if ( !tables )
            return std::unexpected( tables.error( ) );

        const auto there{ elsewhere.get( ) };

        if ( !there )
            return std::unexpected( "its loader does not get to the program on another computer" );

        loader.m_slots    = slots.used( );
        loader.m_tables   = *std::move( tables );
        loader.m_constant = constant_although_writable( loaded, *own );

        there->m_constant  = loader.m_constant;
        loader.m_elsewhere = there;

        return emulation::c_program::load( *made )
            .and_then( [ & ]( const emulation::c_program& changed ) {
                return changed.with_loader( std::move( loader ), slots.imports( ), std::move( hidden ) );
            } )
            .transform( [ & ]( emulation::c_program&& as_loaded ) {
                return restored_t{ .m_file       = *std::move( made ),
                                   .m_image      = std::move( as_loaded ),
                                   .m_references = references.size( ) };
            } );
    }

} // namespace devmp::devirt
