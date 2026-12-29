#include "missing_inputs.hpp"

#include <algorithm>
#include <format>
#include <ranges>
#include <tuple>
#include <unordered_set>

#include "binary/bytes.hpp"
#include "devirt/replay/replay.hpp"

namespace devmp::devirt::recovery {

    namespace {

        using model::memory_input_t;

        /// @brief whether @p address is in the caller's buffer page or in a writable data section of the image
        [[nodiscard]] bool in_scratch_or_data( const emulation::c_program& image, const binary::c_address address ) {
            if ( emulation::c_emulator::in_scratch( address ) )
                return true;

            const auto* const s{ image.section_of( address ) };

            return s != nullptr && s->variable( );
        }

        [[nodiscard]] memory_input_t cell_at( const binary::c_address address, const std::uint8_t size ) {
            return { address, size, std::format( "mem_{:x}", address ) };
        }

        [[nodiscard]] bool covers( const std::span< const binary::cell_t > cells, const binary::c_address byte ) {
            return std::ranges::any_of( cells, [ byte ]( const auto& c ) { return c.has( byte ); } );
        }

    } // namespace

    void note_reads(
        missing_inputs_t&                       out,
        const emulation::c_program&             image,
        const emulation::call_result_t&         run,
        const std::span< const binary::cell_t > named,
        const std::size_t                       page ) {
        const auto add{ [ & ]( const binary::c_address address, const std::uint8_t size ) {
            const auto touches{ [ address, size ]( const auto& cell ) {
                return binary::overlaps( cell.m_address, cell.m_size, address, size );
            } };

            if ( std::ranges::any_of( named, touches ) || std::ranges::any_of( out.m_reads, touches ) )
                return false;

            out.m_reads.insert(
                std::ranges::upper_bound( out.m_reads, address, { }, &memory_input_t::m_address ),
                cell_at( address, size ) );

            return true;
        } };
        // beside a cell there is already, byte by byte
        const auto add_all{ [ & ]( const binary::c_address address, const std::uint8_t size ) {
            if ( !add( address, size ) )
                for ( const auto b : binary::bytes_at( address, size ) )
                    std::ignore = add( b, 1 );
        } };

        for ( const auto& g : replay::data_inputs( image, run ) )
            add_all( g.m_address, g.m_size );

        std::unordered_set< binary::c_address > written{ };

        for ( const auto& a : run.m_accesses ) {
            const auto of_page{ emulation::c_emulator::scratch_offset( a.m_address ) < page };

            if ( ( !of_page && !emulation::c_emulator::is_stack_argument( a.m_address ) ) || !a.has_value( ) )
                continue;

            const auto bytes{ binary::bytes_at( a.m_address, a.m_size ) };
            const auto was_written{ [ & ]( const auto b ) { return written.contains( b ); } };

            if ( a.m_write )
                written.insert_range( bytes );
            else if ( std::ranges::none_of( bytes, was_written ) )
                add_all( a.m_address, a.m_size );
            else
                for ( const auto b : bytes )
                    if ( !was_written( b ) )
                        std::ignore = add( b, 1 );
        }
    }

    std::span< const binary::c_address > note_writes(
        missing_inputs_t&                       out,
        model::function_model_t&                fm,
        const emulation::c_program&             image,
        const emulation::call_result_t&         run,
        const std::span< const binary::cell_t > named ) {
        auto&      bytes{ fm.m_unmodelled_writes };
        const auto before{ bytes.size( ) };

        for ( const auto& a : run.m_accesses ) {
            if ( !a.m_write || !in_scratch_or_data( image, a.m_address ) )
                continue;

            const auto known{ bytes.size( ) };

            for ( std::uint8_t b{ }; b < std::max< std::uint8_t >( a.m_size, 1 ); ++b ) {
                const auto byte{ a.m_address + b };

                if ( covers( named, byte ) )
                    fm.m_writes_memory = true;
                else if ( !std::ranges::contains( bytes, byte ) )
                    bytes.push_back( byte );
            }

            const auto added{ std::span{ bytes }.subspan( known ) };

            if ( added.size( ) == a.m_size && a.m_size <= 8 )
                out.m_writes.push_back( cell_at( a.m_address, a.m_size ) );
            else
                for ( const auto byte : added )
                    out.m_writes.push_back( cell_at( byte, 1 ) );
        }

        return std::span{ bytes }.subspan( before );
    }

    bool writes_page(
        const emulation::call_result_t& run, const std::span< const binary::cell_t > named, const std::size_t page ) {
        return std::ranges::any_of( run.m_accesses, [ & ]( const emulation::access_t& a ) {
            return a.m_write
                && emulation::c_emulator::scratch_offset( a.m_address ) < page
                && std::ranges::none_of(
                       named,
                       [ & ]( const binary::cell_t& c ) {
                           return a.m_address >= c.m_address
                               && a.m_address + std::max< std::uint8_t >( a.m_size, 1 ) <= c.m_address + c.m_size;
                       } );
        } );
    }

} // namespace devmp::devirt::recovery
