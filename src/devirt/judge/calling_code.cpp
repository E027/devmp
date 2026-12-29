#include "calling_code.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <format>
#include <ranges>
#include <span>
#include <string_view>
#include <tuple>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "binary/pe/cxx_function.hpp"
#include "binary/pe/object.hpp"
#include "binary/pe/scope_table.hpp"
#include "devirt/codegen/compile.hpp"
#include "devirt/judge/uncovered_code.hpp"
#include "devirt/recovery/blocks/left_over.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::judge {

    namespace {

        using emulation::c_emulator;
        using model::c_effect_tree;
        using model::effect_t;

        /// @brief the jump at @p at of @p code, none if another instruction is there
        [[nodiscard]] std::optional< binary::pe::jump_t > jump_at(
            const std::span< const std::uint8_t > code, const std::size_t at ) {
            const auto i{ arch::x64::decode( code.subspan( std::min( at, code.size( ) ) ) ) };

            if ( !i || i->m_flow != arch::x64::e_control_flow::unconditional_branch )
                return std::nullopt;

            const binary::c_rva end{ static_cast< std::uint32_t >( at + i->m_length ) };

            return vmprotect::target_of( *i, end ).transform( [ end ]( const binary::c_rva to ) {
                return binary::pe::jump_t{ .m_end = end.value( ), .m_to = to.value( ) };
            } );
        }

        /// @brief converts the scope tables of @p block, which are for the handler of C, to the format that the handler
        ///        of
        ///        @p whose reads
        [[nodiscard]] bool convert_scopes(
            const vmprotect::unwinder_t::e_of whose, binary::pe::object::block_t& block ) {
            using enum vmprotect::unwinder_t::e_of;

            switch ( whose ) {
                case delphi:      return binary::pe::convert_to_delphi( block );
                case free_pascal: return binary::pe::convert_to_free_pascal( block, jump_at, codegen::k_done_with );
                default:          return true;
            }
        }

        /// @brief completes the exception tables of @p block, if it has any: @p catches are filled in, and the format
        ///        is the one that the handler of the protected function reads
        [[nodiscard]] std::expected< void, std::string > complete_tables(
            const emulation::c_program&              image,
            const binary::c_rva                      rva,
            const codegen::calling_t&                calling,
            const std::span< const binary::catch_t > catches,
            binary::pe::object::block_t&             block ) {
            const auto by{ vmprotect::unwinder_of( image, rva ) };
            const auto names{ [ &block ]( const char* const handler ) {
                return std::ranges::contains( block.m_rva_references, handler, &binary::pe::object::symbol_t::m_name );
            } };

            if ( by && names( codegen::k_handler_of_c ) && !convert_scopes( by->m_of, block ) )
                return std::unexpected( "the tables of its try blocks are not as expected" );

            // only the tables of C++ need more
            if ( !names( codegen::k_handler ) )
                return { };

            if ( calling.m_ends_with_a_throw )
                std::ignore = binary::pe::make_noexcept( block );

            if ( !binary::pe::fill_in_catches( block, catches ) )
                return std::unexpected( "the tables of its handlers of exceptions are not as expected" );

            if ( by
                 && by->m_of == vmprotect::unwinder_t::e_of::cxx_fourth
                 && !binary::pe::convert_to_fourth_version( block ) )
                return std::unexpected( "a handler of an exception does something with another one" );

            return { };
        }

    } // namespace

    std::optional< calling_input_t::taken_t > reserved_memory( const c_effect_tree& tree ) {
        std::optional< binary::c_address > below{ };
        auto                               passed{ arch::k_win64.home_slots( ) };

        for ( const auto& n : tree.nodes( ) ) {
            if ( n.m_kind != c_effect_tree::node_t::e_kind::effect )
                continue;

            if ( n.m_effect.m_kind == effect_t::e_kind::reserve )
                below = std::max( below, std::optional{ n.m_effect.m_at + model::k_reserved_below } );

            if ( n.m_effect.m_kind == effect_t::e_kind::call )
                passed = std::max( passed, n.m_effect.m_arguments.size( ) );
        }

        return below.transform( [ passed ]( const binary::c_address at ) {
            return calling_input_t::taken_t{ at, passed * sizeof( std::uint64_t ) };
        } );
    }

    std::expected< built_program_t, std::string > build_calling_code(
        const binary::pe::c_file&   file,
        const emulation::c_program& image,
        const binary::c_rva         rva,
        symbolic::c_arena&          arena,
        const c_effect_tree&        tree,
        const codegen::calling_t&   calling,
        const bool                  can_refuse ) {
        constexpr codegen::frame_place_t k_stack{ c_emulator::k_lowest_frame, c_emulator::k_stack_arguments };

        const auto name{ std::format( "sub_{:x}", rva ) };
        const auto object{
            codegen::write_effects_ir( arena, tree, k_stack, image, name, std::nullopt, calling )
                .and_then( []( symbolic::llvm::c_module&& ir ) { return codegen::compile( std::move( ir ) ); } ) };

        if ( !object )
            return std::unexpected( object.error( ) );

        const auto catches{ codegen::catches_of( tree, k_stack ) };
        const auto filters{ catches
                            | std::views::transform( &binary::catch_t::condition )
                            | std::views::transform( &codegen::filter_name )
                            | std::ranges::to< std::vector >( ) };

        std::vector< std::string_view > elsewhere{ std::from_range, codegen::k_elsewhere };

        elsewhere.append_range( filters );

        auto block{ binary::pe::object::lay_out( *object, arch::x64::k_int3, elsewhere ) };

        if ( !block )
            return std::unexpected( block.error( ) );

        if ( const auto complete{ complete_tables( image, rva, calling, catches, *block ) }; !complete )
            return std::unexpected( complete.error( ) );

        const auto has_handler{ std::ranges::any_of( block->m_rva_references, []( const auto& r ) {
            return codegen::is_handler( r.m_name );
        } ) };

        // without memory of a variable size rsp stays where the prologue leaves it, so no frame register is needed
        if ( has_handler && !reserved_memory( tree ) )
            block->drop_frame_registers( );

        const auto entry{ block->entry( name ) };

        if ( !entry )
            return std::unexpected( "the object has no " + name );

        replacement_t replacement{ .m_rva        = rva,
                                   .m_code       = std::move( *block ),
                                   .m_entry      = *entry,
                                   .m_can_refuse = can_refuse };

        if ( has_handler )
            replacement.m_handler = vmprotect::unwinder_code( image, rva );

        auto after{ program_with( file, image, replacement ) };

        if ( !after )
            return std::unexpected( after.error( ) );

        return built_program_t{ std::move( replacement ), *std::move( after ) };
    }

    void set_exception_handling( codegen::calling_t& calling, const recovery::blocks::lifted_function_t& lifted ) {
        if ( !lifted.m_unwinder )
            return;

        const auto& unwinder{ *lifted.m_unwinder };

        calling.m_destroys_on_any   = unwinder.m_asynchronous;
        calling.m_ends_with_a_throw = unwinder.m_ends;
        calling.m_frame_filters     = lifted.m_frame_filters;
        calling.m_of_free_pascal    = unwinder.m_of == vmprotect::unwinder_t::e_of::free_pascal;

        if ( unwinder.goes_by_scopes( ) )
            calling.m_handler = codegen::k_handler_of_c;
    }

    std::vector< emulation::c_program > programs_showing_left_over(
        const binary::pe::c_file&            file,
        const emulation::c_program&          image,
        const binary::c_rva                  rva,
        recovery::blocks::lifted_function_t& lifted,
        diagnostics::c_journal&              log ) {
        constexpr std::uint64_t k_each_byte{ 0x0101'0101'0101'0101 };

        std::vector< emulation::c_program > out{ };

        for ( const auto byte : { std::uint8_t{ 0x5A }, std::uint8_t{ 0xA5 } } ) {
            const auto with{ recovery::blocks::with_left_over( lifted, byte * k_each_byte, true ) };
            auto       as{ codegen::calling_of( lifted.m_arena, with ) };

            as.m_frame_holds = byte;

            set_exception_handling( as, lifted );

            if ( auto made{ build_calling_code( file, image, rva, lifted.m_arena, with, as, false ) } )
                out.push_back( std::move( made->m_program ) );
            else
                log.debug( "calls: what is left over is not shown: {}", made.error( ) );
        }

        return out;
    }

} // namespace devmp::devirt::judge
