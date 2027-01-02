#include "discover.hpp"

#include <algorithm>
#include <optional>
#include <ranges>
#include <set>
#include <thread>
#include <utility>

#include "arch/registers.hpp"
#include "arch/x64/branches.hpp"
#include "arch/x64/decoder.hpp"
#include "arch/x64/encoder.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/reach.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator_pool.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using emulation::c_emulator;

        /// @brief where the first direct branch into @p vm between @p begin and @p end leads
        [[nodiscard]] std::optional< binary::c_rva > vm_branch_in(
            const emulation::c_program&  image,
            const binary::pe::section_t& vm,
            const binary::c_rva          begin,
            const binary::c_rva          end ) {
            const auto body{ image.mapped( ).subspan( begin.value( ), static_cast< std::size_t >( end - begin ) ) };

            for ( const auto branch : arch::x64::direct_branches( body, begin ) )
                if ( branch.m_target && vm.contains( *branch.m_target ) )
                    return branch.m_target;

            return std::nullopt;
        }

    } // namespace

    std::vector< vm_entry_t > scan_vm_entries( const emulation::c_program& image ) {
        const auto* const vm{ identify_vm_section( image ) };

        if ( vm == nullptr )
            return { };

        std::vector< vm_entry_t > entries{ };

        // one per site, not per target: many functions enter the VM at the same place, with a different key
        const auto add{ [ & ]( const binary::c_rva site, const binary::c_rva target ) {
            if ( !std::ranges::contains( entries, site, &vm_entry_t::m_site_rva ) )
                entries.push_back( { site, target } );
        } };

        // listed functions with a branch somewhere in their body, usually behind a few instructions of a prologue. the
        // VM itself is listed too
        for ( const auto& f : image.functions( ) )
            if ( !vm->contains( f.m_begin ) )
                if ( const auto target{ vm_branch_in( image, *vm, f.m_begin, f.m_end ) } )
                    add( f.m_begin, *target );

        // functions that are nothing but a jmp into the VM and not listed
        for ( const auto* const s : code_sections( image, vm ) )
            for ( const auto branch : arch::x64::direct_branches( image.bytes_of( *s ), s->m_rva ) )
                if ( branch.m_target && vm->contains( *branch.m_target ) )
                    add( image.function_begin( branch.m_at ).value_or( branch.m_at ), *branch.m_target );

        return entries;
    }

    namespace {

        /// @brief a candidate that enters the VM
        struct confirmed_t {
            vm_function_t      m_function{ };
            emulation::c_steps m_steps{ }; ///< of the whole run, empty if it did not come to an end

            /// if the protector took the code of the function away: what it goes through before the VM
            std::set< binary::c_address > m_path{ };
        };

        /// @brief follows a run into the VM. a hidden reference to an import goes through the same section, and that
        ///        does not count
        class c_vm_watch {
        public:
            c_vm_watch( const emulation::c_program& image, const binary::pe::section_t& vm )
                : m_image{ image },
                  m_vm{ vm } {}

            /// @brief whether the run is in the VM at @p step, the one after the last that was asked for
            [[nodiscard]] bool is_in_vm( const emulation::step_t& step ) {
                if ( m_import != nullptr && !is_back( step ) )
                    return false;

                m_import = nullptr;

                if ( m_image.section_of( step.m_address ) == &m_vm )
                    return true;

                // it is a call, and the last byte of the reference is not part of it
                if ( const auto last{ m_image.rva_of( step.m_address + ( step.m_length - 1U ) ) } ) {
                    m_import = m_image.hidden_reference_at( *last );
                    m_rsp    = step.rsp( );
                }

                return false;
            }

        private:
            /// @brief whether @p step is behind the reference. one in place of a jump returns to the caller
            [[nodiscard]] bool is_back( const emulation::step_t& step ) const {
                return m_image.rva_of( step.m_address ) == m_import->end( ) || step.rsp( ) > m_rsp;
            }

            const emulation::c_program&          m_image;
            const binary::pe::section_t&         m_vm;
            const emulation::hidden_reference_t* m_import{ }; ///< the one it goes through, null for none
            binary::c_address                    m_rsp{ };    ///< before that one
        };

        /// @brief whether @p steps, which may be cut off, only get into @p vm inside of a call that comes back. then
        ///        the called function is the virtual one. the calls of a stub into the VM do not come back
        [[nodiscard]] bool only_calls_into(
            const emulation::c_program& image, const binary::pe::section_t& vm, const emulation::c_steps_view& steps ) {
            struct open_t {
                binary::c_address m_returns_to{ };
                binary::c_address m_rsp{ };
            };

            std::vector< open_t > open{ };
            c_vm_watch            watch{ image, vm };
            auto                  was_in_vm{ false };

            for ( std::size_t i{ }; i < steps.size( ); ++i ) {
                const auto step{ steps[ i ] };
                const auto rsp{ step.rsp( ) };

                if ( was_in_vm && std::ranges::any_of( open, [ & ]( const open_t& call ) {
                         return call.m_returns_to == step.m_address && call.m_rsp == rsp;
                     } ) )
                    return true;

                was_in_vm = was_in_vm || watch.is_in_vm( step );

                if ( was_in_vm )
                    continue;

                std::erase_if( open, [ rsp ]( const open_t& call ) { return call.m_rsp <= rsp; } );

                if ( const auto instruction{ arch::x64::decode( step.code_bytes( ) ) };
                     instruction && instruction->m_flow == e_control_flow::call )
                    open.push_back( { step.m_address + step.m_length, rsp } );
            }

            return false;
        }

        /// @brief how many of @p steps, the first ones of the candidate at @p head, come before it is in @p vm. none if
        ///        it does not get there itself
        [[nodiscard]] std::optional< std::size_t > steps_before_vm(
            const emulation::c_program&    image,
            const binary::pe::section_t&   vm,
            const binary::c_rva            head,
            const emulation::c_steps_view& steps ) {
            const auto is_taken_away{ has_lost_its_code( image, head ) };
            c_vm_watch watch{ image, vm };

            for ( std::size_t i{ }; i < steps.size( ); ++i ) {
                const auto step{ steps[ i ] };

                if ( watch.is_in_vm( step ) )
                    return i;

                // another function, which may be virtual while this one is not. a piece left by the protector is no
                // function
                if ( const auto at{ image.rva_of( step.m_address ) }; i != 0
                                                                      && !is_taken_away
                                                                      && at
                                                                      && image.is_called_at( *at )
                                                                      && !loses_return_address( image, *at ) )
                    return std::nullopt;

                // it returns. a ret behind a push is a jump, and leaves rsp where it was
                if ( i + 1 < steps.size( ) && steps[ i + 1 ].rsp( ) > steps.front( ).rsp( ) )
                    if ( const auto instruction{ arch::x64::decode( step.code_bytes( ) ) };
                         instruction && instruction->m_mnemonic == e_mnemonic::ret )
                        return std::nullopt;
            }

            return std::nullopt;
        }

        /// @brief which of the register @p arguments, taken as a pointer, leads to an access at @p fault: the nearest
        ///        one within a page
        [[nodiscard]] std::optional< std::size_t > pointer_of(
            const std::span< const std::uint64_t > arguments, const binary::c_address fault ) {
            constexpr std::uint64_t k_page{ 0x1000 };

            const auto distance{ [ fault ]( const std::uint64_t value ) {
                const binary::c_address at{ value };
                return fault > at ? fault - at : at - fault;
            } };

            std::optional< std::size_t > nearest{ };

            for ( std::size_t i{ }; i < arguments.size( ) && i < arch::c_calling_convention::k_registers; ++i ) {
                if ( c_emulator::in_scratch( binary::c_address{ arguments[ i ] } ) )
                    continue;

                if ( const auto d{ distance( arguments[ i ] ) };
                     d < k_page && ( !nearest || d < distance( arguments[ *nearest ] ) ) )
                    nearest = i;
            }

            return nearest;
        }

        /// @brief runs the function at a place until it is clear with which arguments it comes to an end
        class c_trial {
        public:
            c_trial( c_emulator& emulator, const binary::c_rva head, const std::uint64_t max_steps )
                : m_emulator{ emulator },
                  m_head{ head },
                  m_max_steps{ max_steps },
                  m_scratch( c_emulator::k_scratch_size ) {}

            struct outcome_t {
                c_emulator::partial_t        m_run{ };
                std::vector< std::uint64_t > m_args{ };
            };

            [[nodiscard]] outcome_t run( const std::span< const std::uint64_t > args ) {
                // steps are only recorded once the arguments are found: a run that never ends would fill the memory
                m_emulator.set_recording( false );

                auto out{ with_small_numbers( with_pointers( { args.begin( ), args.end( ) } ) ) };

                m_emulator.set_recording( true );

                if ( !is_endless( out ) )
                    out.m_run = call( out.m_args );

                return out;
            }

        private:
            [[nodiscard]] static bool is_endless( const outcome_t& outcome ) {
                return outcome.m_run.m_fault.m_kind == emulation::e_fault::step_limit;
            }

            [[nodiscard]] c_emulator::partial_t call( const std::vector< std::uint64_t >& args ) {
                std::ranges::fill( m_scratch, std::uint8_t{ } );

                return m_emulator.call_partial( m_head, args, m_max_steps, m_scratch );
            }

            /// @brief as long as the run fails near the value of an argument, that one is a pointer and gets zeroed
            ///        memory
            [[nodiscard]] outcome_t with_pointers( std::vector< std::uint64_t > args ) {
                constexpr std::uint64_t k_distance{ 0x100 };

                auto run{ call( args ) };

                for ( std::size_t tries{ }; tries < arch::c_calling_convention::k_registers && tries < args.size( );
                      ++tries ) {
                    if ( run.m_error.empty( ) || !emulation::unmapped( run.m_fault ) )
                        break;

                    const auto pointer{ pointer_of( args, run.m_fault.m_address ) };

                    if ( !pointer )
                        break;

                    args[ *pointer ] = ( c_emulator::k_scratch + k_distance * ( *pointer + 1 ) ).value( );
                    run              = call( args );
                }

                return { std::move( run ), std::move( args ) };
            }

            /// @brief if @p outcome is an endless run, an argument may be the number of iterations: tries small ones
            [[nodiscard]] outcome_t with_small_numbers( outcome_t outcome ) {
                if ( !is_endless( outcome ) )
                    return outcome;

                auto args{ outcome.m_args };

                for ( std::size_t i{ }; i < args.size( ); ++i )
                    if ( !c_emulator::in_scratch( binary::c_address{ args[ i ] } ) )
                        args[ i ] = 3 + 2 * i;

                auto run{ call( args ) };

                return run.m_error.empty( ) ? outcome_t{ std::move( run ), std::move( args ) } : std::move( outcome );
            }

            c_emulator&                 m_emulator;
            binary::c_rva               m_head{ };
            std::uint64_t               m_max_steps{ };
            std::vector< std::uint8_t > m_scratch;
        };

        /// @brief runs the candidate at @p head, none if it does not get into @p vm within a few instructions
        [[nodiscard]] std::optional< confirmed_t > confirm(
            const emulation::c_program&            image,
            const binary::pe::section_t&           vm,
            c_emulator&                            emulator,
            const binary::c_rva                    head,
            const std::span< const std::uint64_t > args,
            const std::uint64_t                    max_steps ) {
            constexpr std::size_t k_max_prefix{ 64 };

            const auto  probe{ emulator.call_partial( head, args, k_max_prefix + 1 ) };
            const auto& first_steps{ probe.m_result.m_steps };
            const auto  prefix{ steps_before_vm( image, vm, head, first_steps ) };

            if ( !prefix )
                return std::nullopt;

            auto [ run, used ]{ c_trial{ emulator, head, max_steps }.run( args ) };

            if ( only_calls_into( image, vm, run.m_result.m_steps ) )
                return std::nullopt;

            confirmed_t out{
                .m_function = { .m_head_rva     = head,
                                .m_vm_rva       = image.rva_of( first_steps[ *prefix ].m_address ).value_or( { } ),
                                .m_prefix_steps = *prefix,
                                .m_returns      = run.m_error.empty( ),
                                .m_error        = std::move( run.m_error ),
                                .m_args         = std::move( used ) } };

            if ( has_lost_its_code( image, head ) )
                for ( std::size_t i{ 1 }; i < *prefix; ++i )
                    out.m_path.insert( first_steps[ i ].m_address );

            // a run that fails may have gone anywhere
            if ( out.m_function.m_returns )
                out.m_steps = std::move( run.m_result.m_steps );

            return out;
        }

        /// @brief everything in the program's code that may begin a function, sorted
        [[nodiscard]] std::vector< binary::c_rva > candidates_of(
            const emulation::c_program& image, const binary::pe::section_t& vm ) {
            const auto code{ code_sections( image, &vm ) };
            const auto is_in_code{
                [ & ]( const binary::c_rva rva ) { return std::ranges::contains( code, image.section_at( rva ) ); } };

            std::vector< binary::c_rva > out{ };

            for ( const auto& entry : scan_vm_entries( image ) )
                out.push_back( entry.m_site_rva );

            for ( const auto& f : image.functions( ) )
                if ( is_in_code( f.m_begin ) )
                    out.push_back( f.m_begin );

            for ( const auto* const s : code )
                for ( const auto branch : arch::x64::direct_branches( image.bytes_of( *s ), s->m_rva ) )
                    if ( branch.m_target && is_in_code( *branch.m_target ) )
                        out.push_back( *branch.m_target );

            // those that are only called through a pointer, or not at all
            out.append_range( addresses_taken( image, vm ) );

            std::ranges::sort( out );

            out.erase( std::ranges::unique( out ).begin( ), out.end( ) );

            // pieces of the protector in the bodies of virtual functions, and bytes that only look like a branch: they
            // lead anywhere, also into the middle of an instruction
            std::erase_if( out, [ & ]( const binary::c_rva c ) {
                return image.whole_function_begin( c ).value_or( c ) != c || loses_return_address( image, c );
            } );

            return out;
        }

        /// @brief whether @p candidate is a piece of another one, whose run goes through it. one that is listed is a
        ///        function, except where the protector took the code of a function away: the list may still have a
        ///        handler of that
        [[nodiscard]] bool is_piece(
            const emulation::c_program& image, const std::vector< confirmed_t >& all, const confirmed_t& candidate ) {
            const auto head{ candidate.m_function.m_head_rva };
            const auto address{ image.address_of( head ) };
            const auto is_listed{ image.is_called_at( head ) };

            return std::ranges::any_of( all, [ & ]( const confirmed_t& other ) {
                return other.m_path.contains( address )
                    || ( !is_listed
                         && &other != &candidate
                         && std::ranges::contains( other.m_steps.addresses( ) | std::views::drop( 1 ), address ) );
            } );
        }

    } // namespace

    unsigned default_workers( ) noexcept {
        return std::clamp( std::thread::hardware_concurrency( ), 1U, 12U );
    }

    std::vector< vm_function_t > discover_vm_functions(
        const emulation::c_program&            image,
        const std::span< const std::uint64_t > args,
        const std::uint64_t                    max_steps,
        const unsigned                         workers ) {
        const auto* const vm{ identify_vm_section( image ) };

        const auto candidates{ vm != nullptr ? candidates_of( image, *vm ) : std::vector< binary::c_rva >{ } };

        if ( candidates.empty( ) )
            return { };

        // by candidate, not in the order they finish
        std::vector< std::optional< confirmed_t > > results( candidates.size( ) );
        const auto size{ std::min< std::size_t >( std::max( workers, 1U ), candidates.size( ) ) };

        emulation::c_emulator_pool{ image, static_cast< unsigned >( size ), emulation::e_call_mode::record }.run(
            candidates.size( ), [ & ]( c_emulator& emulator, const std::size_t i ) {
                emulator.answer_calls( );

                results[ i ] = confirm( image, *vm, emulator, candidates[ i ], args, max_steps );
            } );

        std::vector< confirmed_t > confirmed{ };

        for ( auto& result : results )
            if ( result )
                confirmed.push_back( *std::move( result ) );

        std::vector< vm_function_t > out{ };

        for ( const auto& candidate : confirmed )
            if ( !is_piece( image, confirmed, candidate ) )
                out.push_back( candidate.m_function );

        return out;
    }

    namespace {

        /// @brief whether the run of @p f saves the flags and then goes from handler to handler in @p vm
        [[nodiscard]] bool runs_in_vm(
            const emulation::c_program&  image,
            c_emulator&                  emulator,
            const binary::pe::section_t& vm,
            const vm_function_t&         f ) {
            // every function of the protected test programs makes 24 or more of them in that many steps
            constexpr std::uint64_t k_steps{ 3000 };
            constexpr std::size_t   k_min_handlers{ 8 };

            std::vector< std::uint8_t > scratch( c_emulator::k_scratch_size );

            emulator.answer_calls( );

            const auto  run{ emulator.call_partial( f.m_head_rva, f.m_args, k_steps, scratch ) };
            const auto& steps{ run.m_result.m_steps };
            auto        flags_saved{ false };
            std::size_t handlers{ };

            for ( std::size_t i{ }; i < steps.size( ) && handlers < k_min_handlers; ++i ) {
                const auto step{ steps[ i ] };
                const auto instruction{ arch::x64::decode( step.code_bytes( ) ) };

                if ( !instruction )
                    continue;

                // the stub in the program's code may already do that
                flags_saved = flags_saved || instruction->m_mnemonic == e_mnemonic::pushfq;

                if ( flags_saved && image.section_of( step.m_address ) == &vm && instruction->jumps_to_value( ) )
                    ++handlers;
            }

            return handlers >= k_min_handlers;
        }

        /// @brief whether the listed function @p f begins with a jump into @p vm and has a body that is never reached
        [[nodiscard]] bool is_body_moved_out(
            const emulation::c_program& image, const binary::pe::section_t& vm, const binary::pe::function_t& f ) {
            constexpr std::uint32_t k_min_size{ 16 };

            if ( vm.contains( f.m_begin ) || f.m_end - f.m_begin < k_min_size )
                return false;

            const auto body{
                image.mapped( ).subspan( f.m_begin.value( ), static_cast< std::size_t >( f.m_end - f.m_begin ) ) };

            return body.front( ) == arch::x64::k_jump
                && vm_branch_in( image, vm, f.m_begin, f.m_begin + arch::x64::k_branch_size )
                && !std::ranges::all_of( body.subspan( arch::x64::k_branch_size ), arch::x64::is_filler );
        }

    } // namespace

    e_protection protection_of(
        const emulation::c_program& image, c_emulator& emulator, const std::span< const vm_function_t > found ) {
        const auto* const vm{ identify_vm_section( image ) };

        if ( vm == nullptr )
            return e_protection::none;

        if ( std::ranges::any_of( found, [ & ]( const vm_function_t& f ) {
                 return runs_in_vm( image, emulator, *vm, f );
             } ) )
            return e_protection::virtualized;

        if ( std::ranges::any_of( image.functions( ), [ & ]( const binary::pe::function_t& f ) {
                 return is_body_moved_out( image, *vm, f );
             } ) )
            return e_protection::mutated;

        return e_protection::none;
    }

} // namespace devmp::devirt::vmprotect
