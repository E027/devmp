#include "code_search.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <optional>
#include <ranges>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "binary/pe/object.hpp"
#include "devirt/function/analysis.hpp"
#include "devirt/judge/uncovered_code.hpp"
#include "devirt/model/effects.hpp"
#include "devirt/recovery/blocks/lift.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/exceptions.hpp"
#include "devirt/vmprotect/left_code.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "diagnostics/environment.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::devirt {

    namespace {

        constexpr std::uint64_t k_max_steps{ 50'000'000 };

        /// @brief whether the function calls one outside of the program on the input it was found with
        [[nodiscard]] bool calls_out( emulation::c_emulator& explorer, const vmprotect::vm_function_t& f ) {
            explorer.set_recording( false );
            explorer.stop_at_calls( );

            const auto run{ explorer.call_partial( f.m_head_rva, f.m_args, k_max_steps ) };

            explorer.set_recording( true );

            return run.m_fault.m_kind == emulation::e_fault::called_out;
        }

        using binary::pe::e_passing;
        using recovery::refused;

        /// @brief tries the ways to get code for one function, the most reliable first
        class c_code_search {
        public:
            using code_t = std::expected< judge::chosen_code_t, recovery::refusal_t >;

            c_code_search(
                const binary::pe::c_file&               file,
                const emulation::c_program&             image,
                emulation::c_emulator&                  explorer,
                emulation::c_emulator_pool&             oracles,
                const recovery::blocks::c_vm_functions& known,
                const vmprotect::vm_function_t&         f,
                diagnostics::c_journal&                 log )
                : m_file{ file },
                  m_image{ image },
                  m_explorer{ explorer },
                  m_oracles{ oracles },
                  m_known{ known },
                  m_f{ f },
                  m_log{ log },
                  m_calls_out{ calls_out( explorer, f ) } {}

            [[nodiscard]] code_t code( ) {
                auto out{ recovered( ) };

                if ( out )
                    return out;

                if ( const auto lost{ vmprotect::branch_into_lost_code( m_image, m_f.m_head_rva ) } )
                    return refused(
                        std::format(
                            "the protector broke it: its part at {:#x}, outside the VM, goes back to {:#x}, where its "
                            "code is no more ({})",
                            lost->m_from, lost->m_to, out.error( ).m_why ) );

                return out;
            }

        private:
            [[nodiscard]] code_t recovered( ) {
                // runs do not show what a function does with an exception
                if ( vmprotect::handling_of( m_image, m_f.m_head_rva ) != vmprotect::e_handling::none ) {
                    if ( auto code{ by_blocks( ) } )
                        return *std::move( code );

                    return refused( "it handles exceptions itself, and by its blocks: " + m_refusal.m_why );
                }

                // the blocks show every path of the function. some tests want code that is made from a single run
                // instead
                if ( !diagnostics::environment_has( "DEVMP_ONE_TRACE" ) )
                    if ( auto code{ by_blocks( ) } )
                        return *std::move( code );

                if ( m_furthest == e_attempt::hopeless )
                    return std::unexpected( m_refusal );

                auto code{ m_calls_out ? with_calls( nullptr ) : by_runs( ) };

                if ( code )
                    return code;

                // if its blocks are known it is a function, no matter how a single run ends
                if ( !code.error( ).is_callable( ) )
                    return m_furthest == e_attempt::rejected ? std::unexpected( m_refusal ) : std::move( code );

                if ( m_furthest == e_attempt::none )
                    return code;

                return refused( std::format( "{}, and without its blocks: {}", m_refusal.m_why, code.error( ).m_why ) );
            }

            using lifted_t = recovery::blocks::lifted_function_t;
            using others_t = const recovery::blocks::c_vm_functions*; ///< see recovery::blocks::manner_t::m_others

            /// @brief how an attempt to get code from the blocks has ended. the later ones say more about the function
            enum class e_attempt : std::uint8_t {
                none,
                not_lifted, ///< not all blocks were found
                rejected,   ///< all were, but the code made of them was not taken
                hopeless,   ///< no other way leads to code either, see not_lifted_t::m_is_final
            };

            struct filters_t {
                std::vector< binary::c_rva > m_virtual{ };  ///< filters inside the VM need new code too
                std::set< binary::c_rva >    m_of_frame{ }; ///< filters that read the frame
            };

            /// @brief called functions stay calls if possible. otherwise their code becomes a part of the function,
            ///        first of those that are called inside the VM, then of all
            [[nodiscard]] std::optional< judge::chosen_code_t > by_blocks( ) {
                vmprotect::c_callees callees{ m_image };

                m_meets_others = true;

                auto code{ by_blocks( &callees, others_t{ &m_known } ) };

                // without such calls the second attempt would be the same
                if ( !code && m_furthest != e_attempt::hopeless && m_meets_others )
                    code = by_blocks( &callees, others_t{ } );

                if ( code || m_calls_out || m_furthest == e_attempt::hopeless )
                    return code;

                return by_blocks( nullptr, others_t{ } );
            }

            /// @brief at first everything that the VM has left in the frame counts as undefined. if the code is
            ///        rejected because it reads such words, the addresses among them are kept
            [[nodiscard]] std::optional< judge::chosen_code_t > by_blocks(
                vmprotect::c_callees* const called, const others_t others ) {
                m_forgets_addresses = false;

                auto code{ by_blocks( called, { .m_others = others } ) };

                return !code && m_forgets_addresses
                         ? by_blocks( called, { .m_others = others, .m_keeps_addresses = true } )
                         : std::move( code );
            }

            [[nodiscard]] std::optional< judge::chosen_code_t > by_blocks(
                vmprotect::c_callees* const called, const recovery::blocks::manner_t& manner ) {
                const auto lifted{ recovery::blocks::lift( m_image, m_f.m_head_rva, called, m_log, manner ) };

                if ( !lifted )
                    return ended(
                        lifted.error( ).m_is_final ? e_attempt::hopeless : e_attempt::not_lifted,
                        { lifted.error( ).m_why } );

                // the comparison for functions without calls has no inputs on which an access fails
                if ( const auto& by{ ( *lifted )->m_unwinder }; called == nullptr && by && by->m_asynchronous )
                    return ended(
                        e_attempt::rejected, { "what it does where an instruction of it fails is not compared" } );

                const auto filters{ filters_of( **lifted, called, manner ) };

                if ( !filters )
                    return ended( e_attempt::rejected, { filters.error( ) } );

                ( *lifted )->m_frame_filters = filters->m_of_frame;

                const auto passing{ after_its_calls( **lifted ) };

                if ( !passing || *passing == e_passing::lands )
                    return ended( e_attempt::not_lifted, { "what it does with an exception is not known" } );

                ( *lifted )->m_ends_exceptions = *passing == e_passing::ends;

                auto code{ called == nullptr ? without_calls( **lifted ) : with_calls( lifted->get( ) ) };

                if ( !code ) {
                    m_forgets_addresses = ( *lifted )->m_forgets_addresses;
                    m_meets_others      = ( *lifted )->m_meets_others;

                    return ended( e_attempt::rejected, std::move( code.error( ) ) );
                }

                for ( const auto at : filters->m_virtual )
                    code->m_replacement.m_filters.push_back( { .m_rva = at } );

                if ( *passing == e_passing::ends )
                    end_with_exceptions( code->m_replacement.m_code );

                return *std::move( code );
            }

            /// @brief the exception filters of @p lifted, sorted by what has to be done for them. an error if the code
            ///        of one is unknown, or if it reads more than the frame it gets
            [[nodiscard]] std::expected< filters_t, std::string > filters_of(
                const lifted_t& lifted, vmprotect::c_callees* const called, const recovery::blocks::manner_t& manner ) {
                std::set< binary::c_rva > all{ };
                binary::c_address         frame{ };

                for ( const auto& n : lifted.m_tree.nodes( ) )
                    for ( const auto& step : n.m_effect.m_unwinding )
                        for ( const auto& by : step.m_catches )
                            if ( by.m_filter != binary::c_rva{ } ) {
                                all.insert( by.m_filter );

                                frame = n.m_effect.m_frame;
                            }

                const auto* const vm{ vmprotect::identify_vm_section( m_image ) };

                filters_t out{ };

                for ( const auto at : all ) {
                    const auto filter{ recovery::blocks::lift( m_image, at, called, m_log, manner ) };

                    if ( !filter )
                        return std::unexpected( std::format( "the filter {:#x}: {}", at, filter.error( ).m_why ) );

                    const auto looks{ looks_at_frame( **filter, emulation::c_emulator::k_stack_arguments - frame ) };

                    if ( !looks )
                        return std::unexpected( std::format( "the filter {:#x} {}", at, looks.error( ) ) );

                    if ( *looks )
                        out.m_of_frame.insert( at );

                    if ( vm != nullptr && vm->contains( at ) )
                        out.m_virtual.push_back( at );
                }

                return out;
            }

            /// @brief whether @p filter uses its second argument, the address of a frame of @p size bytes with the home
            ///        area behind it. an error if it may access anything beyond that
            [[nodiscard]] static std::expected< bool, std::string > looks_at_frame(
                lifted_t& filter, const std::uint64_t size ) {
                const auto& arena{ filter.m_arena };
                const auto  is_frame{ [ & ]( const symbolic::id_t e ) {
                    return e != symbolic::k_none
                        && arena.at( e ).m_kind == symbolic::e_kind::symbol
                        && arena.at( e ).m_symbol == arch::k_win64.register_names( )[ 1 ];
                } };

                symbolic::c_walk walk{ };

                model::for_each_expression( filter.m_tree, [ & ]( const symbolic::id_t& e ) { walk.add( e ); } );

                auto looks{ false };
                auto within{ true };

                while ( const auto e{ walk.next( ) } ) {
                    const auto& n{ arena.at( *e ) };
                    const auto  parts{ symbolic::operands( n ) };

                    looks = looks || is_frame( *e );

                    // the address may only be used to read, or with a small enough offset
                    if ( std::ranges::any_of( parts, is_frame ) )
                        within = within
                              && ( n.m_kind == symbolic::e_kind::load
                                   || ( n.m_kind == symbolic::e_kind::add
                                        && std::ranges::any_of( parts, [ & ]( const symbolic::id_t p ) {
                                               return p != symbolic::k_none
                                                   && arena.at( p ).m_kind == symbolic::e_kind::constant
                                                   && arena.at( p ).m_value < size;
                                           } ) ) );

                    walk.add_range( parts );
                }

                return within ? std::expected< bool, std::string >{ looks }
                              : std::unexpected( "looks past the frame it is given" );
            }

            /// @brief notes the end of an attempt that led to no code
            [[nodiscard]] std::nullopt_t ended( const e_attempt as, recovery::refusal_t refusal ) {
                m_log.info(
                    "{}: {}",
                    as == e_attempt::rejected ? "the code of its blocks is not taken" : "not recovered by its blocks",
                    refusal.m_why );

                if ( as > m_furthest ) {
                    m_furthest = as;
                    m_refusal  = std::move( refusal );
                }

                return std::nullopt;
            }

            /// @brief what happens to an exception that a called function throws, none if that is unknown
            [[nodiscard]] std::optional< e_passing > after_its_calls( const lifted_t& lifted ) const {
                using enum vmprotect::e_handling;

                // the lifted calls describe it, provided that the tables of the VM agree
                if ( lifted.m_unwinder )
                    return vmprotect::unwound_alike( m_image, *lifted.m_unwinder, lifted.m_returns )
                             ? std::optional{ e_passing::passes }
                             : std::nullopt;

                if ( vmprotect::handling_of( m_image, m_f.m_head_rva ) != none )
                    return vmprotect::after_calls( m_image, lifted.m_returns );

                // the tables for the code of the VM may contain more than those of the function's entry
                return std::ranges::all_of(
                           lifted.m_returns,
                           [ this ]( const auto place ) {
                               const auto passage{
                                   vmprotect::passage_at( m_image, place, binary::e_exception::thrown ) };

                               return passage && passage->does_nothing( );
                           } )
                         ? std::optional{ e_passing::passes }
                         : std::nullopt;
            }

            /// @brief gives @p code the handler of the protected function, with a table that makes every exception end
            ///        the program
            void end_with_exceptions( binary::pe::object::block_t& code ) const {
                if ( const auto handler{ m_image.handler_of( m_f.m_head_rva ) } )
                    code.add_handler( handler->m_code, binary::pe::k_no_call_sites );

                m_log.info(
                    "an exception that comes to it ends the program, as in the protected file: the table there "
                    "of what its calls may throw leads nowhere" );
            }

            [[nodiscard]] code_t with_calls( lifted_t* const lifted ) {
                return judge::choose_calling_code(
                    m_file, m_image, m_explorer, m_oracles, m_f.m_head_rva, lifted, m_log );
            }

            [[nodiscard]] code_t without_calls( lifted_t& lifted ) {
                const auto e{ function::analyze( m_image, m_explorer, m_f, m_log, function::e_depth::inputs ) };

                if ( !e )
                    return std::unexpected( e.error( ) );

                if ( !( *e )->m_calls.empty( ) )
                    return refused( "it calls " + ( *e )->m_calls );

                auto code{ judge::choose_code( m_image, m_oracles, m_f.m_head_rva, **e, &lifted, m_log ) };

                if ( code && code->m_calls_out )
                    return refused( "a judged call of it calls out" );

                return judged_everywhere( std::move( code ) );
            }

            /// @brief also compares @p code on inputs that reach the rest of its instructions
            [[nodiscard]] code_t judged_everywhere( std::expected< judge::chosen_code_t, std::string > code ) {
                if ( !code )
                    return refused( std::move( code.error( ) ) );

                if ( const auto judged{
                         judge::judge_uncovered_code( m_file, m_image, m_explorer, m_oracles, *code, m_log ) };
                     !judged )
                    return refused( judged.error( ) );

                return *std::move( code );
            }

            [[nodiscard]] code_t by_runs( ) {
                const auto e{ function::analyze( m_image, m_explorer, m_f, m_log ) };

                if ( e )
                    return by_runs( **e );

                if ( !e.error( ).is_callable( ) )
                    return std::unexpected( e.error( ) );

                // it makes calls, or it has loops that the model without calls cannot describe
                m_log.debug( "no model of it by itself: {}", e.error( ).m_why );

                return with_calls( nullptr );
            }

            /// @brief for a function that makes calls on some inputs only. if there is no code for all of it, the code
            ///        covers the inputs without calls
            [[nodiscard]] code_t by_runs( function::analysis_t& e ) {
                if ( e.m_model )
                    m_log.append( std::move( e.m_search.m_log ) );

                if ( !e.m_calls.empty( ) )
                    if ( auto code{ whole( "it calls " + e.m_calls ) } )
                        return code;

                if ( const auto& variable{ e.m_search.m_followed_variable }; !variable.empty( ) )
                    if ( auto code{ whole( std::format( "it follows the pointer in {}", variable ) ) } )
                        return code;

                auto code{ judge::choose_code( m_image, m_oracles, m_f.m_head_rva, e, nullptr, m_log ) };

                if ( code && code->m_calls_out && e.m_calls.empty( ) )
                    if ( auto more{ whole( "a judged call of it calls out" ) } )
                        return more;

                if ( code )
                    code->m_left_out = std::move( m_left_out );

                return judged_everywhere( std::move( code ) );
            }

            /// @brief tries to get code that includes the calls. the reason for a failure goes to m_left_out
            /// @param seen what has shown that there are calls
            [[nodiscard]] code_t whole( const std::string_view seen ) {
                auto code{ with_calls( nullptr ) };

                if ( !code ) {
                    m_left_out = std::format( "{} on some input: {}", seen, code.error( ).m_why );

                    m_log.info( "not taken with its calls: {}", m_left_out );
                }

                return code;
            }

            const binary::pe::c_file&               m_file;
            const emulation::c_program&             m_image;
            emulation::c_emulator&                  m_explorer;
            emulation::c_emulator_pool&             m_oracles;
            const recovery::blocks::c_vm_functions& m_known;
            const vmprotect::vm_function_t&         m_f;
            diagnostics::c_journal&                 m_log;
            bool                                    m_calls_out{ };
            e_attempt                               m_furthest{ };
            recovery::refusal_t                     m_refusal{ }; ///< of the first attempt that got so far

            /// see lifted_function_t::m_forgets_addresses, of the code that was rejected last
            bool m_forgets_addresses{ };

            /// the same for lifted_function_t::m_meets_others. true if there was no code at all
            bool        m_meets_others{ };
            std::string m_left_out{ };
        };

    } // namespace

    std::expected< judge::chosen_code_t, recovery::refusal_t > code_of(
        const binary::pe::c_file&               file,
        const emulation::c_program&             image,
        emulation::c_emulator&                  explorer,
        emulation::c_emulator_pool&             oracles,
        const recovery::blocks::c_vm_functions& known,
        const vmprotect::vm_function_t&         f,
        diagnostics::c_journal&                 log ) {
        if ( vmprotect::is_a_handler( image, f.m_head_rva ) && !vmprotect::is_handler_of_native( image, f.m_head_rva ) )
            return recovery::not_callable( "the program calls no handler" );

        if ( vmprotect::handling_of( image, f.m_head_rva ) == vmprotect::e_handling::other )
            return refused( "it handles exceptions itself" );

        const auto code_at{ [ & ]( const vmprotect::vm_function_t& at ) {
            return c_code_search{ file, image, explorer, oracles, known, at, log }.code( );
        } };

        auto out{ code_at( f ) };

        if ( !out )
            return out;

        for ( auto& filter : out->m_replacement.m_filters ) {
            auto code{ code_at( { .m_head_rva = filter.m_rva, .m_args = f.m_args } ) };

            if ( !code || code->m_replacement.m_can_refuse || !code->m_replacement.m_filters.empty( ) )
                return refused(
                    std::format(
                        "it handles exceptions itself, and its filter {:#x}: {}", filter.m_rva,
                        code ? "not all it does is known" : code.error( ).m_why ) );

            filter.m_code  = std::move( code->m_replacement.m_code );
            filter.m_entry = code->m_replacement.m_entry;
        }

        return out;
    }

} // namespace devmp::devirt
