#include "handler_behaviour.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ranges>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/windows/exception.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using binary::pe::e_scopes;
        using emulation::c_emulator;

        using entry_t = std::array< std::uint32_t, 4 >; ///< of a table of blocks

        constexpr std::size_t k_blocks{ 4 };

        // a made-up function and its blocks. for the handler the scratch memory is the image that has them
        constexpr std::uint32_t k_code{ 0xA00 };
        constexpr std::uint32_t k_fails_at{ k_code + 0x40 };
        constexpr std::uint32_t k_goes_on_at{ k_code + 0xA0 };

        struct block_t {
            std::uint32_t m_begin{ };
            std::uint32_t m_end{ };
        };

        constexpr block_t k_around{ k_code + 0x30, k_code + 0x50 }; ///< k_fails_at is in there
        constexpr block_t k_behind{ k_code + 0x60, k_code + 0x80 };

        /// @brief everything a handler looks at: the structures of Windows, a table, and an exception of Delphi's
        struct scene_t {
            binary::windows::context_t            m_context{ }; ///< the first one, it has to be aligned
            binary::windows::exception_record_t   m_record{ };
            binary::windows::dispatcher_context_t m_dispatcher{ };
            std::array< std::uint32_t, 3 >        m_function{ k_code, k_code + 0x100, 0 };

            std::uint32_t                   m_count{ k_blocks };
            std::array< entry_t, k_blocks > m_table{ };
            std::array< std::uint32_t, 3 >  m_classes{ };

            std::uint64_t m_object{ }; ///< its first word points to the class
            std::uint64_t m_class{ };
            std::uint64_t m_class_slot{ };
        };

        /// @brief the address in a run of what is @p offset bytes into the scene
        [[nodiscard]] constexpr std::uint64_t address( const std::size_t offset ) noexcept {
            return ( c_emulator::k_scratch + offset ).value( );
        }

        /// the frame of the made-up function follows the scene. rbp points into it
        constexpr binary::c_address k_frame{ c_emulator::k_scratch + 0x800 };
        constexpr binary::c_address k_frame_register{ k_frame + 0x60 };

        static_assert( sizeof( scene_t ) <= k_frame - c_emulator::k_scratch );

        /// @brief the @p k-th lent function, by its distance from the start of the made-up image
        [[nodiscard]] constexpr std::uint32_t lent( const std::size_t k ) noexcept {
            return static_cast< std::uint32_t >( emulation::lent_function( k ) - c_emulator::k_scratch );
        }

        /// @brief codes of exceptions. the two compilers put an object into the second parameter
        enum class e_code : std::uint32_t {
            access_violation = 0xC000'0005,
            delphi           = 0x0EED'FADE,
            free_pascal      = 0xE046'5043,
        };

        [[nodiscard]] scene_t scene_with( const std::uint32_t flags, const e_code code ) {
            scene_t out{ };

            out.m_record.m_code  = std::to_underlying( code );
            out.m_record.m_flags = flags;

            if ( code != e_code::access_violation ) {
                out.m_record.m_count     = 2;
                out.m_record.m_parameter = { address( k_fails_at ), address( offsetof( scene_t, m_object ) ) };
            }

            out.m_dispatcher.m_control_pc   = address( k_fails_at );
            out.m_dispatcher.m_image_base   = address( 0 );
            out.m_dispatcher.m_function     = address( offsetof( scene_t, m_function ) );
            out.m_dispatcher.m_frame        = k_frame.value( );
            out.m_dispatcher.m_context      = address( offsetof( scene_t, m_context ) );
            out.m_dispatcher.m_handler_data = address( offsetof( scene_t, m_count ) );

            out.m_context.m_gpr[ arch::k_rbp ] = k_frame_register.value( );

            out.m_object     = address( offsetof( scene_t, m_class ) );
            out.m_class_slot = address( offsetof( scene_t, m_class ) );

            return out;
        }

        /// @brief an entry of the table of @p whose for @p block with a __finally at @p code
        [[nodiscard]] constexpr entry_t finally_entry(
            const e_scopes whose, const block_t& block, const std::uint32_t code ) {
            switch ( whose ) {
                case e_scopes::c:           return { block.m_begin, block.m_end, code, 0 };
                case e_scopes::delphi:      return { block.m_begin, block.m_end, 0, code };
                case e_scopes::free_pascal: return { 0, block.m_begin, block.m_end, code };
            }

            std::unreachable( );
        }

        /// @brief four blocks, each with a lent function as its __finally. the exception comes out of the second and
        ///        the fourth
        [[nodiscard]] scene_t scene_with_finally( const std::uint32_t flags, const e_scopes whose ) {
            auto out{ scene_with( flags, e_code::access_violation ) };

            for ( std::size_t k{ }; k < k_blocks; ++k )
                out.m_table[ k ] = finally_entry( whose, k % 2 == 0 ? k_behind : k_around, lent( k ) );

            return out;
        }

        /// @brief whether @p call has the arguments that the handler of @p whose gives a __finally
        [[nodiscard]] bool is_call_of_finally( const emulation::outside_call_t& call, const e_scopes whose ) {
            const auto first{ call.m_arguments[ 0 ] };
            const auto second{ call.m_arguments[ 1 ] };

            switch ( whose ) {
                // AbnormalTermination is true
                case e_scopes::c:           return ( first & 0xFF ) == 1 && second == k_frame.value( );
                case e_scopes::delphi:      return second == k_frame.value( );
                case e_scopes::free_pascal: return first == k_frame_register.value( );
            }

            std::unreachable( );
        }

        constexpr std::array k_arguments{ address( offsetof( scene_t, m_record ) ), k_frame.value( ),
                                          address( offsetof( scene_t, m_context ) ),
                                          address( offsetof( scene_t, m_dispatcher ) ) };

        struct run_t {
            std::vector< emulation::outside_call_t > m_calls{ };
            bool                                     m_continues_search{ };
        };

        /// @brief runs the handler at @p code on @p scene, none if it does not come back
        [[nodiscard]] std::optional< run_t > run( c_emulator& on, const binary::c_rva code, const scene_t& scene ) {
            constexpr std::uint64_t k_max_steps{ 100'000 };
            constexpr std::uint32_t k_continue_search{ 1 };

            std::vector< std::uint8_t > memory( c_emulator::k_scratch_size );
            std::memcpy( memory.data( ), &scene, sizeof( scene ) );

            auto done{ on.call_partial( code, k_arguments, k_max_steps, memory ) };

            if ( !done.m_error.empty( ) )
                return std::nullopt;

            return run_t{ .m_calls            = std::move( done.m_result.m_outside ),
                          .m_continues_search = static_cast< std::uint32_t >( done.m_result.m_rax )
                                             == k_continue_search };
        }

        constexpr std::uint32_t k_searching{ 0 };
        constexpr std::uint32_t k_unwinding{ 2 };

        /// @brief whether the handler at @p code reads tables of @p whose with __finally blocks: it skips them while
        ///        searching, and in the unwinding calls those that the exception came out of
        [[nodiscard]] bool runs_finally( c_emulator& on, const binary::c_rva code, const e_scopes whose ) {
            const auto searching{ run( on, code, scene_with_finally( k_searching, whose ) ) };

            if ( !searching || !searching->m_continues_search || !searching->m_calls.empty( ) )
                return false;

            const auto unwinding{ run( on, code, scene_with_finally( k_unwinding, whose ) ) };

            if ( !unwinding || !unwinding->m_continues_search )
                return false;

            auto calls{ unwinding->m_calls | std::views::filter( []( const emulation::outside_call_t& call ) {
                            return call.m_import == nullptr;
                        } ) };

            return std::ranges::equal(
                calls, std::array{ 1UZ, 3UZ }, [ whose ]( const emulation::outside_call_t& call, const std::size_t k ) {
                    return call.m_at == emulation::lent_function( k ) && is_call_of_finally( call, whose );
                } );
        }

        /// @brief whether the handler at @p code only calls the imported __C_specific_handler with its arguments. that
        ///        one is not run here, so its answer says nothing
        [[nodiscard]] bool calls_c_handler( c_emulator& on, const binary::c_rva code ) {
            const auto done{ run( on, code, scene_with_finally( k_searching, e_scopes::c ) ) };

            return done
                && done->m_calls.size( ) == 1
                && done->m_calls.front( ).m_import != nullptr
                && done->m_calls.front( ).m_import->m_name == "__C_specific_handler"
                && std::ranges::starts_with( done->m_calls.front( ).m_arguments, k_arguments );
        }

        /// @brief whether a handler has unwound to @p to with the object in rax. RtlUnwindEx is told by its arguments,
        ///        it may be imported under another name
        [[nodiscard]] bool unwinds_to( const run_t& done, const std::uint32_t to ) {
            const std::array expected{ k_frame.value( ), address( to ), k_arguments.front( ),
                                       address( offsetof( scene_t, m_object ) ) };

            return std::ranges::any_of( done.m_calls, [ &expected ]( const emulation::outside_call_t& call ) {
                return call.m_import != nullptr && std::ranges::starts_with( call.m_arguments, expected );
            } );
        }

        /// @brief whether the handler at @p code catches an exception of Delphi with @p entry in its table
        [[nodiscard]] bool catches_as_delphi(
            c_emulator& on, const binary::c_rva code, const entry_t& entry, const std::uint32_t class_slot ) {
            auto scene{ scene_with( k_searching, e_code::delphi ) };

            scene.m_count          = 1;
            scene.m_table.front( ) = entry;
            scene.m_classes        = { 1, class_slot, k_goes_on_at };

            const auto done{ run( on, code, scene ) };

            return done && unwinds_to( *done, k_goes_on_at );
        }

        /// @brief whether the handler at @p code passes an exception of Free Pascal on although @p kind says the block
        ///        catches. @p class_at is the class in the table of these
        /// @note to catch one it allocates memory with a function of the program, which may fail in a run like this. so
        ///       only passing on proves something
        [[nodiscard]] bool passes_as_free_pascal(
            c_emulator& on, const binary::c_rva code, const std::uint32_t kind, const std::size_t class_at ) {
            auto scene{ scene_with( k_searching, e_code::free_pascal ) };

            scene.m_count          = 1;
            scene.m_table.front( ) = { kind, k_around.m_begin, k_around.m_end, k_around.m_end };
            scene.m_classes        = { 1, static_cast< std::uint32_t >( class_at ), k_goes_on_at };

            const auto done{ run( on, code, scene ) };

            return done
                && done->m_continues_search
                && !unwinds_to( *done, k_around.m_end )
                && !unwinds_to( *done, k_goes_on_at );
        }

        /// @brief the functions of @p image that the handler at @p code, which may be virtual itself, calls with all
        ///        its arguments. none of them is run
        /// @param cookie what its data says about the cookie, behind the word that is for the other handler
        [[nodiscard]] std::vector< binary::c_rva > calls_with_arguments(
            const emulation::c_program& image, const binary::c_rva code, const std::uint32_t cookie ) {
            c_callees                     callees{ image };
            const c_emulator::own_calls_t none_runs{
                .m_code = callees.code( ),
                .m_is   = [ &callees ]( const binary::c_address at, const emulation::arrival_t& how ) {
                    return callees.is_called( at, how );
                } };

            c_emulator on{ image };

            on.answer_calls( );
            on.end_own_calls( &none_runs );

            auto scene{ scene_with( k_searching, e_code::access_violation ) };

            scene.m_table.front( ).front( ) = cookie;

            const auto                   done{ run( on, code, scene ) };
            std::vector< binary::c_rva > out{ };

            if ( done )
                for ( const auto& call : done->m_calls )
                    if ( call.m_own && std::ranges::starts_with( call.m_arguments, k_arguments ) )
                        out.push_back( *call.m_own );

            return out;
        }

    } // namespace

    std::optional< binary::c_rva > handed_over_by( const emulation::c_program& image, const binary::c_rva code ) {
        constexpr std::uint32_t k_cookie{ 0x20 };

        // when the handler behind the check is wanted: for the search and for the unwinding
        constexpr std::uint32_t k_searches{ 1 };
        constexpr std::uint32_t k_unwinds{ 2 };

        const auto called{ calls_with_arguments( image, code, k_cookie | k_searches | k_unwinds ) };

        return called.size( ) == 1 && calls_with_arguments( image, code, k_cookie ).empty( )
                 ? std::optional{ called.front( ) }
                 : std::nullopt;
    }

    std::optional< e_scopes > scopes_read_by( const emulation::c_program& image, const binary::c_rva code ) {
        constexpr std::uint32_t k_classes{ offsetof( scene_t, m_classes ) };

        c_emulator on{ image };

        on.answer_calls( );

        if ( calls_c_handler( on, code ) || runs_finally( on, code, e_scopes::c ) )
            return e_scopes::c;

        const auto catches{ [ & ]( const entry_t& entry, const std::size_t class_slot ) {
            return catches_as_delphi( on, code, entry, static_cast< std::uint32_t >( class_slot ) );
        } };

        // a block that catches everything, one with an entry for any class, and one for the class of the object
        if ( const auto& [ begin, end ]{ k_around };
             runs_finally( on, code, e_scopes::delphi )
             && catches( { begin, end, 2, k_goes_on_at }, 0 )
             && catches( { begin, end, k_classes, 0 }, 0 )
             && catches( { begin, end, k_classes, 0 }, offsetof( scene_t, m_class_slot ) ) )
            return e_scopes::delphi;

        // a block that catches everything, one for the class of the object, and one for another class
        const auto is_free_pascal{ runs_finally( on, code, e_scopes::free_pascal )
                                   && !passes_as_free_pascal( on, code, 1, 0 )
                                   && !passes_as_free_pascal( on, code, k_classes, offsetof( scene_t, m_class ) )
                                   && passes_as_free_pascal( on, code, k_classes, offsetof( scene_t, m_class_slot ) ) };

        return is_free_pascal ? std::optional{ e_scopes::free_pascal } : std::nullopt;
    }

} // namespace devmp::devirt::vmprotect
