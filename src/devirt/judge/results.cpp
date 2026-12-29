#include "results.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>
#include <functional>
#include <ranges>
#include <set>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/decoder.hpp"
#include "devirt/judge/calling.hpp"
#include "devirt/recovery/paths/call_inputs.hpp"
#include "devirt/vmprotect/callees.hpp"
#include "devirt/vmprotect/callers.hpp"

namespace devmp::devirt::judge {

    namespace {

        using arch::c_register_set;

        /// a result, or a part of it
        using value_of_t = std::function< seen_value_t( const seen_run_t& ) >;

        [[nodiscard]] seen_value_t lower_half( const seen_run_t& run ) {
            return run.m_xmm0.front( );
        }

        [[nodiscard]] seen_value_t upper_half( const seen_run_t& run ) {
            return run.m_xmm0.back( );
        }

        [[nodiscard]] bool returned( const known_run_t& run ) {
            return run.m_seen.m_trap == arch::e_trap::none;
        }

        /// @brief whether the runs that returned leave no result in @p value_of
        [[nodiscard]] bool is_junk( const std::span< const known_run_t > known, const value_of_t& value_of ) {
            constexpr std::uint64_t k_low{ 0xFF }; ///< every result has at least these bits

            /// a byte is equal by chance once in 256, more often with few runs
            constexpr std::ptrdiff_t k_one_in_by_chance{ 32 };

            const auto is_known{ [ & ]( const known_run_t& run ) {
                return returned( run ) && ( value_of( run.m_seen ).m_known & k_low ) != 0;
            } };

            return std::ranges::count_if( known, is_known ) * k_one_in_by_chance
                 < std::ranges::count_if( known, returned );
        }

        /// @brief the result that chance decides although a caller reads it, empty if there is none
        /// @param unchanged registers that hold something of the caller, because the function never writes them
        [[nodiscard]] std::string_view undefined_result(
            const emulation::c_program&          image,
            const binary::c_rva                  rva,
            const std::span< const known_run_t > known,
            const c_register_set                 unchanged ) {
            using vmprotect::e_result;

            constexpr auto k_result{ c_register_set::gpr( arch::k_win64.result( ) ) };
            constexpr auto k_second{ c_register_set::gpr( arch::k_win64.second_result( ) ) };
            constexpr auto k_vector{ c_register_set::xmm( 0 ) };

            const vmprotect::c_callers callers{ image };

            const auto is_undefined{ [ & ]( const c_register_set in, const value_of_t& value_of ) {
                return !unchanged.meets( in ) && is_junk( known, value_of );
            } };

            if ( is_undefined( k_result, &seen_run_t::m_rax ) && callers.result_taken( rva ) == e_result::integer )
                return "what it returns";

            if ( is_undefined( k_vector, lower_half ) && callers.result_taken( rva ) == e_result::floating_point )
                return "what it returns";

            if ( is_undefined( k_second, &seen_run_t::m_second ) && callers.is_read_behind( rva, k_second ) )
                return "its second result";

            const auto has_junk_above{ []( const known_run_t& run ) {
                return returned( run ) && upper_half( run.m_seen ).m_known != ~std::uint64_t{ };
            } };

            // most functions return a single number and leave anything there, so this is no result unless somebody
            // uses it
            if ( !unchanged.meets( k_vector )
                 && std::ranges::any_of( known, has_junk_above )
                 && vmprotect::c_callees{ image }.gives_vector( image.address_of( rva ) ) )
                return "the upper half of the vector it returns";

            return { };
        }

        /// @brief finds out over several runs which values in xmm registers the function has no use for itself
        class c_unused_values {
        public:
            /// @param left the registers that the function has filled itself at the end of @p run
            void add( const emulation::call_result_t& run, const c_register_set left ) {
                const auto returns{ run.m_outside
                                    | std::views::transform( &emulation::outside_call_t::m_returns_to )
                                    | std::ranges::to< std::unordered_set >( ) };
                const auto accessed{ accessed_by( run.m_steps ) };

                contents_t        now{ };
                binary::c_address back{ };

                for ( std::size_t i{ }; i < run.m_steps.size( ); ++i ) {
                    const auto at{ run.m_steps.address( i ) };

                    if ( returns.contains( at ) ) {
                        pass( now );
                        back = at;
                    }

                    follow( accessed[ run.m_steps.code( i ) ], at, now );
                }

                // a tail call leaves its own results
                if ( !run.m_outside.empty( ) && run.m_outside.back( ).m_returns_to != back )
                    return;

                for ( std::size_t r{ }; r < now.size( ); ++r )
                    if ( left.has_xmm( r ) && now[ r ].m_is_used )
                        m_leftovers |= c_register_set::xmm( r );
                    else if ( left.has_xmm( r ) && !now[ r ].m_writers.empty( ) )
                        m_last[ r ].insert( now[ r ].m_writers.back( ) );
            }

            /// @brief registers in which some run leaves a value that it has used itself. they are no results
            [[nodiscard]] c_register_set leftovers( ) const noexcept { return m_leftovers; }

            /// @brief a register that is left with a value from an instruction whose values no run has ever used. the
            ///        last round of a loop may compute one for a round that does not come, but the others have used
            ///        theirs
            [[nodiscard]] std::optional< std::size_t > unused( ) const {
                for ( std::size_t r{ }; r < m_last.size( ); ++r )
                    if ( !m_leftovers.has_xmm( r ) && !std::ranges::includes( m_used[ r ], m_last[ r ] ) )
                        return r;

                return std::nullopt;
            }

        private:
            struct registers_t {
                c_register_set m_read{ };
                c_register_set m_written{ };
            };

            struct content_t {
                /// the instructions that have computed it, the last one behind the others. none if it is not the
                /// function's
                std::vector< binary::c_address > m_writers{ };

                bool m_is_used{ };
            };

            using contents_t = std::array< content_t, arch::c_calling_convention::k_registers >;
            using places_t   = std::array< std::set< binary::c_address >, arch::c_calling_convention::k_registers >;

            /// @brief by c_steps::code: a virtual machine runs the same few instructions over and over
            [[nodiscard]] static std::vector< registers_t > accessed_by( const emulation::c_steps& steps ) {
                std::vector< registers_t > out( steps.codes( ) );

                for ( std::uint32_t code{ }; code < out.size( ); ++code )
                    if ( const auto i{ arch::x64::decode( steps.code_bytes( code ) ) } )
                        out[ code ] = { .m_read = i->m_reads, .m_written = i->m_writes.m_registers };

                return out;
            }

            void follow( const registers_t& accessed, const binary::c_address at, contents_t& now ) {
                for ( std::size_t r{ }; r < now.size( ); ++r ) {
                    auto& [ writers, is_used ]{ now[ r ] };

                    if ( !accessed.m_written.has_xmm( r ) ) {
                        if ( accessed.m_read.has_xmm( r ) )
                            mark_used( r, now[ r ] );

                        continue;
                    }

                    if ( !accessed.m_read.has_xmm( r ) )
                        writers.clear( );

                    std::erase( writers, at );

                    writers.push_back( at );

                    is_used = false;
                }
            }

            /// @brief a call takes whatever is in the registers, and what it leaves there is not the function's
            void pass( contents_t& now ) {
                for ( std::size_t r{ }; r < now.size( ); ++r )
                    mark_used( r, now[ r ] );

                now = { };
            }

            void mark_used( const std::size_t r, content_t& content ) {
                m_used[ r ].insert_range( content.m_writers );
                content.m_is_used = true;
            }

            places_t       m_used{ }; ///< per register the instructions whose values were used
            places_t       m_last{ }; ///< and those that have written it last
            c_register_set m_leftovers{ };
        };

    } // namespace

    std::string undetermined_result(
        const emulation::c_program& image, const binary::c_rva rva, const std::span< const known_run_t > known ) {
        const auto unchanged{ unchanged_in( known ) };
        const auto undefined{ undefined_result( image, rva, known, unchanged ) };

        return undefined.empty( ) ? result_besides_xmm0( image, rva, unchanged )
                                  : std::format( "chance decides {}, and a caller reads it", undefined );
    }

    std::string result_besides_xmm0(
        const emulation::c_program& image, const binary::c_rva rva, const arch::c_register_set unchanged ) {
        const auto r{ vmprotect::c_callers{ image }.other_xmm_result( rva, unchanged ) };

        return r ? std::format( "a caller reads what it leaves in xmm{}", *r ) : std::string{ };
    }

    std::optional< std::size_t > unshown_xmm_result(
        const emulation::c_program&          image,
        emulation::c_emulator&               explorer,
        const binary::c_rva                  rva,
        const std::span< const known_run_t > known ) {
        constexpr std::uint64_t k_max_steps{ 10'000'000 }; // for all runs together, because recorded steps need memory
        constexpr std::uint64_t k_max_of_one{ 2'000'000 };

        const auto fills_none{ []( const known_run_t& run ) { return run.m_seen.m_left.empty( ); } };

        if ( std::ranges::all_of( known, fills_none ) || !vmprotect::c_callers{ image }.places_behind( rva ).empty( ) )
            return std::nullopt;

        vmprotect::c_callees callees{ image };
        const auto           own{ recovery::own_calls_of( callees ) };
        auto                 steps{ k_max_steps };
        c_unused_values      values{ };

        for ( const auto& [ input, seen ] : known ) {
            if ( ( seen.m_left - values.leftovers( ) ).empty( ) || steps == 0 )
                continue;

            const auto run{ recovery::run_with( explorer, own, rva, input.m_given, std::min( steps, k_max_of_one ) ) };

            steps -= std::min( steps, explorer.steps_run( ) );

            if ( run.m_error.empty( ) )
                values.add( run.m_result, seen.m_left );
        }

        return values.unused( );
    }

} // namespace devmp::devirt::judge
