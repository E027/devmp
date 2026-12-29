#include "registers.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <format>

#include "arch/registers.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        constexpr std::size_t k_min_runs{ 8 }; ///< of handlers, a share of fewer says nothing

        [[nodiscard]] bool near( const binary::c_address address, const std::uint64_t value ) noexcept {
            constexpr std::uint64_t k_max_distance{ 16 };

            const binary::c_address there{ value };

            return ( address >= there ? address - there : there - address ) <= k_max_distance;
        }

        /// @brief the accesses that @p run made. they are sorted by step
        [[nodiscard]] std::span< const emulation::access_t > accesses_of(
            const std::span< const emulation::access_t > accesses, const handler_run_t& run ) noexcept {
            const auto first{ std::ranges::lower_bound( accesses, run.m_first, { }, &emulation::access_t::m_step ) };
            const auto last{ std::ranges::lower_bound(
                first, accesses.end( ), run.m_first + run.m_count, { }, &emulation::access_t::m_step ) };

            return { first, last };
        }

        /// @brief counts for each register the runs that read bytecode near where it points at their start
        class c_tally {
        public:
            struct leader_t {
                std::size_t m_register{ };
                std::size_t m_hits{ };
                std::size_t m_next{ }; ///< hits of the second one
            };

            /// a run counts once per register however much it reads, so that a handler with a long operand has no more
            /// weight than the others
            void add(
                const emulation::call_result_t& result, const handler_run_t& run, const emulation::c_program& image ) {
                const auto&                           at_start{ result.m_steps[ run.m_first ].m_gpr };
                std::array< bool, arch::k_gpr_count > hit{ };

                for ( const auto& access : accesses_of( result.m_accesses, run ) )
                    if ( !access.m_write && image.contains( access.m_address ) )
                        for ( std::size_t r{ }; r < hit.size( ); ++r )
                            hit[ r ] = hit[ r ] || near( access.m_address, at_start[ r ] );

                // every handler uses the native stack
                hit[ arch::k_rsp ] = false;

                ++m_runs;

                for ( std::size_t r{ }; r < hit.size( ); ++r )
                    m_hits[ r ] += hit[ r ] ? 1 : 0;
            }

            [[nodiscard]] std::size_t runs( ) const noexcept { return m_runs; }

            [[nodiscard]] leader_t leader( ) const noexcept {
                leader_t out{ .m_hits = m_hits.front( ) };

                for ( std::size_t r{ 1 }; r < m_hits.size( ); ++r )
                    if ( m_hits[ r ] > out.m_hits )
                        out = { .m_register = r, .m_hits = m_hits[ r ], .m_next = out.m_hits };
                    else
                        out.m_next = std::max( out.m_next, m_hits[ r ] );

                return out;
            }

        private:
            std::size_t                                  m_runs{ };
            std::array< std::size_t, arch::k_gpr_count > m_hits{ };
        };

        /// @brief the register that wins clearly, or why none does
        [[nodiscard]] std::expected< std::size_t, std::string > winner_of( const c_tally& tally ) {
            constexpr std::size_t k_min_percent{ 50 };
            constexpr std::size_t k_min_lead{ 4 }; ///< times the hits of the second one

            const auto [ best, hits, next ]{ tally.leader( ) };

            if ( hits * 100 < tally.runs( ) * k_min_percent )
                return std::unexpected(
                    std::format(
                        "no register is near the bytecode in {}% of {} runs (best {}: {})", k_min_percent,
                        tally.runs( ), arch::k_gpr_names[ best ], hits ) );

            if ( hits < next * k_min_lead )
                return std::unexpected(
                    std::format(
                        "{} leads for the bytecode with {} runs, but the next has {}", arch::k_gpr_names[ best ], hits,
                        next ) );

            return best;
        }

        /// @brief without the first run, which is the entry into the VM, and the last, which leaves it
        [[nodiscard]] std::span< const handler_run_t > handlers_of(
            const std::span< const handler_run_t > runs ) noexcept {
            return runs.size( ) > 2 ? runs.subspan( 1, runs.size( ) - 2 ) : std::span< const handler_run_t >{ };
        }

    } // namespace

    bool without_vm( const std::span< const handler_run_t > runs ) noexcept {
        return handlers_of( runs ).size( ) < k_min_runs;
    }

    std::expected< std::size_t, std::string > find_vip(
        const emulation::call_result_t&        result,
        const std::span< const handler_run_t > runs,
        const emulation::c_program&            image ) {
        if ( without_vm( runs ) )
            return std::unexpected( std::format( "{} runs is too few to tell VIP", runs.size( ) ) );

        c_tally tally{ };

        for ( const auto& run : handlers_of( runs ) )
            tally.add( result, run, image );

        return winner_of( tally );
    }

    std::unordered_map< binary::c_address, std::size_t > vip_by_entry(
        const emulation::call_result_t&        result,
        const std::span< const handler_run_t > runs,
        const emulation::c_program&            image ) {
        std::unordered_map< binary::c_address, c_tally > tallies{ };

        for ( const auto& run : handlers_of( runs ) )
            tallies[ run.m_entry ].add( result, run, image );

        std::unordered_map< binary::c_address, std::size_t > out{ };

        for ( const auto& [ entry, tally ] : tallies )
            if ( const auto [ best, hits, next ]{ tally.leader( ) }; hits * 2 > tally.runs( ) && hits > next )
                out.emplace( entry, best );

        return out;
    }

    bool still_vip(
        const std::size_t                      vip,
        const emulation::call_result_t&        result,
        const std::span< const handler_run_t > runs,
        const emulation::c_program&            image ) {
        constexpr std::size_t k_sample{ 512 };

        if ( without_vm( runs ) )
            return false;

        const auto handlers{ handlers_of( runs ) };
        const auto step{ std::max< std::size_t >( 1, runs.size( ) / k_sample ) };
        c_tally    tally{ };

        for ( std::size_t i{ }; i < handlers.size( ); i += step )
            tally.add( result, handlers[ i ], image );

        return winner_of( tally ) == vip;
    }

} // namespace devmp::devirt::vmprotect
