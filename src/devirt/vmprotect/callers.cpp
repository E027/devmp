#include "callers.hpp"

#include <algorithm>
#include <set>

#include "arch/calling_convention.hpp"
#include "arch/x64/branches.hpp"
#include "arch/x64/encoder.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;
        using arch::x64::e_vector_op;
        using arch::x64::k_branch_size;

        constexpr auto k_second{ arch::c_register_set::gpr( arch::k_win64.second_result( ) ) };

        /// @brief what an instruction does with a register
        enum class e_use : std::uint8_t {
            none,
            read,
            written, ///< without being read
            unclear,
        };

        [[nodiscard]] e_use use_of( const arch::x64::instruction_t& i, const arch::c_register_set reg ) {
            const auto is_written{ i.m_writes.m_registers.meets( reg ) };

            if ( i.m_mnemonic == e_mnemonic::nop )
                return e_use::none;

            if ( is_fixed( i ) )
                return is_written ? e_use::written : e_use::none;

            // a push may only be there to move rsp
            if ( i.m_reads.meets( reg ) )
                return i.m_mnemonic == e_mnemonic::push && i.m_operands[ 0 ].m_kind == e_operand_kind::reg
                         ? e_use::unclear
                         : e_use::read;

            if ( !i.is_known( ) )
                return e_use::unclear;

            return is_written ? e_use::written : e_use::none;
        }

        /// @brief a walk through code that visits every place once. a compiler uses a result soon, so it ends early
        template < typename Place >
        class c_walk {
        public:
            explicit c_walk( const Place& first ) : m_to_do{ first } {}

            [[nodiscard]] std::optional< Place > next( ) {
                constexpr std::size_t k_max_places{ 256 };

                while ( !m_to_do.empty( ) && m_seen.size( ) < k_max_places ) {
                    const auto at{ m_to_do.back( ) };

                    m_to_do.pop_back( );

                    if ( m_seen.insert( at ).second )
                        return at;
                }

                return std::nullopt;
            }

            void add( const Place& at ) { m_to_do.push_back( at ); }

        private:
            std::vector< Place > m_to_do{ };
            std::set< Place >    m_seen{ };
        };

    } // namespace

    c_callers::c_callers( const emulation::c_program& image )
        : m_image{ image },
          m_known{ image.facts( ).get< known_t >( [ &image ] { return look( image ); } ) } {}

    c_callers::known_t c_callers::look( const emulation::c_program& image ) {
        known_t out{ };

        for ( const auto& s : image.sections( ) )
            if ( is_program_code( s ) )
                for ( const auto branch : arch::x64::direct_branches( image.bytes_of( s ), s.m_rva ) )
                    if ( branch.m_target && image.section_at( *branch.m_target ) != nullptr )
                        out.m_branches.push_back( { *branch.m_target, branch.m_at, branch.m_call } );

        std::ranges::sort( out.m_branches );

        out.m_gives_seconds = c_callers{ image, std::make_shared< const known_t >( out ) }.enough_read_seconds( );

        return out;
    }

    std::vector< binary::c_rva > c_callers::branches_to( const bool calls, const binary::c_rva rva ) const {
        std::vector< binary::c_rva > out{ };

        for ( const auto& b : std::ranges::equal_range( m_known->m_branches, rva, { }, &branch_t::m_target ) )
            if ( b.m_call == calls )
                out.push_back( b.m_at );

        return out;
    }

    bool c_callers::enough_read_seconds( ) const {
        // a sample is enough, there may be a hundred thousand functions
        constexpr std::size_t k_max_functions{ 1500 };
        constexpr std::size_t k_max_calls{ 6 }; ///< of one function

        // of 108 programs the ones in Rust had 3.5 to 8.7 % of such functions, the others at most 2.2 %
        constexpr std::size_t k_one_in{ 33 };
        constexpr std::size_t k_min_functions{ 5 };

        std::vector< binary::c_rva > functions{ };

        for ( const auto& b : m_known->m_branches )
            if ( b.m_call
                 && ( functions.empty( ) || functions.back( ) != b.m_target )
                 && m_image.function_begin( b.m_target ) == b.m_target )
                functions.push_back( b.m_target );

        const auto  step{ functions.size( ) / k_max_functions + 1 };
        std::size_t looked{ };
        std::size_t with_second{ };

        for ( std::size_t f{ }; f < functions.size( ); f += step ) {
            auto calls{ branches_to( true, functions[ f ] ) };

            calls.resize( std::min( calls.size( ), k_max_calls ) );

            const auto reading{ std::ranges::count_if( calls, [ this ]( const binary::c_rva at ) {
                return reads( at + k_branch_size, k_second );
            } ) };

            ++looked;

            if ( 2 * static_cast< std::size_t >( reading ) > calls.size( ) )
                ++with_second;
        }

        return with_second >= k_min_functions && with_second * k_one_in >= looked;
    }

    e_result c_callers::taken_at( const binary::c_rva rva ) const {
        c_walk< place_t > walk{ { rva, true } };
        auto              out{ e_result::unknown };

        while ( const auto at{ walk.next( ) } ) {
            const auto i{ program_instruction_at( m_image, at->m_rva ) };

            if ( !i )
                continue;

            const auto floating{ use_of( *i, arch::c_register_set::xmm( 0 ) ) };
            const auto integer{ use_of( *i, arch::c_register_set::gpr( arch::k_win64.result( ) ) ) };

            if ( floating == e_use::read && at->m_xmm0 )
                return e_result::floating_point;

            if ( integer == e_use::read )
                out = e_result::integer;

            if ( integer != e_use::none )
                continue;

            for ( const auto next : after( *i, at->m_rva ) )
                walk.add( { next, at->m_xmm0 && floating == e_use::none } );
        }

        return out;
    }

    bool c_callers::reads( const binary::c_rva rva, const arch::c_register_set reg ) const {
        c_walk walk{ rva };

        while ( const auto at{ walk.next( ) } ) {
            const auto i{ program_instruction_at( m_image, *at ) };

            if ( !i )
                continue;

            const auto use{ use_of( *i, reg ) };

            if ( use == e_use::read )
                return true;
            if ( use != e_use::none )
                continue;

            // nobody has put an argument there, so the callee gets what the call before has left
            if ( i->m_flow == e_control_flow::call ) {
                if ( const auto to{ target_of( *i, *at + i->m_length ) }; to && takes( *to, reg ) )
                    return true;

                continue;
            }

            for ( const auto next : after( *i, *at ) )
                walk.add( next );
        }

        return false;
    }

    bool c_callers::takes( const binary::c_rva rva, const arch::c_register_set reg ) const {
        c_walk walk{ rva };

        while ( const auto at{ walk.next( ) } ) {
            const auto i{ program_instruction_at( m_image, *at ) };

            if ( !i )
                continue;

            const auto is_store{ ( i->m_mnemonic == e_mnemonic::mov || i->m_vector != e_vector_op::none )
                                 && i->m_operands[ 0 ].m_kind == e_operand_kind::memory
                                 && i->m_operands[ 1 ].m_kind == e_operand_kind::reg };
            const auto use{ use_of( *i, reg ) };

            if ( use == e_use::read && !is_store )
                return true;

            if ( use == e_use::none )
                for ( const auto next : after( *i, *at ) )
                    walk.add( next );
        }

        return false;
    }

    std::vector< binary::c_rva > c_callers::after( const arch::x64::instruction_t& i, const binary::c_rva at ) const {
        const auto                   next{ at + i.m_length };
        std::vector< binary::c_rva > out{ };

        if ( i.m_flow == e_control_flow::none || i.m_flow == e_control_flow::conditional_branch )
            out.push_back( next );

        if ( i.m_flow == e_control_flow::unconditional_branch || i.m_flow == e_control_flow::conditional_branch )
            if ( const auto to{ target_of( i, next ) }; to && !is_between_pieces( m_image, at, *to ) )
                out.push_back( *to );

        return out;
    }

    e_result c_callers::result_taken( const binary::c_rva rva ) const {
        auto calls{ branches_to( true, rva ) };

        // a call of something that is only a jump to it is a call of it
        for ( const auto jump : branches_to( false, rva ) )
            calls.append_range( branches_to( true, jump ) );

        auto out{ e_result::unknown };

        for ( const auto at : calls ) {
            const auto taken{ taken_at( at + k_branch_size ) };

            if ( taken == e_result::floating_point )
                return taken;

            if ( taken == e_result::integer )
                out = taken;
        }

        return out;
    }

    std::vector< binary::c_rva > c_callers::places_behind( const binary::c_rva rva ) const {
        c_walk                       walk{ rva };
        std::vector< binary::c_rva > out{ };

        while ( const auto function{ walk.next( ) } ) {
            for ( const auto call : branches_to( true, *function ) )
                out.push_back( call + k_branch_size );

            // a function that ends in a jump to this one returns what this one does
            for ( const auto jump : branches_to( false, *function ) )
                walk.add( m_image.function_begin( jump ).value_or( jump ) );
        }

        return out;
    }

    bool c_callers::is_read_behind( const binary::c_rva rva, const arch::c_register_set reg ) const {
        return std::ranges::any_of( places_behind( rva ), [ & ]( const binary::c_rva place ) {
            return reads( place, reg );
        } );
    }

    std::optional< std::size_t > c_callers::other_xmm_result(
        const binary::c_rva rva, const arch::c_register_set kept ) const {
        constexpr std::size_t k_most{ 4 }; ///< registers with a result

        for ( std::size_t r{ 1 }; r < k_most; ++r )
            if ( !kept.has_xmm( r ) && is_read_behind( rva, arch::c_register_set::xmm( r ) ) )
                return r;

        return std::nullopt;
    }

} // namespace devmp::devirt::vmprotect
