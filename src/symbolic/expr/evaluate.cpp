#include <algorithm>
#include <limits>
#include <ranges>
#include <utility>
#include <vector>

#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/statistics.hpp"

namespace devmp::symbolic {

    namespace {

        /// @brief @p v, a signed number of @p width bytes
        [[nodiscard]] constexpr std::int64_t sign_extended( const std::uint64_t v, const std::uint8_t width ) noexcept {
            const auto unused{ 64U - width * 8U };
            return static_cast< std::int64_t >( v << unused ) >> unused;
        }

        /// @brief none where the processor raises #DE: a zero divisor, and the least number divided by -1, for which
        ///        the quotient has no room. at 64 bits that one is undefined in c++ too
        [[nodiscard]] std::optional< std::uint64_t > divide(
            const e_kind kind, const std::uint64_t a, const std::uint64_t b, const std::uint8_t width ) noexcept {
            const auto mask{ width_mask( width ) };

            if ( ( b & mask ) == 0 )
                return std::nullopt;
            if ( kind == e_kind::udiv )
                return ( a & mask ) / ( b & mask );
            if ( kind == e_kind::umod )
                return ( a & mask ) % ( b & mask );

            const auto x{ sign_extended( a, width ) };
            const auto y{ sign_extended( b, width ) };

            if ( y == -1 && x == std::numeric_limits< std::int64_t >::min( ) >> ( 64U - width * 8U ) )
                return std::nullopt;

            return static_cast< std::uint64_t >( kind == e_kind::sdiv ? x / y : x % y );
        }

    } // namespace

    bool holds( const e_kind kind, const std::uint64_t a, const std::uint64_t b, const std::uint8_t width ) noexcept {
        const auto signed_a{ sign_extended( a, width ) };
        const auto signed_b{ sign_extended( b, width ) };

        switch ( kind ) {
            case e_kind::cmp_eq:  return a == b;
            case e_kind::cmp_ne:  return a != b;
            case e_kind::cmp_slt: return signed_a < signed_b;
            case e_kind::cmp_sle: return signed_a <= signed_b;
            case e_kind::cmp_sgt: return signed_a > signed_b;
            case e_kind::cmp_sge: return signed_a >= signed_b;
            case e_kind::cmp_ult: return a < b;
            case e_kind::cmp_ule: return a <= b;
            case e_kind::cmp_ugt: return a > b;
            case e_kind::cmp_uge: return a >= b;
            default:              return false;
        }
    }

    std::optional< std::uint64_t > operate(
        const e_kind                         kind,
        const std::uint8_t                   width,
        const std::optional< std::uint64_t > a,
        const std::optional< std::uint64_t > b ) noexcept {
        if ( !a || !b )
            return std::nullopt;
        if ( is_comparison( kind ) )
            return std::uint64_t{ holds( kind, *a, *b, width ) };

        const auto mask{ width_mask( width ) };

        if ( is_bitwise( kind ) )
            return apply_bitwise( kind, *a, *b ) & mask;

        const auto count{ *b & shift_count_mask( width ) };

        switch ( kind ) {
            case e_kind::add: return ( *a + *b ) & mask;
            case e_kind::sub: return ( *a - *b ) & mask;
            case e_kind::mul: return ( *a * *b ) & mask;
            case e_kind::shl: return ( *a << count ) & mask;
            case e_kind::shr: return ( *a & mask ) >> count;
            case e_kind::udiv:
            case e_kind::umod:
            case e_kind::sdiv:
            case e_kind::smod:
                return divide( kind, *a, *b, width ).transform( [ mask ]( const auto v ) { return v & mask; } );
            default: return std::nullopt;
        }
    }

    std::uint32_t select_chain_t::arm( const std::uint64_t key ) const {
        const auto at{ std::ranges::lower_bound( m_arms, key, { }, &decltype( m_arms )::value_type::first ) };
        return at != m_arms.end( ) && at->first == key ? at->second : m_default;
    }

    const select_chain_t* c_arena::select_chain( const id_t id ) const {
        constexpr std::size_t k_min_arms{ 8 }; // fewer are compared one after another just as fast

        if ( m_nodes[ id ].m_kind != e_kind::select )
            return nullptr;

        const auto [ known, is_new ]{ m_select_chains.try_emplace( id ) };
        auto& out{ known->second };

        if ( !is_new )
            return out ? &*out : nullptr;

        select_chain_t chain{ .m_default = id };

        for ( ;; ) {
            const auto& n{ m_nodes[ chain.m_default ] };
            const auto& test{ m_nodes[ n.m_a ] };

            if ( n.m_kind != e_kind::select || test.m_kind != e_kind::cmp_eq )
                break;

            const auto left{ constant_of( test.m_a ) };
            const auto number{ left ? left : constant_of( test.m_b ) };
            const auto key{ left ? test.m_b : test.m_a };

            if ( !number || ( chain.m_key != k_none && chain.m_key != key ) )
                break;

            chain.m_key     = key;
            chain.m_default = n.m_c;
            chain.m_arms.emplace_back( *number, n.m_b );
        }

        // where a number is there twice the outer arm counts, it comes first
        const auto by_number{ &std::pair< std::uint64_t, std::uint32_t >::first };

        std::ranges::stable_sort( chain.m_arms, { }, by_number );

        const auto repeated{ std::ranges::unique( chain.m_arms, { }, by_number ) };

        chain.m_arms.erase( repeated.begin( ), repeated.end( ) );

        if ( chain.m_arms.size( ) < k_min_arms )
            return nullptr;

        out = std::move( chain );
        return &*out;
    }

    template < class ValueOf >
    std::optional< std::uint64_t > c_arena::evaluate_node(
        const id_t id, const bindings_t& values, const ValueOf& value_of ) const {
        ++g_statistics.m_eval_nodes;

        const auto& n{ m_nodes[ id ] };
        const auto  cut{ [ mask = width_mask( n.m_width ) ]( const std::uint64_t v ) { return v & mask; } };

        switch ( n.m_kind ) {
            case e_kind::constant: return cut( n.m_value );
            case e_kind::unknown:  return std::nullopt;
            case e_kind::symbol:   {
                const auto known{ values.find( n.m_symbol ) };
                return known != values.end( ) ? std::optional{ cut( known->second ) } : std::nullopt;
            }
            case e_kind::load: {
                const auto address{ value_of( n.m_a ) };
                return address ? read_constant( *address, n.m_width ).transform( cut ) : std::nullopt;
            }
            case e_kind::extract: return value_of( n.m_a ).transform( cut );
            case e_kind::select:  {
                const auto condition{ value_of( n.m_a ) };
                return condition ? value_of( *condition != 0 ? n.m_b : n.m_c ) : std::nullopt;
            }
            default: return operate( n.m_kind, n.m_width, value_of( n.m_a ), value_of( n.m_b ) );
        }
    }

    std::optional< std::uint64_t > c_arena::evaluate( const id_t id, const bindings_t& values ) const {
        ++g_statistics.m_eval_calls;

        // most of what is asked step by step, rsp, addresses, shift counts, is a constant and needs no memo
        if ( const auto c{ constant_of( id ) } )
            return c;

        eval_memo_t memo{ };

        return evaluate_memo( id, values, memo );
    }

    std::optional< std::uint64_t > c_arena::evaluate(
        const id_t id, const bindings_t& values, eval_memo_t& memo ) const {
        ++g_statistics.m_eval_calls;

        return evaluate_memo( id, values, memo );
    }

    std::optional< std::uint64_t > c_arena::evaluate_memo(
        const id_t id, const bindings_t& values, eval_memo_t& memo ) const {
        // not post_order: of a select only the arm it takes is evaluated. the other one may be large, or have no value
        enum class e_stage : std::uint8_t {
            enter,
            choose, ///< what a select chooses by is evaluated
            finish, ///< everything the node needs is
        };

        struct step_t {
            id_t                  m_node{ };
            e_stage               m_stage{ e_stage::enter };
            const select_chain_t* m_chain{ };
            id_t                  m_arm{ k_none }; ///< of a chain, the one taken
        };

        if ( id == k_none )
            return std::nullopt;

        if ( const auto known{ memo.find( id ) }; known != memo.end( ) ) {
            ++g_statistics.m_eval_memo_hits;
            return known->second;
        }

        std::vector< step_t > left{ };

        left.reserve( 64 );
        left.push_back( { .m_node = id } );

        const auto value_of{ [ &memo ]( const id_t x ) { return x != k_none ? memo.at( x ) : std::nullopt; } };
        const auto need{ [ & ]( const id_t x ) {
            if ( x != k_none && !memo.contains( x ) )
                left.push_back( { .m_node = x } );
        } };

        while ( !left.empty( ) ) {
            auto&       step{ left.back( ) };
            const auto  x{ step.m_node };
            const auto& n{ m_nodes[ x ] };

            if ( step.m_stage == e_stage::enter ) {
                if ( memo.contains( x ) ) {
                    ++g_statistics.m_eval_memo_hits;

                    left.pop_back( );
                }
                else if ( n.m_kind == e_kind::select ) {
                    step.m_stage = e_stage::choose;
                    step.m_chain = select_chain( x );

                    need( step.m_chain != nullptr ? step.m_chain->m_key : n.m_a );
                }
                else {
                    step.m_stage = e_stage::finish;

                    // the first one on top, to be evaluated first
                    for ( const auto o : operands( n ) | std::views::reverse )
                        need( o );
                }
            }
            else if ( step.m_stage == e_stage::choose ) {
                step.m_stage = e_stage::finish;

                if ( const auto by{ value_of( step.m_chain != nullptr ? step.m_chain->m_key : n.m_a ) } ) {
                    if ( step.m_chain != nullptr )
                        step.m_arm = step.m_chain->arm( *by );
                    else
                        step.m_arm = *by != 0 ? n.m_b : n.m_c;

                    need( step.m_arm );
                }
            }
            else {
                const auto value{ step.m_chain != nullptr ? value_of( step.m_arm )
                                                          : evaluate_node( x, values, value_of ) };

                left.pop_back( );
                memo.emplace( x, value );
            }
        }

        return memo.at( id );
    }

} // namespace devmp::symbolic
