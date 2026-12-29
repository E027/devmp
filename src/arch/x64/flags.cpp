#include "flags.hpp"

namespace devmp::arch::x64 {

    using symbolic::c_value;

    c_value carry_flag( symbolic::c_arena& a, const flags_t& f ) {
        return c_value{ a, f.m_cf }.as( 1 );
    }

    c_value overflow_flag( symbolic::c_arena& a, const flags_t& f ) {
        return c_value{ a, f.m_of }.as( 1 );
    }

    c_value zero_flag( symbolic::c_arena& a, const flags_t& f ) {
        return f.m_zf != symbolic::k_none ? c_value{ a, f.m_zf }.as( 1 ) : c_value{ a, f.m_res }.equals( 0 );
    }

    c_value sign_flag( symbolic::c_arena& a, const flags_t& f ) {
        return f.m_sf != symbolic::k_none ? c_value{ a, f.m_sf }.as( 1 ) : c_value{ a, f.m_res }.sign( );
    }

    c_value parity_flag( symbolic::c_arena& a, const flags_t& f ) {
        return f.m_pf != symbolic::k_none ? c_value{ a, f.m_pf }.as( 1 ) : parity_of( { a, f.m_res } );
    }

    c_value adjust_flag( symbolic::c_arena& a, const flags_t& f ) {
        if ( f.m_af != symbolic::k_none )
            return c_value{ a, f.m_af }.as( 1 );

        if ( f.m_res == symbolic::k_none || f.m_left == symbolic::k_none || f.m_right == symbolic::k_none )
            return c_value::unknown( a, 1 );

        const auto low{ [ & ]( const symbolic::id_t x ) { return c_value{ a, x }.as( 1 ); } };

        return ( low( f.m_left ) ^ low( f.m_right ) ^ low( f.m_res ) ).bit( 4 );
    }

    c_value flags_word( symbolic::c_arena& a, const flags_t& f, const std::uint64_t others ) {
        auto       word{ c_value::number( a, others, 8 ) };
        const auto put{ [ & ]( const c_value flag, const int bit ) { word |= flag.as( 8 ) << bit; } };

        put( carry_flag( a, f ), k_cf_bit );
        put( parity_flag( a, f ), k_pf_bit );
        put( adjust_flag( a, f ), k_af_bit );
        put( zero_flag( a, f ), k_zf_bit );
        put( sign_flag( a, f ), k_sf_bit );
        put( overflow_flag( a, f ), k_of_bit );

        return word;
    }

    flags_t flags_in( const c_value word ) {
        const auto bit{ [ & ]( const int n ) { return word.bit( n ).as( 1 ).id( ); } };

        return { .m_known = true,
                 .m_cf    = bit( k_cf_bit ),
                 .m_of    = bit( k_of_bit ),
                 .m_zf    = bit( k_zf_bit ),
                 .m_sf    = bit( k_sf_bit ),
                 .m_pf    = bit( k_pf_bit ),
                 .m_width = 8,
                 .m_af    = bit( k_af_bit ) };
    }

    std::optional< c_value > condition( symbolic::c_arena& a, const flags_t& f, const e_condition cond ) {
        if ( !f.m_known )
            return std::nullopt;

        const auto lnot{ []( const c_value x ) { return x ^ 1; } };
        const auto cf{ carry_flag( a, f ) };
        const auto of{ overflow_flag( a, f ) };

        switch ( cond ) {
            case e_condition::equal:            return zero_flag( a, f );
            case e_condition::not_equal:        return lnot( zero_flag( a, f ) );
            case e_condition::below:            return cf;
            case e_condition::above_or_equal:   return lnot( cf );
            case e_condition::below_or_equal:   return cf | zero_flag( a, f );
            case e_condition::above:            return lnot( cf | zero_flag( a, f ) );
            case e_condition::sign:             return sign_flag( a, f );
            case e_condition::no_sign:          return lnot( sign_flag( a, f ) );
            case e_condition::overflow:         return of;
            case e_condition::no_overflow:      return lnot( of );
            case e_condition::parity:           return parity_flag( a, f );
            case e_condition::no_parity:        return lnot( parity_flag( a, f ) );
            case e_condition::less:             return sign_flag( a, f ) ^ of;
            case e_condition::greater_or_equal: return lnot( sign_flag( a, f ) ^ of );
            case e_condition::less_or_equal:    return zero_flag( a, f ) | ( sign_flag( a, f ) ^ of );
            case e_condition::greater:          return lnot( zero_flag( a, f ) | ( sign_flag( a, f ) ^ of ) );
            default:                            return std::nullopt;
        }
    }

    flags_t flags_of( const c_value res, const c_value cf, const c_value of ) {
        return { .m_known = true,
                 .m_res   = res.id( ),
                 .m_cf    = cf.id( ),
                 .m_of    = of.id( ),
                 .m_width = res.width( ),
                 .m_af    = c_value::number( res.arena( ), 0, 1 ).id( ) };
    }

    flags_t flags_sum( const c_value a, const c_value b, const c_value res, const c_value cf, const c_value of ) {
        auto f{ flags_of( res, cf, of ) };

        f.m_af    = symbolic::k_none;
        f.m_left  = a.id( );
        f.m_right = b.id( );

        return f;
    }

    flags_t flags_logic( const c_value res ) {
        const auto zero{ c_value::number( res.arena( ), 0, 1 ) };

        return flags_of( res, zero, zero );
    }

    flags_t flags_add( const c_value a, const c_value b, const c_value res, const std::optional< c_value > cin ) {
        auto cf{ res.below( a ) };

        if ( cin ) // a + b + 1 is a again if b is all ones, a carry without res < a
            cf |= cin->as( 1 ) & res.equals( a );

        return flags_sum( a, b, res, cf, ( a.sign( ) ^ res.sign( ) ) & ( b.sign( ) ^ res.sign( ) ) );
    }

    flags_t flags_sub( const c_value a, const c_value b, const c_value res, const std::optional< c_value > cin ) {
        auto cf{ a.below( b ) };

        if ( cin ) // a - b - 1 borrows for a == b too
            cf |= cin->as( 1 ) & a.equals( b );

        return flags_sum( a, b, res, cf, ( a.sign( ) ^ b.sign( ) ) & ( a.sign( ) ^ res.sign( ) ) );
    }

    flags_t flags_mul( const wide_t& p, const bool is_signed ) {
        const auto plain{ is_signed ? -p.m_lo.bit( p.m_lo.width( ) * 8 - 1 ) : p.m_lo.same_width( 0 ) };
        const auto cf{ p.m_hi.differs( plain ) };

        return flags_of( p.m_lo, cf, cf );
    }

    flags_t flags_if( const c_value happens, const flags_t& after, const flags_t& before ) {
        if ( const auto known{ happens.constant( ) } )
            return *known != 0 ? after : before;

        auto&      arena{ happens.arena( ) };
        const auto either{ [ & ]( const auto& flag ) {
            return happens
                .choose( flag( arena, after ), before.m_known ? flag( arena, before ) : c_value::unknown( arena, 1 ) )
                .id( );
        } };

        return { .m_known = true,
                 .m_res   = symbolic::k_none,
                 .m_cf    = either( carry_flag ),
                 .m_of    = either( overflow_flag ),
                 .m_zf    = either( zero_flag ),
                 .m_sf    = either( sign_flag ),
                 .m_pf    = either( parity_flag ),
                 .m_width = after.m_width,
                 .m_af    = either( adjust_flag ) };
    }

    c_value carry_or_unknown( symbolic::c_arena& a, const flags_t& f ) {
        return f.m_known ? c_value{ a, f.m_cf } : c_value::unknown( a, 1 );
    }

} // namespace devmp::arch::x64
