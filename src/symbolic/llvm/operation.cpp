#include "operation.hpp"

#include <algorithm>
#include <array>
#include <utility>

namespace devmp::symbolic::llvm {

    namespace lib = ::llvm;

    namespace {

        using comparison_t = std::pair< e_kind, lib::CmpInst::Predicate >;

        constexpr std::array< comparison_t, 10 > k_comparisons{ {
            { e_kind::cmp_eq, lib::CmpInst::ICMP_EQ },
            { e_kind::cmp_ne, lib::CmpInst::ICMP_NE },
            { e_kind::cmp_slt, lib::CmpInst::ICMP_SLT },
            { e_kind::cmp_sle, lib::CmpInst::ICMP_SLE },
            { e_kind::cmp_sgt, lib::CmpInst::ICMP_SGT },
            { e_kind::cmp_sge, lib::CmpInst::ICMP_SGE },
            { e_kind::cmp_ult, lib::CmpInst::ICMP_ULT },
            { e_kind::cmp_ule, lib::CmpInst::ICMP_ULE },
            { e_kind::cmp_ugt, lib::CmpInst::ICMP_UGT },
            { e_kind::cmp_uge, lib::CmpInst::ICMP_UGE },
        } };

        [[nodiscard]] lib::Value* shifted(
            lib::IRBuilderBase&               b,
            const lib::Instruction::BinaryOps op,
            lib::Value* const                 value,
            lib::Value* const                 count,
            const std::uint8_t                width ) {
            const auto mask{ shift_count_mask( width ) };

            // for llvm a count that reaches the width gives poison. in a type as wide as the mask allows none does
            auto* const wide{ b.getIntNTy( static_cast< unsigned >( mask + 1 ) ) };
            auto* const by{ b.CreateAnd( b.CreateZExt( count, wide ), mask ) };

            return b.CreateTrunc( b.CreateBinOp( op, b.CreateZExt( value, wide ), by ), value->getType( ) );
        }

    } // namespace

    lib::Value* operation( lib::IRBuilderBase& b, const c_arena& arena, const node_t& n, const operand_t& operand ) {
        const auto bits{ 8U * n.m_width };

        if ( n.m_kind == e_kind::extract )
            return operand( n.m_a, bits );

        if ( n.m_kind == e_kind::select ) {
            auto* const is_taken{ b.CreateIsNotNull( operand( n.m_a, 8U * arena.at( n.m_a ).m_width ) ) };

            return b.CreateSelect( is_taken, operand( n.m_b, bits ), operand( n.m_c, bits ) );
        }

        auto* const x{ operand( n.m_a, bits ) };
        auto* const y{ operand( n.m_b, bits ) };

        switch ( n.m_kind ) {
            case e_kind::add:     return b.CreateAdd( x, y );
            case e_kind::sub:     return b.CreateSub( x, y );
            case e_kind::mul:     return b.CreateMul( x, y );
            case e_kind::bit_and: return b.CreateAnd( x, y );
            case e_kind::bit_or:  return b.CreateOr( x, y );
            case e_kind::bit_xor: return b.CreateXor( x, y );
            case e_kind::nand:    return b.CreateNot( b.CreateAnd( x, y ) );
            case e_kind::nor:     return b.CreateNot( b.CreateOr( x, y ) );
            case e_kind::shl:     return shifted( b, lib::Instruction::Shl, x, y, n.m_width );
            case e_kind::shr:     return shifted( b, lib::Instruction::LShr, x, y, n.m_width );
            default:              break;
        }

        const auto comparison{ std::ranges::find( k_comparisons, n.m_kind, &comparison_t::first ) };

        return b.CreateZExt( b.CreateICmp( comparison->second, x, y ), x->getType( ) );
    }

    std::optional< e_kind > comparison_of( const lib::CmpInst::Predicate predicate ) {
        const auto found{ std::ranges::find( k_comparisons, predicate, &comparison_t::second ) };

        return found != k_comparisons.end( ) ? std::optional{ found->first } : std::nullopt;
    }

} // namespace devmp::symbolic::llvm
