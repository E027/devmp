#include "expressions.hpp"

#include <bit>
#include <cstddef>
#include <cstdint>
#include <format>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/DerivedTypes.h>
#include <llvm/IR/Function.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/InstrTypes.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Intrinsics.h>
#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <ranges>
#include <unordered_map>

#include "operation.hpp"
#include "pipeline.hpp"
#include "symbolic/expr/value.hpp"
#include "symbolic/expr/walk.hpp"

namespace devmp::symbolic::llvm {

    namespace lib = ::llvm;

    namespace {

        [[nodiscard]] std::string name_of( const std::size_t function ) {
            return std::format( "f{}", function );
        }

        /// @brief what is computed outside of the function for @p root and given to it: symbols, and whatever may have
        ///        no value, since an instruction always gives one
        /// @note a chain of selects is given too. it is the read of a buffer, one lookup for the arena and hundreds of
        ///       comparisons for llvm
        [[nodiscard]] std::vector< id_t > parameters_of( const c_arena& arena, const id_t root ) {
            std::vector< id_t > out{ };
            c_walk              walk{ root };

            while ( const auto x{ walk.next( ) } ) {
                const auto& n{ arena.at( *x ) };

                if ( n.m_kind == e_kind::constant )
                    continue;

                if ( is_leaf( n.m_kind )
                     || n.m_kind == e_kind::load
                     || is_division( n.m_kind )
                     || arena.select_chain( *x ) != nullptr )
                    out.push_back( *x );
                else
                    walk.add_range( operands( n ) );
            }

            return out;
        }

        /// @brief adds the function @p name to @p module, which computes @p root from @p parameters
        void write_function(
            const c_arena&             arena,
            lib::Module&               module,
            const std::string&         name,
            const id_t                 root,
            const std::vector< id_t >& parameters ) {
            lib::IRBuilder<> b{ module.getContext( ) };
            const auto       type_of{
                [ & ]( const id_t x ) -> lib::Type* { return b.getIntNTy( 8U * arena.at( x ).m_width ); } };

            const auto types{ parameters | std::views::transform( type_of ) | std::ranges::to< std::vector >( ) };

            auto* const f{ lib::Function::Create(
                lib::FunctionType::get( type_of( root ), types, false ), lib::Function::ExternalLinkage, name,
                module ) };

            b.SetInsertPoint( lib::BasicBlock::Create( b.getContext( ), "entry", f ) );

            std::unordered_map< id_t, lib::Value* > values{ };

            for ( auto&& [ x, argument ] : std::views::zip( parameters, f->args( ) ) )
                values.emplace( x, &argument );

            const auto operand{ [ & ]( const id_t x, const unsigned bits ) -> lib::Value* {
                if ( const auto number{ arena.constant_of( x ) } )
                    return b.getIntN( bits, *number & low_bits( bits ) );

                return b.CreateZExtOrTrunc( values.at( x ), b.getIntNTy( bits ) );
            } };

            post_order(
                root, [ & ]( const id_t x ) { return values.contains( x ) || arena.constant_of( x ); },
                [ & ]( const id_t x ) { return operands( arena.at( x ) ) | std::views::reverse; },
                [ & ]( const id_t x ) { values.emplace( x, operation( b, arena, arena.at( x ), operand ) ); } );

            b.CreateRet( operand( root, 8U * arena.at( root ).m_width ) );
        }

        /// @brief a value of llvm in the arena. one of a single bit is a whole byte there, 0 or 1
        struct integer_t {
            c_value  m_value;
            unsigned m_bits{ };
        };

        /// @brief the width of @p type. none if the arena has no such values
        [[nodiscard]] std::optional< unsigned > bits_of( const lib::Type* const type ) {
            const auto bits{ type->isIntegerTy( ) ? type->getIntegerBitWidth( ) : 0U };

            return bits == 1 || ( bits % 8 == 0 && bits != 0 && bits <= 64 ) ? std::optional{ bits } : std::nullopt;
        }

        [[nodiscard]] constexpr std::uint8_t bytes_of( const unsigned bits ) noexcept {
            return static_cast< std::uint8_t >( bits == 1 ? 1 : bits / 8 );
        }

        /// @brief the operation of an instruction that takes two values of the same width. in a single bit a sum or a
        ///        difference is an exclusive or, and a product is an and
        [[nodiscard]] std::optional< e_kind > kind_of( const unsigned opcode, const bool is_bit ) {
            switch ( opcode ) {
                case lib::Instruction::Add:  return is_bit ? e_kind::bit_xor : e_kind::add;
                case lib::Instruction::Sub:  return is_bit ? e_kind::bit_xor : e_kind::sub;
                case lib::Instruction::Mul:  return is_bit ? e_kind::bit_and : e_kind::mul;
                case lib::Instruction::And:  return e_kind::bit_and;
                case lib::Instruction::Or:   return e_kind::bit_or;
                case lib::Instruction::Xor:  return e_kind::bit_xor;
                case lib::Instruction::Shl:  return is_bit ? std::nullopt : std::optional{ e_kind::shl };
                case lib::Instruction::LShr: return is_bit ? std::nullopt : std::optional{ e_kind::shr };
                default:                     return std::nullopt;
            }
        }

        /// @brief @p kind for two single bits. a signed one is 0 or -1, so there the greater one is less
        [[nodiscard]] e_kind of_bits( const e_kind kind ) {
            switch ( kind ) {
                case e_kind::cmp_slt: return e_kind::cmp_ugt;
                case e_kind::cmp_sle: return e_kind::cmp_uge;
                case e_kind::cmp_sgt: return e_kind::cmp_ult;
                case e_kind::cmp_sge: return e_kind::cmp_ule;
                default:              return kind;
            }
        }

        /// @brief @p x with its bit @p sign, the top one it has, in all bits above too
        [[nodiscard]] c_value sign_extended( const c_value x, const c_value sign ) {
            return ( x ^ sign ) - sign;
        }

        [[nodiscard]] std::optional< c_value > instruction(
            const lib::Instruction& i, const unsigned bits, const std::span< const integer_t > args ) {
            const auto& [ x, from ]{ args.front( ) };
            const auto bytes{ bytes_of( bits ) };

            switch ( i.getOpcode( ) ) {
                case lib::Instruction::Freeze: return x;
                case lib::Instruction::ZExt:   return x.as( bytes );
                case lib::Instruction::Trunc:  return bits == 1 ? ( x & 1 ).as( 1 ) : x.as( bytes );
                case lib::Instruction::SExt:   {
                    if ( from == 1 )
                        return -x.as( bytes );

                    const auto sign{ c_value::number( x.arena( ), std::uint64_t{ 1 } << ( from - 1 ), bytes ) };

                    return sign_extended( x.as( bytes ), sign );
                }
                case lib::Instruction::AShr: {
                    if ( bits == 1 )
                        return std::nullopt;

                    const auto& count{ args[ 1 ].m_value };
                    const auto  sign{ x.same_width( std::uint64_t{ 1 } << ( bits - 1 ) ) >> count };

                    return sign_extended( x >> count, sign );
                }
                case lib::Instruction::Select: return x.choose( args[ 1 ].m_value, args[ 2 ].m_value );
                case lib::Instruction::ICmp:
                    return comparison_of( lib::cast< lib::ICmpInst >( i ).getPredicate( ) )
                        .transform( [ & ]( const e_kind kind ) {
                            return x.compare( from == 1 ? of_bits( kind ) : kind, args[ 1 ].m_value ).as( 1 );
                        } );
                default:
                    return kind_of( i.getOpcode( ), bits == 1 ).transform( [ & ]( const e_kind kind ) {
                        return x.apply( kind, args[ 1 ].m_value );
                    } );
            }
        }

        /// @brief @p high and @p low as one number, shifted. the upper half of it for a shift to the left, else the
        ///        lower
        [[nodiscard]] c_value funnel_shift(
            const bool is_left, const c_value high, const c_value low, const c_value by, const std::uint64_t bits ) {
            const auto count{ by & ( bits - 1 ) };
            const auto rest{ count.same_width( bits ) - count };
            const auto is_zero{ count.compare( e_kind::cmp_eq, 0 ) }; // the other half would be shifted by all its bits

            if ( is_left ) {
                const auto below{ low >> rest };
                return is_zero.choose( high, high << count | below );
            }

            const auto above{ high << rest };
            return is_zero.choose( low, low >> count | above );
        }

        [[nodiscard]] std::optional< c_value > intrinsic(
            const lib::Intrinsic::ID which, const unsigned bits, const std::span< const integer_t > args ) {
            if ( bits == 1 || args.size( ) < 2 )
                return std::nullopt;

            const auto& x{ args[ 0 ].m_value };
            const auto& y{ args[ 1 ].m_value };
            const auto  first_if{ [ & ]( const e_kind kind ) { return x.compare( kind, y ).choose( x, y ); } };

            switch ( which ) {
                case lib::Intrinsic::umin: return first_if( e_kind::cmp_ult );
                case lib::Intrinsic::umax: return first_if( e_kind::cmp_ugt );
                case lib::Intrinsic::smin: return first_if( e_kind::cmp_slt );
                case lib::Intrinsic::smax: return first_if( e_kind::cmp_sgt );
                case lib::Intrinsic::abs:  {
                    const auto negated{ -x };
                    return x.compare( e_kind::cmp_slt, 0 ).choose( negated, x );
                }
                case lib::Intrinsic::usub_sat: {
                    const auto difference{ x - y };
                    const auto zero{ x.same_width( 0 ) };
                    return x.compare( e_kind::cmp_ult, y ).choose( zero, difference );
                }
                case lib::Intrinsic::uadd_sat: {
                    const auto sum{ x + y };
                    const auto highest{ x.same_width( ~std::uint64_t{ } ) };
                    return sum.compare( e_kind::cmp_ult, x ).choose( highest, sum );
                }
                case lib::Intrinsic::fshl:
                case lib::Intrinsic::fshr:
                    // the count is taken modulo the width, which needs a division if that is no power of two
                    if ( !std::has_single_bit( bits ) )
                        return std::nullopt;

                    return funnel_shift( which == lib::Intrinsic::fshl, x, y, args[ 2 ].m_value, bits );
                default: return std::nullopt;
            }
        }

        /// @brief reads a function back into the arena
        class c_reader {
        public:
            explicit c_reader( c_arena& arena ) : m_arena{ arena } {}

            /// @brief what @p f returns for @p parameters, as @p width bytes. none if something in it has no form in
            ///        the arena, a branch for example
            [[nodiscard]] std::optional< id_t > result_of(
                const lib::Function& f, const std::span< const id_t > parameters, const std::uint8_t width ) {
                if ( f.arg_size( ) != parameters.size( ) || f.size( ) != 1 || !f.getReturnType( )->isIntegerTy( ) )
                    return std::nullopt;

                for ( auto&& [ argument, x ] : std::views::zip( f.args( ), parameters ) ) {
                    const auto bits{ bits_of( argument.getType( ) ) };

                    if ( !bits || *bits != 8U * m_arena.at( x ).m_width )
                        return std::nullopt;

                    m_values.emplace( &argument, integer_t{ { m_arena, x }, *bits } );
                }

                for ( const auto& i : f.getEntryBlock( ) ) {
                    if ( const auto* const end{ lib::dyn_cast< lib::ReturnInst >( &i ) } )
                        return value_of( *end->getReturnValue( ) ).transform( [ & ]( const integer_t& out ) {
                            return out.m_value.as( width ).id( );
                        } );

                    if ( lib::isa< lib::AssumeInst >( i ) )
                        continue;

                    const auto out{ computed( i ) };

                    if ( !out )
                        return std::nullopt;

                    m_values.emplace( &i, *out );
                }

                return std::nullopt;
            }

        private:
            /// @brief none for an undefined value or a constant expression
            [[nodiscard]] std::optional< integer_t > value_of( const lib::Value& v ) const {
                if ( const auto* const number{ lib::dyn_cast< lib::ConstantInt >( &v ) } )
                    return bits_of( v.getType( ) ).transform( [ & ]( const unsigned bits ) {
                        return integer_t{ c_value::number( m_arena, number->getZExtValue( ), bytes_of( bits ) ), bits };
                    } );

                const auto known{ m_values.find( &v ) };

                return known != m_values.end( ) ? std::optional{ known->second } : std::nullopt;
            }

            [[nodiscard]] std::optional< integer_t > computed( const lib::Instruction& i ) const {
                const auto bits{ bits_of( i.getType( ) ) };

                if ( !bits )
                    return std::nullopt;

                const auto* const call{ lib::dyn_cast< lib::IntrinsicInst >( &i ) };

                std::vector< integer_t > args{ };

                for ( const auto& use : call != nullptr ? call->args( ) : i.operands( ) ) {
                    const auto x{ value_of( *use ) };

                    if ( !x )
                        return std::nullopt;

                    args.push_back( *x );
                }

                const auto out{ call != nullptr ? intrinsic( call->getIntrinsicID( ), *bits, args )
                                                : instruction( i, *bits, args ) };

                return out.transform( [ & ]( const c_value v ) { return integer_t{ v, *bits }; } );
            }

            c_arena&                                           m_arena;
            std::unordered_map< const lib::Value*, integer_t > m_values{ };
        };

        [[nodiscard]] candidates_t read_functions(
            c_arena&                                     arena,
            const lib::Module&                           module,
            const std::span< const id_t >                roots,
            const std::span< const std::vector< id_t > > parameters ) {
            candidates_t out{ };

            for ( const auto& [ root, given ] : std::views::zip( roots, parameters ) ) {
                const auto* const f{ module.getFunction( name_of( out.size( ) ) ) };

                out.push_back(
                    f != nullptr && !f->isDeclaration( )
                        ? c_reader{ arena }.result_of( *f, given, arena.at( root ).m_width )
                        : std::nullopt );
            }

            return out;
        }

    } // namespace

    std::expected< candidates_t, std::string > optimize_expressions(
        c_arena& arena, const std::span< const id_t > roots, const std::string_view level ) {
        const auto machine{ make_machine( ) };

        if ( !machine )
            return std::unexpected( machine.error( ) );

        lib::LLVMContext                   context{ };
        lib::Module                        module{ "devmp", context };
        std::vector< std::vector< id_t > > parameters{ };

        for ( const auto root : roots ) {
            const auto name{ name_of( parameters.size( ) ) };

            write_function( arena, module, name, root, parameters.emplace_back( parameters_of( arena, root ) ) );
        }

        return run_passes( module, level, **machine ).transform( [ & ] {
            return read_functions( arena, module, roots, parameters );
        } );
    }

    std::expected< candidates_t, std::string > read_module(
        c_arena&                                     arena,
        const std::string_view                       ir,
        const std::span< const id_t >                roots,
        const std::span< const std::vector< id_t > > parameters ) {
        lib::LLVMContext context{ };

        return parse( ir, context ).transform( [ & ]( const auto& module ) {
            return read_functions( arena, *module, roots, parameters );
        } );
    }

} // namespace devmp::symbolic::llvm
