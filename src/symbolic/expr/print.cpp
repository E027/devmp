#include <format>
#include <initializer_list>
#include <ranges>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "symbolic/expr/expr.hpp"

namespace devmp::symbolic {

    namespace {

        [[nodiscard]] constexpr const char* infix_of( const e_kind kind ) noexcept {
            switch ( kind ) {
                case e_kind::add:     return " + ";
                case e_kind::sub:     return " - ";
                case e_kind::bit_and: return " & ";
                case e_kind::bit_or:  return " | ";
                case e_kind::bit_xor: return " ^ ";
                case e_kind::shl:     return " << ";
                case e_kind::shr:     return " >> ";
                case e_kind::mul:     return " * ";
                case e_kind::udiv:    return " /u ";
                case e_kind::sdiv:    return " / ";
                case e_kind::umod:    return " %u ";
                case e_kind::smod:    return " % ";
                case e_kind::cmp_eq:  return " == ";
                case e_kind::cmp_ne:  return " != ";
                case e_kind::cmp_slt: return " < ";
                case e_kind::cmp_sle: return " <= ";
                case e_kind::cmp_sgt: return " > ";
                case e_kind::cmp_sge: return " >= ";
                case e_kind::cmp_ult: return " <u ";
                case e_kind::cmp_ule: return " <=u ";
                case e_kind::cmp_ugt: return " >u ";
                case e_kind::cmp_uge: return " >=u ";
                default:              return " ? ";
            }
        }

    } // namespace

    std::string c_arena::print( const id_t id, const std::size_t max_length ) const {
        using piece_t = std::variant< id_t, std::string >;

        std::string            out{ };
        std::vector< piece_t > left{ id }; // the next one last

        const auto write{ [ &left ]( const std::initializer_list< piece_t > pieces ) {
            left.append_range( pieces | std::views::reverse );
        } };

        while ( !left.empty( ) ) {
            if ( out.size( ) > max_length ) {
                out.resize( max_length );
                return out + "...";
            }

            const auto piece{ std::move( left.back( ) ) };

            left.pop_back( );

            if ( const auto* const text{ std::get_if< std::string >( &piece ) } ) {
                out += *text;
                continue;
            }

            const auto x{ std::get< id_t >( piece ) };

            if ( x == k_none ) {
                out += "<none>";
                continue;
            }

            const auto& n{ m_nodes[ x ] };

            switch ( n.m_kind ) {
                case e_kind::constant: out += std::format( "0x{:X}", n.m_value ); break;
                case e_kind::symbol:   out += n.m_symbol; break;
                case e_kind::unknown:  out += std::format( "?{}", n.m_value ); break;
                case e_kind::extract:  write( { "(", n.m_a, std::format( ").{}", n.m_width * 8U ) } ); break;
                case e_kind::load:     write( { std::format( "load{}(", n.m_width * 8U ), n.m_a, ")" } ); break;
                case e_kind::nor:      write( { "~(", n.m_a, " | ", n.m_b, ")" } ); break;
                case e_kind::select:   write( { "(", n.m_a, " ? ", n.m_b, " : ", n.m_c, ")" } ); break;
                case e_kind::nand:
                    if ( n.m_a == n.m_b )
                        write( { "~", n.m_a } );
                    else
                        write( { "~(", n.m_a, " & ", n.m_b, ")" } );

                    break;
                default: write( { "(", n.m_a, infix_of( n.m_kind ), n.m_b, ")" } ); break;
            }
        }

        return out;
    }

} // namespace devmp::symbolic
