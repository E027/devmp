#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <format>
#include <llvm/IR/Constants.h>
#include <llvm/IR/IRBuilder.h>
#include <llvm/IR/Instructions.h>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "binary/windows/pe.hpp"
#include "binary/windows/shared_data.hpp"
#include "devirt/codegen/code.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/codegen/values.hpp"
#include "devirt/model/effects.hpp"
#include "emulation/emulator.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"
#include "symbolic/expr/known_bits.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::codegen {

    namespace {

        using emulation::c_emulator;
        using model::c_effect_tree;
        using model::effect_t;
        using index_t = c_effect_tree::index_t;
        using node_t  = c_effect_tree::node_t;

        using arch::k_word;

        constexpr std::uint64_t k_max_below{ 0x10000 }; ///< of a frame, below its beginning
        constexpr std::uint64_t k_max_above{ 0x1000 };

        /// nodes of an expression to look at when its known bits are needed
        constexpr std::size_t   k_max_looked_at{ 256 };
        constexpr std::uint64_t k_stack_alignment{ 16 }; ///< what the calling convention guarantees

        /// @brief the beginnings of reserved stack memory in the analysis, see effect_t::e_kind::reserve
        using reserved_t = std::set< binary::c_address >;

        [[nodiscard]] reserved_t reserved_in( const c_effect_tree& tree ) {
            reserved_t out{ };

            for ( const auto& n : tree.nodes( ) )
                if ( n.m_kind == node_t::e_kind::effect && n.m_effect.m_kind == effect_t::e_kind::reserve )
                    out.insert( n.m_effect.m_at );

            return out;
        }

        /// @brief the beginning of the reserved memory that contains @p at, none if it is in none of @p all
        [[nodiscard]] std::optional< binary::c_address > reserved_at(
            const reserved_t& all, const binary::c_address at ) {
            const auto is_of{ [ at ]( const binary::c_address begin ) {
                return at + model::k_reserved_reach / 2 >= begin && at < begin + model::k_reserved_reach;
            } };

            const auto found{ std::ranges::find_if( all, is_of ) };

            return found != all.end( ) ? std::optional{ *found } : std::nullopt;
        }

        /// @brief whether @p at is among the arguments, in their home area, or directly behind them
        [[nodiscard]] bool is_of_arguments( const binary::c_address at ) noexcept {
            return at >= c_emulator::k_home && at <= c_emulator::k_stack_end;
        }

        /// @brief whether the arguments have to stay in place: somebody gets their address, or the function accesses
        ///        those on the stack through a computed address
        [[nodiscard]] bool has_arguments_in_place( const symbolic::c_arena& arena, c_effect_tree tree ) {
            std::set< symbolic::id_t > seen{ };
            auto                       out{ false };

            for ( auto& n : tree.nodes( ) ) {
                auto& e{ n.m_effect };

                out = out || e.m_unwinds_arguments;

                if ( e.m_address == symbolic::k_none || arena.at( e.m_address ).m_kind != symbolic::e_kind::constant )
                    continue;

                // the home area of register arguments does not count, the function may use it like any memory of its
                // own
                out = out || c_emulator::is_stack_argument( binary::c_address{ arena.at( e.m_address ).m_value } );

                e.m_address = symbolic::k_none;
            }

            const auto is_one{ [ &arena ]( const symbolic::id_t e ) {
                const auto& n{ arena.at( e ) };

                return n.m_kind == symbolic::e_kind::constant
                    && n.m_width == k_word
                    && ( is_of_arguments( binary::c_address{ n.m_value } )
                         || is_of_arguments( binary::c_address{ ~n.m_value } ) );
            } };

            auto look_at{ [ & ]( const symbolic::id_t root ) {
                std::vector< symbolic::id_t > look{ root };

                while ( !look.empty( ) && !out ) {
                    const auto e{ look.back( ) };

                    look.pop_back( );

                    if ( e == symbolic::k_none || !seen.insert( e ).second )
                        continue;

                    out = is_one( e );

                    look.append_range( symbolic::operands( arena.at( e ) ) );
                }
            } };

            model::for_each_expression( tree, [ &look_at ]( const symbolic::id_t& e ) { look_at( e ); } );

            return out;
        }

        /// @brief replaces addresses in expressions by symbols. in the analysis an address in the image, in the frame
        ///        or of an imported function is a number, but in the process it is another one
        class c_addresses {
        public:
            /// @param in_place see calling_t::m_arguments_in_place
            c_addresses(
                symbolic::c_arena&          arena,
                const frame_place_t&        frame,
                const bool                  in_place,
                reserved_t                  reserved,
                const emulation::c_program& image )
                : m_arena{ arena },
                  m_frame{ frame },
                  m_in_place{ in_place },
                  m_reserved{ std::move( reserved ) },
                  m_image{ image } {}

            enum class e_place : std::uint8_t {
                frame,
                arguments, ///< the part of the caller behind the return address
                image,
                import, ///< the address that an import slot of the image holds
                reserved,
            };

            /// @brief an address, and the symbol that stands for it
            struct found_t {
                e_place m_place{ };

                /// the offset in the frame, behind the return address, or in the image, for an import that of its slot.
                /// otherwise the number itself
                std::uint64_t m_offset{ };

                /// for reserved memory, where that begins
                binary::c_address m_begin{ };
                bool              m_negated{ }; ///< the symbol stands for 0 - address
            };

            [[nodiscard]] const std::map< std::string, found_t >& found( ) const noexcept { return m_found; }

            /// @brief describes a number that may be an address outside of everything the program has. empty if there
            ///        was none
            [[nodiscard]] const std::string& error( ) const noexcept { return m_error; }

            /// @brief returns @p root with symbols in place of addresses
            /// @note a number that equals an address in the image is taken for one only if it is used like one: added
            ///       to, chosen, compared, passed on, read from or taken apart into its bytes, as the VM does to move
            ///       it. a program does not compute with the bits of such an address. it may do that with an address in
            ///       the frame, as for a stack cookie, but no ordinary number is equal to one of these
            [[nodiscard]] symbolic::id_t in( const symbolic::id_t root ) {
                std::vector< key_t > stack{ { root, true } };

                while ( !stack.empty( ) ) {
                    const auto key{ stack.back( ) };

                    if ( m_done.contains( key ) ) {
                        stack.pop_back( );
                        continue;
                    }

                    const auto n{ m_arena.at( key.first ) };
                    const auto parts{ operands( n ) };
                    auto       ready{ true };

                    for ( std::size_t i{ }; i < parts.size( ); ++i )
                        if ( const key_t part{ parts[ i ], is_whole( n, i, key.second ) };
                             parts[ i ] != symbolic::k_none && !m_done.contains( part ) ) {
                            stack.push_back( part );

                            ready = false;
                        }

                    if ( !ready )
                        continue;

                    m_done.emplace( key, made( key, n ) );
                    stack.pop_back( );
                }

                return m_done.at( { root, true } );
            }

        private:
            using key_t = std::pair< symbolic::id_t, bool >; ///< and whether it is used as a whole

            /// @brief whether operand @p i of @p n is used as a whole, like an address
            [[nodiscard]] bool is_whole( const symbolic::node_t& n, const std::size_t i, const bool whole ) {
                using enum symbolic::e_kind;

                switch ( n.m_kind ) {
                    // the distance between two addresses is a number, and the program may use its bits
                    case add:
                        return whole
                            || is_taken_away( i == 0 ? n.m_b : n.m_a )
                            || ( n.m_width == k_word && is_surely_address( i == 0 ? n.m_a : n.m_b ) );
                    case sub:     return whole || ( n.m_width == k_word && !is_zero( n.m_a ) );
                    case bit_or:
                    case bit_xor: return is_below( i == 0 ? n.m_b : n.m_a, i == 0 ? n.m_a : n.m_b );
                    case select:  return i != 0 && whole;
                    case load:    return true;
                    case extract:
                    case shr:     return i == 0 && whole && m_image.may_be_moved( ) && takes_bytes( n );
                    default:      return symbolic::is_comparison( n.m_kind ) && m_arena.at( n.m_a ).m_width == k_word;
                }
            }

            /// @brief whether @p n, an extract or shr, is some of the bytes of its first operand
            [[nodiscard]] bool takes_bytes( const symbolic::node_t& n ) const {
                const auto& by{ m_arena.at( n.m_b ) };

                return n.m_kind == symbolic::e_kind::extract
                    || ( by.m_kind == symbolic::e_kind::constant && by.m_value % 8 == 0 );
            }

            /// @brief whether @p number only fills zero bits of @p address that do not depend on where the image is
            ///        loaded. the combination is a sum then, and moves with the image
            [[nodiscard]] bool is_below( const symbolic::id_t number, const symbolic::id_t address ) {
                const auto& n{ m_arena.at( address ) };

                if ( n.m_kind != symbolic::e_kind::constant || n.m_width != k_word )
                    return false;

                const auto ones{ m_known.of( number ).maybe_ones( ) };

                return place_of( n.m_value ) && ones < binary::windows::k_pe_image_step && ( n.m_value & ones ) == 0;
            }

            /// @brief whether @p e is an address, no matter how it is used: that of an imported function, or the
            ///        negation or complement of an address in the image, which is how the VM subtracts one. for an
            ///        image below 4 GB the latter may just as well be a small negative number
            [[nodiscard]] bool is_surely_address( const symbolic::id_t e ) const {
                constexpr std::uint64_t k_low{ 0xFFFF'FFFF };

                const auto& n{ m_arena.at( e ) };

                if ( n.m_kind != symbolic::e_kind::constant )
                    return false;

                const auto near{ address_near( n.m_value ) };

                if ( !near )
                    return false;

                const auto& place{ near->m_place };

                return place.m_place == e_place::import
                    || ( place.m_place == e_place::image && place.m_negated && m_image.base( ).value( ) > k_low );
            }

            [[nodiscard]] bool is_zero( const symbolic::id_t e ) const {
                const auto& n{ m_arena.at( e ) };

                return n.m_kind == symbolic::e_kind::constant && n.m_value == 0;
            }

            /// @brief whether adding @p e, which is -x or ~x, subtracts something
            [[nodiscard]] bool is_taken_away( const symbolic::id_t e ) const {
                const auto& n{ m_arena.at( e ) };

                if ( n.m_width != k_word )
                    return false;

                if ( n.m_kind == symbolic::e_kind::sub )
                    return is_zero( n.m_a );

                const auto inverts{ [ this ]( const symbolic::id_t mask ) {
                    const auto& m{ m_arena.at( mask ) };

                    return m.m_kind == symbolic::e_kind::constant && m.m_value == ~std::uint64_t{ };
                } };

                return n.m_kind == symbolic::e_kind::bit_xor && ( inverts( n.m_a ) || inverts( n.m_b ) );
            }

            [[nodiscard]] symbolic::id_t made( const key_t key, const symbolic::node_t& n ) {
                if ( n.m_kind == symbolic::e_kind::constant ) {
                    if ( const auto half{ half_of_address( n ) }; half != symbolic::k_none )
                        return half;

                    return n.m_width == k_word ? constant( key.first, n.m_value, key.second ) : key.first;
                }

                if ( symbolic::is_leaf( n.m_kind ) )
                    return key.first;

                const auto parts{ operands( n ) };
                auto       of{ parts };

                for ( std::size_t i{ }; i < parts.size( ); ++i )
                    if ( parts[ i ] != symbolic::k_none )
                        of[ i ] = m_done.at( { parts[ i ], is_whole( n, i, key.second ) } );

                if ( of == parts )
                    return key.first;

                if ( n.m_kind == symbolic::e_kind::bit_or || n.m_kind == symbolic::e_kind::bit_xor )
                    for ( const auto i : { 0UZ, 1UZ } )
                        if ( of[ i ] != parts[ i ] )
                            of[ i ] = with_room( of[ i ], parts[ i ], parts[ 1 - i ] );

                return m_arena.with_operands( n, of );
            }

            /// @brief clears the low bits of @p address in which the program has put @p put
            /// @param was the number that @p address stands for. its low bits show what was cleared, but the frame of
            ///        the new code may have another alignment
            [[nodiscard]] symbolic::id_t with_room(
                const symbolic::id_t address, const symbolic::id_t was, const symbolic::id_t put ) {
                const auto& number{ m_arena.at( was ) };

                if ( number.m_kind != symbolic::e_kind::constant )
                    return address;

                const auto cleared{ symbolic::cleared_in( number.m_value, m_known.of( put ).maybe_ones( ) ) };

                return m_arena.binary(
                    symbolic::e_kind::bit_and, address, m_arena.constant( ~cleared, m_arena.at( address ).m_width ) );
            }

            /// @brief what @p value points to, none if to nothing that the analysis knows
            [[nodiscard]] std::optional< found_t > place_of( const std::uint64_t value ) const {
                const binary::c_address at{ value };

                if ( const auto begin{ reserved_at( m_reserved, at ) } )
                    return found_t{ e_place::reserved, at.value( ), *begin };

                if ( m_in_place && is_of_arguments( at ) )
                    return found_t{ e_place::arguments, at - c_emulator::k_entry_rsp };

                // addresses below the frame come from the VM. it leaves pointers to its own stack, and parts of a
                // computation with them, where a called function may see them. they keep their distance to the frame
                if ( c_emulator::in_stack( at ) && at <= m_frame.m_end )
                    return found_t{ e_place::frame, at - m_frame.m_begin };

                if ( at >= m_image.base( ) && at < m_image.base( ) + m_image.size( ) )
                    return found_t{ e_place::image, at - m_image.base( ) };

                if ( const auto* const import{ m_image.import_at( at ) };
                     import != nullptr && import->m_slot_rva != binary::c_rva{ } )
                    return found_t{ e_place::import, import->m_slot_rva.value( ) };

                return std::nullopt;
            }

            /// @brief the same for an address that is subtracted. with a constant folded into it, it may lie behind the
            ///        frame
            [[nodiscard]] std::optional< found_t > taken_away( const binary::c_address at ) const {
                if ( const auto place{ place_of( at.value( ) ) }; place || !is_past_the_frame( at ) )
                    return place;

                return found_t{ e_place::frame, at - m_frame.m_begin };
            }

            /// @brief an address or its negation, and the number added to it
            struct near_t {
                found_t       m_place{ };
                std::uint64_t m_added{ };
            };

            /// @brief the address that @p value is, or was made from. the flags of a comparison are computed with the
            ///        sign bit or 1 added to an address, and the sum is folded into one number
            [[nodiscard]] std::optional< near_t > address_near( const std::uint64_t value ) const {
                constexpr std::uint64_t k_sign{ std::uint64_t{ 1 } << 63U };

                for ( const auto added :
                      { std::uint64_t{ }, k_sign, ~std::uint64_t{ }, std::uint64_t{ 1 }, k_sign - 1, k_sign + 1 } ) {
                    if ( const auto place{ place_of( value - added ) } )
                        return near_t{ *place, added };

                    if ( auto place{ taken_away( binary::c_address{ added - value } ) } ) {
                        place->m_negated = true;

                        return near_t{ *place, added };
                    }
                }

                return std::nullopt;
            }

            /// @brief if @p n is an address in the frame cut to 32 bits, the same with a symbol for the address,
            ///        otherwise k_none. a program computes the distance between two addresses this way
            [[nodiscard]] symbolic::id_t half_of_address( const symbolic::node_t& n ) {
                constexpr std::uint8_t  k_half{ 4 };
                constexpr std::uint64_t k_low{ 0xFFFF'FFFF };

                if ( ( n.m_width != k_half && n.m_width != k_word ) || n.m_value == 0 || n.m_value > k_low )
                    return symbolic::k_none;

                for ( const auto negated : { false, true } ) {
                    const auto low{ ( negated ? 0 - n.m_value : n.m_value ) & k_low };
                    const auto whole{ ( m_frame.m_end.value( ) & ~k_low ) | low };

                    // few numbers of 32 bits are close to the frame, so one that is counts as an address
                    if ( const binary::c_address at{ whole };
                         at + k_max_below < m_frame.m_begin && !reserved_at( m_reserved, at ) )
                        continue;

                    if ( const auto place{ place_of( whole ) }; place && is_of_stack( *place ) )
                        return m_arena.extract(
                            m_arena.extract( constant( symbolic::k_none, negated ? 0 - whole : whole, true ), k_half ),
                            n.m_width );
                }

                return symbolic::k_none;
            }

            [[nodiscard]] symbolic::id_t constant(
                const symbolic::id_t e, const std::uint64_t value, const bool whole ) {
                const auto near{ address_near( value ) };

                if ( !near ) {
                    // the stack outside of the frame, or memory lent to a run. neither exists in the process
                    if ( is_of_the_run( value ) || is_of_the_run( 0 - value ) )
                        m_error = std::format( "it uses {:#x}, an address only the analysis has", value );

                    return e;
                }

                const auto& [ place, added ]{ *near };

                // in such a place it stays the same number in every process, and a number close to an address is no
                // address
                if ( place.m_place == e_place::image
                     && !m_image.may_be_moved( )
                     && ( !whole || added != 0 || place.m_negated ) )
                    return e;

                if ( !whole && !is_of_stack( place ) ) {
                    m_error = std::format( "{:#x} may be an address, and the function computes with its bits", value );
                    return e;
                }

                auto name{ std::format(
                    "{}place{}+{:x}", place.m_negated ? "-" : "", static_cast< int >( place.m_place ),
                    place.m_offset ) };

                m_found.emplace( name, place );

                return m_arena.binary(
                    symbolic::e_kind::add, m_arena.symbol( std::move( name ), k_word ),
                    m_arena.constant( added, k_word ) );
            }

            [[nodiscard]] bool is_of_the_run( const std::uint64_t value ) const {
                const binary::c_address at{ value };

                return c_emulator::in_scratch( at ) || c_emulator::in_stack( at ) || is_past_the_frame( at );
            }

            [[nodiscard]] static bool is_of_stack( const found_t& place ) {
                return place.m_place == e_place::frame
                    || place.m_place == e_place::arguments
                    || place.m_place == e_place::reserved;
            }

            [[nodiscard]] bool is_past_the_frame( const binary::c_address at ) const {
                return at > m_frame.m_end && at <= m_frame.m_end + k_max_above;
            }

            symbolic::c_arena&                m_arena;
            const frame_place_t&              m_frame;
            const bool                        m_in_place{ };
            const reserved_t                  m_reserved;
            const emulation::c_program&       m_image;
            std::map< key_t, symbolic::id_t > m_done{ };
            std::map< std::string, found_t >  m_found{ };
            std::string                       m_error{ };
            symbolic::c_known_bits            m_known{ m_arena, k_max_looked_at };
        };

        [[nodiscard]] std::set< std::string > symbols_of( const symbolic::c_arena& arena, c_effect_tree tree ) {
            std::set< std::string > out{ };

            model::for_each_expression( tree, [ & ]( const symbolic::id_t& e ) { arena.collect_symbols( e, out ); } );

            return out;
        }

        /// @brief the exception handlers in @p tree, without duplicates and sorted
        [[nodiscard]] std::vector< binary::catch_t > catches_in( const c_effect_tree& tree ) {
            std::set< binary::catch_t > out{ };

            for ( const auto& n : tree.nodes( ) )
                for ( const auto& step : n.m_effect.m_unwinding )
                    out.insert_range( step.m_catches );

            return { out.begin( ), out.end( ) };
        }

        class c_effects_writer {
        public:
            c_effects_writer(
                symbolic::c_arena&          arena,
                c_effect_tree               tree,
                const frame_place_t&        frame,
                const emulation::c_program& image,
                const std::string&          name,
                const calling_t&            calling,
                const bool                  floating )
                : m_arena{ arena },
                  m_tree{ std::move( tree ) },
                  m_frame{ frame },
                  m_catches{ catches_in( m_tree ) },
                  m_calling{ calling },
                  m_floating{ floating },
                  m_addresses{ arena, m_frame, calling.m_arguments_in_place, reserved_in( m_tree ), image },
                  m_code{ m_module.get( ), name, calling } {}

            [[nodiscard]] std::expected< symbolic::llvm::c_module, std::string > write( const refusal_t refusal ) {
                model::for_each_expression( m_tree, [ this ]( symbolic::id_t& e ) { e = m_addresses.in( e ); } );

                if ( !m_addresses.error( ).empty( ) )
                    return std::unexpected( m_addresses.error( ) );

                m_symbols = symbols_of( m_arena, m_tree );

                m_code.calls_out( );
                m_code.image_changes( );

                if ( m_floating )
                    m_xmms = m_code.entry_xmms( );

                auto* const first{ m_code.label( "first" ) };

                m_code.start( first );

                c_values values{ m_arena, m_code, e_reads::process, { } };

                if ( m_tree.divisions_decided( ) )
                    values.divisions_decided( );

                bind_arguments( values, m_code, m_calling );

                if ( m_floating )
                    for ( std::size_t k{ }; k < m_xmms.size( ); ++k )
                        values.bind( model::xmm_name( k, 0 ), m_code.always( m_xmms[ k ], 64 ) );

                if ( m_symbols.contains( std::string{ model::k_returns_to } ) )
                    values.bind( std::string{ model::k_returns_to }, m_code.always( m_code.returns_to( ), 64 ) );

                if ( const auto done{ bind_addresses( values ) }; !done )
                    return std::unexpected( done.error( ) );

                find_reserved( );

                // the code of a place begins by reading its state from variables. every jump to it writes them
                make_state( );

                find_handlers( );

                if ( auto done{ every_node( values ) }; !done )
                    return std::unexpected( std::move( done.error( ) ) );

                if ( const auto done{ m_code.finish( first, refusal, m_calling ) }; !done )
                    return std::unexpected( done.error( ) );

                return std::move( m_module );
            }

        private:
            [[nodiscard]] std::expected< void, std::string > bind_addresses( c_values& values ) {
                using enum c_addresses::e_place;

                const auto in_frame{ []( const auto& found ) { return found.second.m_place == frame; } };
                const auto unwinding{ std::ranges::find_if( m_tree.nodes( ), []( const auto& n ) {
                    return !n.m_effect.m_unwinding.empty( );
                } ) };
                const auto unwinds{ unwinding != m_tree.nodes( ).end( ) };

                // after an exception the generated code could not find a frame with a larger alignment
                const auto alignment{ unwinds || m_calling.m_ends_with_a_throw
                                          ? llvm::Align::Constant< k_stack_alignment >( )
                                          : llvm::Align::Constant< c_code::k_memory_alignment >( ) };

                if ( unwinds || std::ranges::any_of( m_addresses.found( ), in_frame ) )
                    m_own = m_code.memory( m_frame.m_end - m_frame.m_begin, m_calling.m_frame_holds, alignment );

                if ( unwinds ) {
                    const auto from{ unwinding->m_effect.m_frame };

                    m_given_frame.m_at = own_at( from - m_frame.m_begin );

                    if ( m_calling.m_arguments_in_place )
                        m_given_frame.m_callers = c_emulator::k_home - from;

                    // the handler of the program writes it into the frame of the function, and the handler code reads
                    // it there
                    if ( std::ranges::any_of( m_catches, [ this ]( const binary::catch_t& by ) {
                             return by.m_object >= m_given_frame.m_callers;
                         } ) )
                        return std::unexpected( "an exception is caught where its arguments are" );
                }

                if ( m_calling.m_destroys_on_any )
                    m_code.destroy_on_any( );

                for ( const auto& [ name, f ] : m_addresses.found( ) ) {
                    llvm::Value* at{ };

                    switch ( f.m_place ) {
                        case frame:     at = own_at( f.m_offset ); break;
                        case arguments: at = m_code.of_caller( f.m_offset ); break;
                        case image:     at = m_code.address_of( m_code.image_at( f.m_offset ) ); break;
                        case import:    at = m_code.load( m_code.image_at( f.m_offset ), 64 ); break;
                        case reserved:  continue; // bind_reserved sets these
                    }

                    values.bind( name, m_code.always( f.m_negated ? m_code.b( ).CreateNeg( at ) : at, 64 ) );
                }

                return { };
            }

            /// @brief the address at @p offset from the beginning of the frame
            [[nodiscard]] llvm::Value* own_at( const std::uint64_t offset ) {
                return m_code.b( ).CreateAdd( m_own, m_code.konst( offset, 64 ) );
            }

            /// @brief stack memory reserved by one place in the code. if the place is reached again, the previous
            ///        memory has been released
            struct reserve_t {
                std::uint64_t m_furthest{ }; ///< the largest constant offset that is used
                llvm::Value*  m_slot{ };     ///< the variable that holds its address
            };

            void find_reserved( ) {
                for ( const auto& f : m_addresses.found( ) | std::views::values )
                    if ( f.m_place == c_addresses::e_place::reserved ) {
                        const binary::c_address at{ f.m_offset };
                        auto&                   memory{ m_reserved[ f.m_begin ] };

                        if ( memory.m_slot == nullptr )
                            memory.m_slot = m_code.slot( 64 );

                        if ( at > f.m_begin )
                            memory.m_furthest = std::max( memory.m_furthest, at - f.m_begin );
                    }
            }

            /// @brief gives @p values the current addresses of reserved memory
            void bind_reserved( c_values& values ) {
                if ( m_reserved.empty( ) )
                    return;

                std::map< std::string, value_t > now{ };

                for ( const auto& [ name, f ] : m_addresses.found( ) )
                    if ( f.m_place == c_addresses::e_place::reserved ) {
                        auto* const at{ m_code.b( ).CreateAdd(
                            m_code.load( m_reserved.at( f.m_begin ).m_slot, 64 ),
                            m_code.konst( binary::c_address{ f.m_offset } - f.m_begin, 64 ) ) };

                        now.emplace( name, m_code.always( f.m_negated ? m_code.b( ).CreateNeg( at ) : at, 64 ) );
                    }

                values.bind_again( now );
            }

            void reserve( c_values& values, const effect_t& e ) {
                const auto memory{ m_reserved.find( e.m_at ) };

                // its address is not used anywhere
                if ( memory == m_reserved.end( ) )
                    return;

                // the first bytes hold the arguments of later calls. the allocation has them in addition, so the end
                // stays where it was
                auto* const size{ m_code.as( values.value( e.m_address ), 64 ) };

                m_code.reserve(
                    m_code.b( ).CreateAdd( size, m_code.konst( memory->second.m_furthest + k_word, 64 ) ),
                    memory->second.m_slot, m_calling.m_frame_holds );

                bind_reserved( values );
            }

            /// @brief code that is still to be written, from a node on, into its own block
            struct ahead_t {
                index_t            m_node{ };
                llvm::BasicBlock*  m_block{ };
                std::size_t        m_mark{ }; ///< the values that are known where the block begins
                c_code::low_xmms_t m_xmms{ };
                c_code::inside_t   m_inside{ };
            };

            [[nodiscard]] std::expected< void, std::string > every_node( c_values& values ) {
                std::vector< ahead_t > ahead{ };
                const auto             needed{ frame_is_read( ) };

                for ( std::size_t h{ }; h < m_places.size( ); ++h )
                    for ( const auto& [ inside, block ] : m_places[ h ].m_code )
                        ahead.push_back( { m_tree.heads( )[ h ].m_first, block, values.mark( ), m_xmms, inside } );

                ahead.push_back( { 0, nullptr, values.mark( ), m_xmms } );

                while ( !ahead.empty( ) ) {
                    const auto [ from, block, mark, xmms, inside ]{ ahead.back( ) };

                    ahead.pop_back( );
                    values.undo( mark );

                    m_xmms = xmms;

                    m_code.be_inside( inside );

                    if ( block != nullptr ) {
                        m_code.start( block );

                        bind_reserved( values );
                    }

                    if ( const auto place{
                             std::ranges::find( m_tree.heads( ), from, &c_effect_tree::head_t::m_first ) };
                         place != m_tree.heads( ).end( ) )
                        enter( values, m_places[ static_cast< std::size_t >( place - m_tree.heads( ).begin( ) ) ] );

                    for ( auto at{ from }; at != c_effect_tree::k_nowhere; ) {
                        const auto next{ node( values, at, needed[ at ], ahead ) };

                        if ( !next )
                            return std::unexpected( next.error( ) );
                        if ( !values.error( ).empty( ) )
                            return std::unexpected( values.error( ) );

                        at = *next;
                    }
                }

                return { };
            }

            /// @brief writes node @p at and returns the next one, k_nowhere if the block ends. the second side of a
            ///        decision is added to @p ahead
            /// @param needed whether anything reads the frame after a store to it
            [[nodiscard]] std::expected< index_t, std::string > node(
                c_values& values, const index_t at, const bool needed, std::vector< ahead_t >& ahead ) {
                const auto& n{ m_tree.nodes( )[ at ] };

                switch ( n.m_kind ) {
                    case node_t::e_kind::effect:
                        if ( m_calling.m_stays && ends_with( n ) )
                            return end_with( values, n.m_effect );

                        if ( needed || !n.m_effect.m_in_frame || n.m_effect.m_kind != effect_t::e_kind::store )
                            effect( values, n );

                        return n.m_next;
                    case node_t::e_kind::jump:     go_to( values, n ); return c_effect_tree::k_nowhere;
                    case node_t::e_kind::end:      end( values, n ); return c_effect_tree::k_nowhere;
                    case node_t::e_kind::decision: break;
                }

                if ( n.m_never )
                    return n.m_next;

                auto* const holds{ m_code.label( "holds" ) };
                auto* const other{ m_code.label( "other" ) };

                m_code.fork( m_code.bit( values.value( n.m_condition ) ), holds, other );

                if ( n.m_other != c_effect_tree::k_nowhere ) {
                    ahead.push_back( { n.m_other, other, values.mark( ), m_xmms, m_code.inside( ) } );
                }
                else if ( !m_tree.acted_before( at ) ) {
                    m_code.start( other );
                    m_code.refuse( );
                }
                else {
                    return std::unexpected( "it is not known where it goes on after a call" );
                }

                m_code.start( holds );

                return n.m_next;
            }

            /// @brief whether effect @p n is a call whose result the function returns directly
            [[nodiscard]] bool ends_with( const node_t& n ) const {
                if ( !n.m_effect.m_is_end )
                    return false;

                const auto* const next{ n.m_next != c_effect_tree::k_nowhere ? &m_tree.nodes( )[ n.m_next ] : nullptr };

                return next != nullptr && next->m_kind == node_t::e_kind::end && next->m_trap == arch::e_trap::none;
            }

            [[nodiscard]] std::expected< index_t, std::string > end_with( c_values& values, const effect_t& e ) {
                auto* const callee{ callee_of( values, e ) };

                const auto arguments{ arguments_of( values, e ) };

                if ( m_floating ) {
                    take_xmms( values, e );

                    m_code.pass( m_xmms );
                }

                if ( !m_code.end_with( callee, arguments ) )
                    return std::unexpected( "it ends with a jump that cannot be made one" );

                return c_effect_tree::k_nowhere;
            }

            /// @brief a place that can be reached several times, with its code and the variables for its state
            struct place_t {
                struct part_t {
                    std::string  m_symbol{ };
                    unsigned     m_bits{ }; ///< 0 if the part does not exist
                    llvm::Value* m_slot{ };
                };

                std::vector< part_t > m_parts{ };
                c_code::low_xmms_t    m_xmms{ };

                std::vector< c_code::handler_code_t > m_code{ }; ///< one for every handler that leads here

                [[nodiscard]] llvm::BasicBlock* in( const c_code::inside_t& inside ) const {
                    const auto known{ std::ranges::find( m_code, inside, &c_code::handler_code_t::m_inside ) };

                    return known != m_code.end( ) ? known->m_block : nullptr;
                }
            };

            void make_state( ) {
                m_places.resize( m_tree.heads( ).size( ) );

                for ( std::size_t h{ }; h < m_places.size( ); ++h ) {
                    auto&       place{ m_places[ h ] };
                    const auto& head{ m_tree.heads( )[ h ] };

                    if ( head.m_first == c_effect_tree::k_nowhere )
                        continue;

                    for ( std::size_t p{ }; p < head.m_sizes.size( ); ++p )
                        place.m_parts.push_back(
                            { model::state_symbol( p, head.m_sizes[ p ] ), 8U * head.m_sizes[ p ],
                              head.m_sizes[ p ] != 0 ? m_code.slot( 8U * head.m_sizes[ p ] ) : nullptr } );

                    if ( m_floating )
                        for ( auto& x : place.m_xmms )
                            x = m_code.slot( 64 );
                }
            }

            /// @brief finds out which handlers can reach each place, and creates the blocks for the handlers
            void find_handlers( ) {
                std::vector< std::pair< index_t, c_code::inside_t > > left{ { 0, { } } };

                const auto come{ [ & ]( const std::size_t head, c_code::handler_code_t code ) {
                    auto& place{ m_places[ head ] };

                    if ( place.in( code.m_inside ) != nullptr )
                        return;

                    if ( code.m_block == nullptr )
                        code.m_block = m_code.label( "again" );

                    left.emplace_back( m_tree.heads( )[ head ].m_first, code.m_inside );
                    place.m_code.push_back( std::move( code ) );
                } };

                while ( !left.empty( ) ) {
                    auto [ at, inside ]{ std::move( left.back( ) ) };

                    left.pop_back( );

                    while ( at != c_effect_tree::k_nowhere ) {
                        const auto& n{ m_tree.nodes( )[ at ] };

                        if ( n.m_kind == node_t::e_kind::jump )
                            come( n.m_head, { .m_inside = inside } );

                        m_code.be_inside( inside );

                        for ( const auto& [ caught, handler ] : std::views::zip( n.m_caught, unwind_with( n ) ) )
                            come( m_tree.nodes( )[ caught ].m_head, handler );

                        if ( n.m_kind == node_t::e_kind::effect && n.m_effect.m_kind == effect_t::e_kind::leave )
                            inside.pop_back( );

                        if ( n.m_kind == node_t::e_kind::decision && n.m_other != c_effect_tree::k_nowhere )
                            left.emplace_back( n.m_other, inside );

                        at = n.m_next;
                    }
                }

                m_code.be_inside( { } );
            }

            /// @brief sets what happens to an exception from now on: one out of effect @p n, or one that continues
            ///        after the step ending there
            /// @return the handlers it may reach, see c_code::unwind_with
            std::vector< c_code::handler_code_t > unwind_with( const node_t& n ) {
                std::vector< c_code::handler_t > code{ };

                code.reserve( n.m_caught.size( ) );

                for ( const auto caught : n.m_caught )
                    code.push_back( { .m_code = m_tree.nodes( )[ caught ].m_head } );

                auto handler{ code.begin( ) };

                for ( const auto& step : n.m_effect.m_unwinding ) {
                    if ( step.m_destructor.is_part( ) )
                        break;

                    for ( const auto& by : step.m_catches ) {
                        handler->m_number = static_cast< std::uint32_t >(
                            std::ranges::lower_bound( m_catches, by ) - m_catches.begin( ) );

                        handler->m_has_object = by.m_object != 0;
                        handler->m_condition  = by.condition( );

                        if ( m_calling.m_frame_filters.contains( by.m_filter ) )
                            handler->m_frame = n.m_effect.m_frame - m_frame.m_begin;

                        ++handler;
                    }
                }

                return m_code.unwind_with( n.m_effect.m_unwinding, code, m_given_frame );
            }

            /// @brief writes the end of a handler or of a cleanup step
            void leave( c_values& values, const node_t& n ) {
                if ( !m_code.is_in_step( ) ) {
                    auto* const by{ m_code.leave_handler( ) };

                    if ( const auto given{ n.m_effect.m_value }; given != symbolic::k_none )
                        values.bind( m_arena.at( given ).m_symbol, m_code.always( m_code.given_by( by ), 64 ) );

                    return;
                }

                lead_to_handlers( values, n );

                m_code.leave_step( );
            }

            void enter( c_values& values, const place_t& place ) {
                for ( const auto& part : place.m_parts )
                    if ( part.m_slot != nullptr )
                        values.bind(
                            part.m_symbol, m_code.always( m_code.load( part.m_slot, part.m_bits ), part.m_bits ) );

                if ( m_floating )
                    for ( std::size_t k{ }; k < m_xmms.size( ); ++k )
                        m_xmms[ k ] = m_code.load( place.m_xmms[ k ], 64 );
            }

            void go_to( c_values& values, const node_t& jump ) {
                give_state( values, jump );

                m_code.jump( m_places[ jump.m_head ].in( m_code.inside( ) ) );
            }

            /// @brief prepares the handlers for an exception out of effect @p n and sets them for the code that follows
            void lead_to_handlers( c_values& values, const node_t& n ) {
                for ( const auto caught : n.m_caught )
                    give_state( values, m_tree.nodes( )[ caught ] );

                std::ignore = unwind_with( n );
            }

            /// @brief writes the state for the place that @p jump goes to
            void give_state( c_values& values, const node_t& jump ) {
                const auto&                                            place{ m_places[ jump.m_head ] };
                std::vector< std::pair< llvm::Value*, llvm::Value* > > stores{ };

                // all values are computed first, because they may depend on the variables that are written
                for ( std::size_t p{ }; p < std::min( place.m_parts.size( ), jump.m_state.size( ) ); ++p )
                    if ( const auto& part{ place.m_parts[ p ] };
                         part.m_slot != nullptr && jump.m_state[ p ] != symbolic::k_none )
                        stores.emplace_back( m_code.as( values.value( jump.m_state[ p ] ), part.m_bits ), part.m_slot );

                for ( const auto& [ value, slot ] : stores )
                    m_code.store( value, slot );

                if ( m_floating )
                    for ( std::size_t k{ }; k < m_xmms.size( ); ++k )
                        m_code.store( m_xmms[ k ], place.m_xmms[ k ] );
            }

            /// @brief for each node whether a call or a read of the frame may follow
            [[nodiscard]] std::vector< bool > frame_is_read( ) const {
                const auto&         nodes{ m_tree.nodes( ) };
                std::vector< bool > out( nodes.size( ) );

                // children have higher numbers than their parents. a jump to another place counts as a read
                for ( auto n{ nodes.size( ) }; n-- > 1; ) {
                    if ( nodes[ n ].m_parent == c_effect_tree::k_nowhere )
                        continue;

                    const auto& e{ nodes[ n ].m_effect };
                    const auto  reads{
                        nodes[ n ].m_kind == node_t::e_kind::jump
                        || ( nodes[ n ].m_kind == node_t::e_kind::effect
                             && ( e.m_kind == effect_t::e_kind::call
                                  || !e.m_unwinding.empty( )
                                  || ( e.m_kind == effect_t::e_kind::load
                                       && ( e.m_in_frame
                                            || m_arena.at( e.m_address ).m_kind != symbolic::e_kind::constant ) ) ) ) };

                    if ( reads || out[ n ] )
                        out[ nodes[ n ].m_parent ] = true;
                }

                return out;
            }

            void effect( c_values& values, const node_t& n ) {
                const auto& e{ n.m_effect };

                const auto bits{ 8U * e.m_size };
                const auto handled{ !e.m_unwinding.empty( ) };
                const auto as_is{ e.m_fails
                                  || handled
                                  || ( m_calling.m_in_order && !e.m_in_frame )
                                  || binary::windows::in_shared_data( e.m_at, e.m_size ) };

                switch ( e.m_kind ) {
                    case effect_t::e_kind::load: {
                        auto* const from{ e.m_of_thread
                                              ? m_code.of_thread( m_code.as( values.value( e.m_address ), 64 ) )
                                              : pointer( values, e.m_address ) };

                        if ( handled ) {
                            lead_to_handlers( values, n );

                            m_code.may_fail( );
                        }

                        values.bind(
                            m_arena.at( e.m_value ).m_symbol, m_code.always( m_code.load( from, bits, as_is ), bits ) );
                        break;
                    }
                    case effect_t::e_kind::store: {
                        auto* const to{ pointer( values, e.m_address ) };

                        if ( handled ) {
                            lead_to_handlers( values, n );

                            m_code.may_fail( );
                        }

                        if ( e.m_was != symbolic::k_none )
                            change_at_once( values, e, to );
                        else if ( e.m_value != symbolic::k_none )
                            m_code.store( m_code.as( values.value( e.m_value ), bits ), to, as_is );

                        break;
                    }
                    case effect_t::e_kind::raise:
                        lead_to_handlers( values, n );

                        m_code.may_fail( );

                        return; // the path ends here
                    case effect_t::e_kind::call:    call( values, n ); break;
                    case effect_t::e_kind::compute: compute( values, e ); break;
                    case effect_t::e_kind::reserve: reserve( values, e ); break;
                    case effect_t::e_kind::leave:   leave( values, n ); break;
                    case effect_t::e_kind::arrive:  break; // the tree has a jump for it
                }

                m_code.have_not_failed( );
            }

            void compute( c_values& values, const effect_t& e ) {
                using enum effect_t::held_t::e_where;

                const auto name_of{ []( const effect_t::held_t& r ) -> std::string {
                    switch ( r.m_where ) {
                        case gpr:  return arch::k_gpr_names[ r.m_index ];
                        case xmm:  return std::format( "xmm{}", r.m_index );
                        case flag: break;
                    }

                    // flags are numbered by their bit in the flags register
                    switch ( r.m_index ) {
                        case 0:  return "@ccc";
                        case 2:  return "@ccp";
                        case 6:  return "@ccz";
                        case 7:  return "@ccs";
                        default: return "@cco";
                    }
                } };
                const auto symbol{ [ & ]( const symbolic::id_t id ) { return m_arena.at( id ).m_symbol; } };

                // an instruction without results changes the state of the processor
                if ( e.m_writes.empty( ) ) {
                    std::ignore = m_code.compute( e.m_code, { }, { } );
                    return;
                }

                // its results are not used
                if ( std::ranges::none_of( e.m_writes, [ & ]( const auto& w ) {
                         return m_symbols.contains( symbol( w.m_value[ 0 ] ) )
                             || ( w.m_where == xmm && m_symbols.contains( symbol( w.m_value[ 1 ] ) ) );
                     } ) )
                    return;

                auto* const word{ m_code.type( 64 ) };
                auto* const both{ llvm::FixedVectorType::get( word, 2 ) };

                std::vector< std::pair< std::string, llvm::Value* > > in{ };
                std::vector< std::pair< std::string, llvm::Type* > >  out{ };

                in.reserve( e.m_reads.size( ) );

                for ( const auto& r : e.m_reads ) {
                    auto* value{ m_code.as( values.value( r.m_value[ 0 ] ), 64 ) };

                    if ( r.m_where == xmm )
                        value = m_code.whole( { value, m_code.as( values.value( r.m_value[ 1 ] ), 64 ) } );

                    in.emplace_back( name_of( r ), value );
                }

                const auto type_of{ [ & ]( const effect_t::held_t& w ) -> llvm::Type* {
                    switch ( w.m_where ) {
                        case xmm:  return both;
                        case flag: return m_code.type( 8 );
                        case gpr:  break;
                    }

                    return word;
                } };

                out.reserve( e.m_writes.size( ) );

                for ( const auto& w : e.m_writes )
                    out.emplace_back( name_of( w ), type_of( w ) );

                const auto made{ m_code.compute( e.m_code, in, out ) };

                for ( const auto& [ w, value ] : std::views::zip( e.m_writes, made ) )
                    if ( w.m_where != xmm )
                        values.bind( symbol( w.m_value[ 0 ] ), m_code.always( value, w.m_where == flag ? 8 : 64 ) );
                    else
                        for ( const auto& [ half, name ] : std::views::zip( m_code.halves_of( value ), w.m_value ) )
                            values.bind( symbol( name ), m_code.always( half, 64 ) );
            }

            /// @brief the atomic operation for @p e, a store that also returns the old value, and its operand. none if
            ///        no instruction does this
            [[nodiscard]] std::optional< std::pair< llvm::AtomicRMWInst::BinOp, symbolic::id_t > > at_once(
                const effect_t& e ) const {
                using enum llvm::AtomicRMWInst::BinOp;

                const auto& n{ m_arena.at( e.m_value ) };
                const auto  is_other{ [ & ]( const symbolic::id_t x ) {
                    std::set< std::string > names{ };

                    m_arena.collect_symbols( x, names );

                    return !names.contains( m_arena.at( e.m_was ).m_symbol );
                } };

                if ( is_other( e.m_value ) )
                    return std::pair{ Xchg, e.m_value };

                const auto operation{ [ & ]( ) -> std::optional< llvm::AtomicRMWInst::BinOp > {
                    switch ( n.m_kind ) {
                        case symbolic::e_kind::add:     return Add;
                        case symbolic::e_kind::sub:     return Sub;
                        case symbolic::e_kind::bit_and: return And;
                        case symbolic::e_kind::bit_or:  return Or;
                        case symbolic::e_kind::bit_xor: return Xor;
                        default:                        return std::nullopt;
                    }
                }( ) };

                if ( operation && n.m_a == e.m_was && is_other( n.m_b ) )
                    return std::pair{ *operation, n.m_b };
                if ( operation && operation != Sub && n.m_b == e.m_was && is_other( n.m_a ) )
                    return std::pair{ *operation, n.m_a };

                return std::nullopt;
            }

            /// @brief a store that also returns the old value. if there is no instruction for it, a loop computes the
            ///        new value again until no other thread has changed the memory in between
            void change_at_once( c_values& values, const effect_t& e, llvm::Value* const at ) {
                const auto bits{ 8U * e.m_size };
                const auto name{ m_arena.at( e.m_was ).m_symbol };

                m_code.mark_failing( );

                if ( const auto by{ at_once( e ) } ) {
                    auto* const value{ m_code.as( values.value( by->second ), bits ) };

                    values.bind( name, m_code.always( m_code.change( by->first, value, at ), bits ) );

                    return;
                }

                auto* const first{ m_code.load( at, bits, true ) };
                auto* const from{ m_code.at( ) };
                auto* const again{ m_code.label( "again" ) };
                auto* const changed{ m_code.label( "changed" ) };

                m_code.jump( again );
                m_code.start( again );

                auto* const known{ m_code.b( ).CreatePHI( m_code.type( bits ), 2 ) };

                m_code.mark_failing( );

                const auto mark{ values.mark( ) };

                values.bind( name, m_code.always( known, bits ) );

                const auto [ was, is_known ]{
                    m_code.change_if( known, m_code.as( values.value( e.m_value ), bits ), at ) };

                known->addIncoming( first, from );
                known->addIncoming( was, m_code.at( ) );

                m_code.fork( is_known, changed, again );
                m_code.start( changed );

                // these values were computed inside the loop and are not available behind it
                values.undo( mark );
                values.bind( name, m_code.always( was, bits ) );
            }

            [[nodiscard]] llvm::Value* callee_of( c_values& values, const effect_t& e ) {
                if ( e.m_target != symbolic::k_none )
                    return pointer( values, e.m_target );

                return e.m_own ? m_code.image_at( e.m_own->value( ) )
                               : m_code.function_at( m_code.image_at( e.m_slot.value( ) ) );
            }

            [[nodiscard]] std::vector< llvm::Value* > arguments_of( c_values& values, const effect_t& e ) {
                std::vector< llvm::Value* > out{ };

                out.reserve( e.m_arguments.size( ) );

                for ( const auto a : e.m_arguments )
                    out.push_back( m_code.as( a != symbolic::k_none ? values.value( a ) : m_code.anything( 64 ), 64 ) );

                return out;
            }

            /// @brief takes over the xmm arguments of call @p e
            void take_xmms( c_values& values, const effect_t& e ) {
                for ( std::size_t k{ }; k < m_xmms.size( ); ++k )
                    if ( e.m_xmms[ k ] != symbolic::k_none )
                        m_xmms[ k ] = m_code.as( values.value( e.m_xmms[ k ] ), 64 );
            }

            void call( c_values& values, const node_t& n ) {
                const auto& e{ n.m_effect };

                const auto second{ e.m_second != symbolic::k_none ? m_arena.at( e.m_second ).m_symbol
                                                                  : std::string{ } };

                // the judge recognizes calls to functions of the program by their return address
                const c_code::callee_t callee{ .m_at           = callee_of( values, e ),
                                               .m_returns      = e.m_own.has_value( ),
                                               .m_gives_second = m_symbols.contains( second ) };
                const auto             arguments{ arguments_of( values, e ) };

                lead_to_handlers( values, n );

                // a tail call has left the function already, a cleanup step lets no exception out, and one out of a
                // handler is found by the tables of the function
                if ( e.m_unwinding.empty( )
                     && m_calling.m_ends_with_a_throw
                     && !e.m_is_end
                     && m_code.inside( ).empty( ) )
                    m_code.destroy_nothing( );

                if ( !m_floating ) {
                    take_answer( values, e, m_code.call( callee, arguments ) );
                    return;
                }

                take_xmms( values, e );

                const auto left{ m_code.call( callee, arguments, m_xmms ) };
                const auto xmm0{ left.m_xmm0 };

                take_answer( values, e, left );

                for ( std::size_t half{ }; half < xmm0.size( ); ++half )
                    values.bind( m_arena.at( e.m_xmm0[ half ] ).m_symbol, m_code.always( xmm0[ half ], 64 ) );

                // a call may destroy the other ones
                for ( std::size_t k{ 1 }; k < m_xmms.size( ); ++k )
                    if ( !e.m_kept.has_xmm( k ) )
                        m_xmms[ k ] = m_code.konst( 0, 64 );

                m_xmms.front( ) = xmm0.front( );
            }

            /// @brief takes over the results of call @p e in general-purpose registers
            void take_answer( c_values& values, const effect_t& e, const c_code::left_t& left ) {
                values.bind( m_arena.at( e.m_value ).m_symbol, m_code.always( left.m_rax, 64 ) );

                if ( left.m_second != nullptr )
                    values.bind( m_arena.at( e.m_second ).m_symbol, m_code.always( left.m_second, 64 ) );
            }

            void end( c_values& values, const node_t& n ) {
                // a cleanup step, the exception continues
                if ( n.m_trap == arch::e_trap::thrown )
                    return;

                const auto rax{ n.m_rax != symbolic::k_none ? values.value( n.m_rax ) : m_code.anything( 64 ) };

                if ( n.m_trap != arch::e_trap::none ) {
                    m_code.end_by( n.m_trap, rax );
                    return;
                }

                c_code::results_t out{ .m_rax = rax };

                if ( n.m_second != symbolic::k_none )
                    out.m_second = values.value( n.m_second );

                if ( m_calling.m_returns_floating )
                    out.m_xmm0 = xmm0_of( values, n );

                m_code.give( out );
            }

            /// @brief the value of xmm0 at the end @p n. a half is null if the function has not set it
            [[nodiscard]] c_code::vector_t xmm0_of( c_values& values, const node_t& n ) {
                c_code::vector_t out{ m_xmms.front( ), nullptr };

                for ( std::size_t half{ }; half < out.size( ); ++half )
                    if ( n.m_xmm0[ half ] != symbolic::k_none )
                        out[ half ] = m_code.as( values.value( n.m_xmm0[ half ] ), 64 );

                return out;
            }

            [[nodiscard]] llvm::Value* pointer( c_values& values, const symbolic::id_t address ) {
                return m_code.pointer( m_code.as( values.value( address ), 64 ) );
            }

            symbolic::c_arena&     m_arena;
            std::vector< place_t > m_places{ };
            c_effect_tree          m_tree; ///< a copy, with symbols for addresses
            const frame_place_t    m_frame;
            llvm::Value*           m_own{ };         ///< address of the frame, null if there is none
            c_code::given_frame_t  m_given_frame{ }; ///< effect_t::m_frame in the new code

            /// the exception handlers in the order of their numbers in the code
            std::vector< binary::catch_t > m_catches{ };
            const calling_t&               m_calling;
            bool                           m_floating{ }; ///< xmm registers may carry arguments and have to be followed
            c_code::low_xmms_t             m_xmms{ };     ///< their contents, if m_floating is set
            std::set< std::string >        m_symbols{ };  ///< all symbols that some expression uses
            c_addresses                    m_addresses;

            std::map< binary::c_address, reserve_t > m_reserved{ }; ///< by its address in the analysis

            symbolic::llvm::c_module m_module{ }; ///< has to be initialized before m_code
            c_code                   m_code;
        };

        /// @brief the part of the stack that the function uses as memory. it begins at the lowest word the function
        ///        accesses or passes to a call, rounded down to the alignment
        [[nodiscard]] frame_place_t frame_of( const c_effect_tree& tree, const frame_place_t& stack ) {
            auto       lowest{ stack.m_end };
            const auto reserved{ reserved_in( tree ) };

            const auto uses{ [ & ]( const binary::c_address at ) {
                if ( !reserved_at( reserved, at ) )
                    lowest = std::min( lowest, at );
            } };

            for ( const auto& n : tree.nodes( ) )
                if ( n.m_kind != node_t::e_kind::effect )
                    continue;
                else if ( n.m_effect.m_kind == effect_t::e_kind::call )
                    uses( n.m_effect.m_rsp + k_word );
                else if ( n.m_effect.m_in_frame )
                    uses( n.m_effect.m_at );

            return { std::max( lowest, stack.m_begin ).align_down( c_code::k_memory_alignment ), stack.m_end };
        }

    } // namespace

    std::vector< binary::catch_t > catches_of( const c_effect_tree& tree, const frame_place_t& stack ) {
        auto       out{ catches_in( tree ) };
        const auto begin{ frame_of( tree, stack ).m_begin };

        for ( const auto& n : tree.nodes( ) )
            if ( !n.m_caught.empty( ) ) {
                for ( auto& by : out )
                    by.m_object += by.m_object != 0 ? static_cast< std::uint32_t >( n.m_effect.m_frame - begin ) : 0U;

                break;
            }

        return out;
    }

    calling_t calling_of( const symbolic::c_arena& arena, c_effect_tree tree ) {
        calling_t               out{ };
        std::set< std::string > symbols{ };

        model::for_each_expression( tree, [ & ]( const symbolic::id_t& e ) { arena.collect_symbols( e, symbols ); } );

        for ( auto k{ c_emulator::k_max_arguments }; k-- > arch::c_calling_convention::k_registers; )
            if ( symbols.contains( arch::k_win64.name_of( k ) ) )
                out.m_arguments.resize( std::max( out.m_arguments.size( ), k + 1 ) );

        for ( auto k{ arch::c_calling_convention::k_registers }; k < out.m_arguments.size( ); ++k )
            if ( symbols.contains( arch::k_win64.name_of( k ) ) )
                out.m_arguments[ k ] = arch::k_win64.name_of( k );

        out.m_arguments_in_place = has_arguments_in_place( arena, std::move( tree ) );

        return out;
    }

    std::expected< symbolic::llvm::c_module, std::string > write_effects_ir(
        symbolic::c_arena&          arena,
        c_effect_tree               tree,
        const frame_place_t&        stack,
        const emulation::c_program& image,
        const std::string&          name,
        const refusal_t             refusal,
        const calling_t&            calling ) {
        model::use_wholes( arena, tree );

        const auto symbols{ symbols_of( arena, tree ) };
        const auto takes_floating{ std::ranges::any_of(
            std::views::iota( 0UZ, arch::c_calling_convention::k_registers ),
            [ & ]( const std::size_t k ) { return symbols.contains( model::xmm_name( k, 0 ) ); } ) };

        // calls need their contents restored
        auto floating{ takes_floating || model::computes_in_vectors( tree ) };
        auto as{ calling };
        auto refuses{ false };

        for ( const auto& n : tree.nodes( ) ) {
            const auto& e{ n.m_effect };

            as.m_returns_floating = as.m_returns_floating || n.m_xmm0 != model::k_no_vector;
            as.m_returns_second   = as.m_returns_second || n.m_second != symbolic::k_none;

            refuses = refuses
                   || ( n.m_kind == node_t::e_kind::decision && n.m_other == c_effect_tree::k_nowhere && !n.m_never );

            if ( n.m_kind != node_t::e_kind::effect || e.m_kind != effect_t::e_kind::call )
                continue;

            if ( e.m_slot == binary::c_rva{ } && !e.m_own && e.m_target == symbolic::k_none )
                return std::unexpected( std::format( "the image has no place for the address of {}", e.m_import ) );

            floating = floating
                    || std::ranges::any_of(
                           e.m_xmm0, [ & ]( const auto x ) { return symbols.contains( arena.at( x ).m_symbol ); } )
                    || std::ranges::any_of( e.m_xmms, []( const auto x ) { return x != symbolic::k_none; } );
        }

        if ( refuses && takes_floating )
            return std::unexpected( "it takes a floating-point value, and not all of its paths are known" );

        const auto frame{ frame_of( tree, stack ) };

        return c_effects_writer{ arena, std::move( tree ), frame, image, name, as, floating || as.m_returns_floating }
            .write( refusal );
    }

} // namespace devmp::devirt::codegen
