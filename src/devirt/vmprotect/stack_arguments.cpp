#include "stack_arguments.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;
        using arch::x64::instruction_t;
        using arch::x64::operand_t;

        /// how far each register points above the stack pointer at the entry, none if that is unknown
        using places_t = std::array< std::optional< std::int64_t >, arch::k_gpr_count >;

        class c_walk {
        public:
            c_walk( const emulation::c_program& image, const c_no_return& no_return )
                : m_image{ image },
                  m_no_return{ no_return } {}

            [[nodiscard]] std::optional< std::size_t > run( const binary::c_rva begin ) {
                constexpr std::size_t k_max_instructions{ 20'000 };

                places_t entry{ };
                entry[ arch::k_rsp ] = 0;
                come_to( begin, entry );

                for ( std::size_t n{ }; !m_to_do.empty( ) || look_behind_a_table( ); ++n ) {
                    if ( n > k_max_instructions || m_lost )
                        return std::nullopt;

                    const auto rva{ m_to_do.back( ) };

                    m_to_do.pop_back( );

                    if ( !step( rva ) )
                        return std::nullopt;
                }

                const auto is_variadic{ m_points_home && m_keeps_last };

                return m_lost || is_variadic ? std::nullopt : std::optional{ m_taken };
            }

        private:
            /// @brief a jump through a table: the function it is in, and the registers there
            struct table_t {
                binary::pe::function_t m_function{ };
                places_t               m_places{ };
            };

            /// @brief a jump through a table goes to code of its function that nothing else leads to. adds the first
            ///        such place to the ones to look at, false if there is none left
            [[nodiscard]] bool look_behind_a_table( ) {
                while ( !m_tables.empty( ) ) {
                    const auto [ function, places ]{ m_tables.back( ) };

                    for ( auto at{ function.m_begin }; at < function.m_end; ) {
                        const auto i{ instruction_at( m_image, at ) };

                        if ( !i ) {
                            m_lost = true;
                            return true;
                        }

                        if ( !m_seen.contains( at ) && i->m_mnemonic != e_mnemonic::nop ) {
                            come_to( at, places );
                            return true;
                        }

                        at = at + i->m_length;
                    }

                    m_tables.pop_back( );
                }

                return false;
            }

            /// @brief remembers the jump at @p rva as one through a table. false if no listed function has it
            [[nodiscard]] bool jump_by_table( const binary::c_rva rva, const places_t& places ) {
                const auto* const f{ m_image.pe( ).function_at( rva ) };

                if ( f == nullptr )
                    return false;

                m_tables.push_back( { *f, places } );

                return true;
            }

            /// @brief another way comes to @p at. a register that differs from the ways before is unknown there
            /// @note compiled code has the stack pointer and the frame pointer at the same distance on every way. if
            ///       they differ, one of the ways is not real, and arguments might be missed
            void come_to( const binary::c_rva at, const places_t& places ) {
                const auto [ seen, is_new ]{ m_seen.emplace( at, places ) };
                auto changed{ is_new };

                for ( std::size_t r{ }; r < places.size( ); ++r )
                    if ( auto& before{ seen->second[ r ] }; before && before != places[ r ] ) {
                        m_lost  = m_lost || r == arch::k_rsp || r == arch::k_rbp || *before >= 0;
                        changed = true;

                        before.reset( );
                    }

                if ( changed )
                    m_to_do.push_back( at );
            }

            /// @brief false if the function cannot be understood
            [[nodiscard]] bool step( const binary::c_rva rva ) {
                const auto i{ program_instruction_at( m_image, rva ) };

                if ( !i )
                    return false;

                auto places{ m_seen.at( rva ) };

                for ( const auto& op : i->operands( ) )
                    if ( op.m_kind == e_operand_kind::memory && !look_at( *i, op, places ) )
                        return false;

                const auto next{ rva + i->m_length };
                const auto to{ target_of( *i, next ) };

                // a virtual function shows nothing here
                if ( to && goes_into_vm( *i, *to ) )
                    return false;

                // a jump through a pointer with the stack as it was at the entry goes to another function, with the
                // same arguments
                if ( i->m_flow == e_control_flow::unconditional_branch && !to )
                    return i->m_operands[ 0 ].m_kind == e_operand_kind::reg
                        && places[ arch::k_rsp ] != std::int64_t{ }
                        && jump_by_table( rva, places );

                if ( to && i->m_flow != e_control_flow::call )
                    come_to( *to, places );

                if ( !goes_on( *i ) || ( i->m_flow == e_control_flow::call && m_no_return.ends_in( *i, next ) ) )
                    return true;

                move( *i, places );
                come_to( next, places );

                return true;
            }

            /// @brief whether @p i goes into the VM by going to @p to. some do it by a call, and behind it is no code
            [[nodiscard]] bool goes_into_vm( const instruction_t& i, const binary::c_rva to ) const {
                return is_protector_code( m_image, to )
                    || ( i.m_flow == e_control_flow::call
                         && !may_be_function( m_image, to )
                         && leads_to_vm( m_image, to ) );
            }

            /// @brief notes the argument that @p i accesses by its memory operand @p op. false if it takes the address
            ///        of one, or uses some element of an array of them
            [[nodiscard]] bool look_at( const instruction_t& i, const operand_t& op, const places_t& places ) {
                constexpr auto k_home{ static_cast< std::int64_t >( arch::c_calling_convention::k_slot ) };
                constexpr auto k_first{ static_cast< std::int64_t >( arch::k_win64.stack_begin( ) ) };

                const auto from{ place_of( op, places ) };
                const auto base{ op.m_base.gpr( ) };
                const auto size{ op.m_size / 8 };

                // the frame has a size that only a run shows. what is written at its bottom are arguments of calls the
                // function makes, but what is read may be one of its own
                if ( !from && base && base->m_index == arch::k_rsp )
                    return i.m_mnemonic == e_mnemonic::lea
                        || ( i.m_mnemonic == e_mnemonic::mov && &op == i.m_operands.data( ) );

                if ( !from || *from + size <= k_home )
                    return true;

                if ( op.m_index.is_valid( ) || op.m_size == 0 )
                    return *from < k_home;

                // a pointer to the home of the register arguments only goes on to those on the stack in a variadic
                // function, and that stores the last register there first
                if ( i.m_mnemonic == e_mnemonic::lea ) {
                    m_points_home = m_points_home || *from >= k_home;
                    return *from < k_first;
                }

                m_keeps_last = m_keeps_last || ( *from == k_first - k_home && is_last_argument( i.m_operands[ 1 ] ) );

                if ( const auto last{ *from + size - 1 }; last >= k_first )
                    m_taken =
                        std::max( m_taken, arch::k_win64.argument_at( static_cast< std::uint64_t >( last ) ) + 1 );

                return true;
            }

            /// @brief whether @p op is the last register an argument is passed in
            [[nodiscard]] static bool is_last_argument( const operand_t& op ) {
                constexpr auto k_last{ arch::k_win64.register_of( arch::c_calling_convention::k_registers - 1 ) };

                const auto r{ op.m_kind == e_operand_kind::reg ? op.m_register.gpr( ) : std::nullopt };

                return r && r->m_index == k_last;
            }

            [[nodiscard]] static std::optional< std::int64_t > place_of( const operand_t& op, const places_t& places ) {
                const auto base{ op.m_base.gpr( ) };

                return base ? places[ base->m_index ].transform(
                                  [ &op ]( const std::int64_t p ) { return p + op.m_displacement; } )
                            : std::nullopt;
            }

            /// @brief makes @p places those behind @p i
            static void move( const instruction_t& i, places_t& places ) {
                const auto pushed{ pushed_by( i ) };
                const auto to{ i.m_operands[ 0 ].m_register.gpr( ) };
                const auto result{ result_of( i, places ) };
                auto       rsp{ places[ arch::k_rsp ] };

                if ( pushed && rsp )
                    *rsp -= *pushed;

                for ( std::size_t r{ }; r < places.size( ); ++r )
                    if ( i.m_writes.m_registers.has_gpr( r )
                         || ( i.m_flow == e_control_flow::call && arch::k_win64.volatiles( ).has_gpr( r ) ) )
                        places[ r ].reset( );

                if ( pushed )
                    places[ arch::k_rsp ] = rsp;

                if ( to && result )
                    places[ to->m_index ] = result;
            }

            /// @brief where the first operand of @p i points then, if it is a register and known to point to the stack
            [[nodiscard]] static std::optional< std::int64_t > result_of(
                const instruction_t& i, const places_t& places ) {
                constexpr std::uint8_t k_whole{ 64 };

                const auto& to{ i.m_operands[ 0 ] };
                const auto& from{ i.m_operands[ 1 ] };

                if ( i.m_operand_count < 2 || to.m_kind != e_operand_kind::reg || i.m_operand_bits != k_whole )
                    return std::nullopt;

                const auto source{ from.m_kind == e_operand_kind::reg ? from.m_register.gpr( ) : std::nullopt };

                if ( i.m_mnemonic == e_mnemonic::mov && source )
                    return places[ source->m_index ];
                if ( i.m_mnemonic == e_mnemonic::lea && !from.m_index.is_valid( ) )
                    return place_of( from, places );

                const auto before{
                    to.m_register.gpr( ).and_then( [ & ]( const auto& r ) { return places[ r.m_index ]; } ) };

                if ( !before || from.m_kind != e_operand_kind::immediate )
                    return std::nullopt;

                switch ( i.m_mnemonic ) {
                    case e_mnemonic::add: return *before + from.m_immediate;
                    case e_mnemonic::sub: return *before - from.m_immediate;
                    default:              return std::nullopt;
                }
            }

            const emulation::c_program& m_image;
            const c_no_return&          m_no_return;

            std::map< binary::c_rva, places_t > m_seen{ }; ///< before each instruction
            std::vector< binary::c_rva >        m_to_do{ };
            std::vector< table_t >              m_tables{ };
            std::size_t                         m_taken{ arch::c_calling_convention::k_registers };
            bool                                m_points_home{ }; ///< it takes an address in the home of the registers
            bool                                m_keeps_last{ };  ///< it stores the last register argument there
            bool                                m_lost{ };
        };

    } // namespace

    std::optional< std::size_t > arguments_taken(
        const emulation::c_program& image, const binary::c_rva at, const c_no_return& no_return ) {
        return c_walk{ image, no_return }.run( at );
    }

} // namespace devmp::devirt::vmprotect
