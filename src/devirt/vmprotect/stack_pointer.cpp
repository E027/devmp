#include "stack_pointer.hpp"

#include <algorithm>

#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::c_register_set;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;
        using arch::x64::instruction_t;

        constexpr std::uint8_t k_whole{ 64 }; ///< bits

        [[nodiscard]] bool has( const c_register_set& registers, const arch::x64::register_t& r ) noexcept {
            const auto gpr{ r.gpr( ) };

            return gpr && gpr->m_bits == k_whole && registers.has_gpr( gpr->m_index );
        }

        /// @brief the general register that @p i, an instruction with two operands, replaces
        [[nodiscard]] std::optional< std::uint8_t > replaced_by( const instruction_t& i ) noexcept {
            const auto& to{ i.m_operands[ 0 ] };
            const auto  r{ i.m_operand_count == 2 && to.m_kind == e_operand_kind::reg ? to.m_register.gpr( )
                                                                                      : std::nullopt };

            return r && r->m_bits == k_whole ? std::optional{ r->m_index } : std::nullopt;
        }

        /// @brief whether the result of @p i points to the same memory as one of @p registers does
        [[nodiscard]] bool points_like( const c_register_set& registers, const instruction_t& i ) noexcept {
            const auto& to{ i.m_operands[ 0 ] };
            const auto& from{ i.m_operands[ 1 ] };

            switch ( i.m_mnemonic ) {
                case e_mnemonic::add:
                case e_mnemonic::adc: return has( registers, to.m_register ) || has( registers, from.m_register );
                case e_mnemonic::sub:
                case e_mnemonic::sbb: return has( registers, to.m_register );
                case e_mnemonic::lea: return has( registers, from.m_base ) || has( registers, from.m_index );
                case e_mnemonic::mov: return has( registers, from.m_register );
                default:              return false;
            }
        }

        /// @brief whether @p i, whose result points like @p registers do, moves the register it writes and does not
        ///        take the pointer from another one
        [[nodiscard]] bool moves_its_target( const c_register_set& registers, const instruction_t& i ) noexcept {
            const auto& to{ i.m_operands[ 0 ].m_register };
            const auto& from{ i.m_operands[ 1 ] };

            return i.m_mnemonic != e_mnemonic::mov
                && has( registers, to )
                && ( i.m_mnemonic != e_mnemonic::lea || from.m_base == to || from.m_index == to );
        }

    } // namespace

    void c_stack_pointers::go_past( const instruction_t& i ) noexcept {
        const auto r{ replaced_by( i ) };
        const auto is_pointer{ r && points_like( m_registers, i ) };
        const auto is_copy{ is_pointer && points_like( m_copies, i ) };
        const auto is_moved{ is_pointer && *r != arch::k_rsp && moves_its_target( m_registers, i ) };

        m_registers = ( m_registers - i.m_writes.m_registers ) | c_register_set::gpr( arch::k_rsp );
        m_copies    = m_copies - i.m_writes.m_registers;

        if ( is_pointer )
            m_registers |= c_register_set::gpr( *r );

        if ( is_moved && m_moved != r ) {
            m_moved  = r;
            m_copies = c_register_set::gpr( *r );
        }
        else if ( is_copy ) {
            m_copies |= c_register_set::gpr( *r );
        }
    }

    std::optional< c_stack_pointers::set_t > c_stack_pointers::set_to(
        const std::optional< std::uint64_t > value, const std::optional< std::uint64_t > rsp ) noexcept {
        // the VM is entered, and takes the end of the function's stack from rsp
        if ( m_registers.has_gpr( *m_moved ) && !m_copies.has_gpr( *m_moved ) ) {
            forget( );
            return std::nullopt;
        }

        if ( !m_value || !value || !rsp || value == m_value || *value <= *rsp )
            return std::nullopt;

        const binary::c_address to{ *value };

        if ( !emulation::c_emulator::in_stack( to ) )
            return std::nullopt;

        m_copies = c_register_set::gpr( *m_moved );

        m_registers |= m_copies;

        return set_t{ .m_from = binary::c_address{ *std::exchange( m_value, value ) }, .m_to = to };
    }

    void c_stack_pointers::take( const range_t& memory ) noexcept {
        m_taken = m_taken
                    ? range_t{ std::min( m_taken->first, memory.first ), std::max( m_taken->second, memory.second ) }
                    : memory;
        m_frame = m_frame != binary::c_address{ } ? std::min( m_frame, memory.first ) : memory.first;
    }

    void c_stack_pointers::leave( const binary::c_address rsp ) noexcept {
        if ( m_frame != binary::c_address{ } )
            m_frame = std::max( m_frame, rsp );
    }

    std::optional< c_stack_pointers::range_t > c_stack_pointers::empty_from( const instruction_t& i ) noexcept {
        // with these the VM moves its own data out of the way
        const auto is_vm_moving{ i.m_mnemonic == e_mnemonic::movs || i.m_mnemonic == e_mnemonic::stos };

        if ( !m_taken || i.m_mnemonic == e_mnemonic::lea || is_vm_moving )
            return std::nullopt;

        const auto uses_pointer{ std::ranges::any_of( i.operands( ), [ this ]( const arch::x64::operand_t& o ) {
            return o.m_kind == e_operand_kind::memory && ( has( m_copies, o.m_base ) || has( m_copies, o.m_index ) );
        } ) };

        return uses_pointer ? std::exchange( m_taken, std::nullopt ) : std::nullopt;
    }

    bool c_stack_pointers::meet( const c_stack_pointers& o ) noexcept {
        const auto before{ *this };

        m_registers = m_registers & o.m_registers;
        m_copies    = m_copies & o.m_copies;

        if ( m_moved != o.m_moved )
            m_moved.reset( );

        if ( m_value != o.m_value )
            m_value.reset( );

        if ( m_taken != o.m_taken )
            m_taken.reset( );

        m_frame = std::min( m_frame, o.m_frame );

        return *this != before;
    }

    std::optional< stack_change_t > stack_change(
        const emulation::c_program& image, const binary::c_address at, const c_stack_pointers::set_t& set ) {
        const auto  rva{ image.rva_of( at ) };
        const auto* section{ rva ? image.section_at( *rva ) : nullptr };

        if ( section == nullptr || has_usual_name( *section ) || set.m_to == set.m_from )
            return std::nullopt;

        return stack_change_t{ .m_memory   = std::minmax( { set.m_to, set.m_from } ),
                               .m_is_taken = set.m_to < set.m_from };
    }

} // namespace devmp::devirt::vmprotect
