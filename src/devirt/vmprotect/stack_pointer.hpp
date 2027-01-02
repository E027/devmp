#pragma once

#include <cstdint>
#include <optional>
#include <utility>

#include "arch/registers.hpp"
#include "arch/x64/instruction.hpp"
#include "binary/address.hpp"
#include "emulation/program.hpp"

namespace devmp::devirt::vmprotect {

    /// @brief finds the native register that holds the stack pointer of the function the VM runs, and when the function
    ///        moves it. it is the register that got its value from rsp and is then moved by itself
    /// @note the VM works on the stack of the function. what it leaves there before the function takes its frame lies
    ///       in that frame afterwards, where it looks like a variable. the function has written none of it. the VM's
    ///       own data is below its stack pointer too and may be in the way of the frame. it moves that before it goes
    ///       on, so the frame is empty only from the next use of the pointer
    class c_stack_pointers {
    public:
        /// from the first address up to the second one
        using range_t = std::pair< binary::c_address, binary::c_address >;

        /// @brief the function moves its stack pointer to a value that the VM has computed
        struct set_t {
            binary::c_address m_from{ }; ///< above everything the VM had on the stack for that
            binary::c_address m_to{ };

            [[nodiscard]] bool operator==( const set_t& ) const noexcept = default;
        };

        /// @brief goes on behind @p i
        /// @param value_of the value a register, given by its number, has then
        /// @param word_at the word on the stack at an address, none if it is unknown
        /// @return set if the stack pointer has a new value. that is only certain where a handler ends, inside of one
        ///         the register may be used for anything
        std::optional< set_t > follow( const arch::x64::instruction_t& i, const auto& value_of, const auto& word_at ) {
            go_past( i );

            const auto& written{ i.m_writes.m_registers };

            // the VM also puts the pointer away and gets it back later, which only shows by the value
            if ( m_moved && written.has_gpr( *m_moved ) && m_copies.has_gpr( *m_moved ) )
                m_value = value_of( *m_moved );
            else
                for ( std::uint8_t r{ }; m_value && r < arch::k_gpr_count; ++r )
                    if ( written.has_gpr( r ) && r != arch::k_rsp && value_of( r ) == m_value )
                        m_copies |= arch::c_register_set::gpr( r );

            m_registers |= m_copies;

            // the VM works below the pointer. if rsp is above, the VM was left
            const auto rsp{ value_of( arch::k_rsp ) };

            if ( written.has_gpr( arch::k_rsp ) && rsp && m_value && *rsp >= *m_value )
                forget( );

            auto set{ m_moved && i.jumps_to_value( ) ? set_to( value_of( *m_moved ), rsp ) : std::nullopt };

            if ( set )
                set->m_from += words_used( *set, word_at ) * arch::k_word;

            return set;
        }

        /// @brief the function has taken @p memory for its frame. data of the VM may still be there
        void take( const range_t& memory ) noexcept;

        /// @brief the memory taken before, if @p i is the first instruction since then that uses the stack pointer
        std::optional< range_t > empty_from( const arch::x64::instruction_t& i ) noexcept;

        /// @brief the stack ends at @p rsp again, no frame is below it any more
        void leave( binary::c_address rsp ) noexcept;

        /// @brief for code that is called as a part of the function: the frames are the same, but no register is known
        [[nodiscard]] c_stack_pointers of_a_part( ) const noexcept {
            c_stack_pointers out{ };

            out.m_frame = m_frame;

            return out;
        }

        /// @brief the lowest address of the frames the function has taken, 0 if none is known
        [[nodiscard]] binary::c_address frame( ) const noexcept { return m_frame; }

        /// @brief keeps only what is also true for @p o
        /// @return whether less is known now
        bool meet( const c_stack_pointers& o ) noexcept;

        [[nodiscard]] bool operator==( const c_stack_pointers& ) const noexcept = default;

    private:
        /// @brief the new value of @p set was computed on the stack, from no more words than an instruction has
        ///        operands. the result is still there, or both operands of the NOR that made it
        /// @return how many words above the old pointer that took, 0 if it was not done there
        [[nodiscard]] static std::uint64_t words_used( const set_t& set, const auto& word_at ) {
            const auto is_used{ [ & ]( const std::uint64_t k ) {
                const auto held{ word_at( set.m_from + k * arch::k_word ) };

                return held == set.m_to.value( ) || held == ~set.m_to.value( );
            } };

            std::uint64_t first{ };

            while ( first < arch::x64::k_max_operands && !is_used( first ) )
                ++first;

            auto end{ first };

            while ( end < arch::x64::k_max_operands && is_used( end ) )
                ++end;

            return end != first ? end : 0;
        }

        /// @brief finds out which registers point into the stack behind @p i
        void go_past( const arch::x64::instruction_t& i ) noexcept;

        void forget( ) noexcept {
            m_moved.reset( );
            m_value.reset( );

            m_copies = { };
        }

        /// @brief a handler ends with @p value in the stack pointer of the function
        std::optional< set_t > set_to(
            std::optional< std::uint64_t > value, std::optional< std::uint64_t > rsp ) noexcept;

        /// all that point into the stack, by a copy or a computation
        arch::c_register_set           m_registers{ arch::c_register_set::gpr( arch::k_rsp ) };
        arch::c_register_set           m_copies{ }; ///< the ones that point where the moved one does, and that one
        std::optional< std::uint8_t >  m_moved{ };  ///< the register that is moved: the stack pointer of the function
        std::optional< std::uint64_t > m_value{ };  ///< what is in it
        std::optional< range_t >       m_taken{ };
        binary::c_address              m_frame{ };
    };

    /// @brief memory the function takes for its frame or gives back
    struct stack_change_t {
        c_stack_pointers::range_t m_memory{ };
        bool                      m_is_taken{ };

        [[nodiscard]] bool operator==( const stack_change_t& ) const = default;
    };

    /// @brief what @p set means for the stack if the code at @p at did it. none if nothing changes, or if that is not
    ///        the protector's code
    [[nodiscard]] std::optional< stack_change_t > stack_change(
        const emulation::c_program& image, binary::c_address at, const c_stack_pointers::set_t& set );

} // namespace devmp::devirt::vmprotect
