#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "arch/x64/memory.hpp"
#include "arch/x64/registers.hpp"
#include "binary/address.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::replay {

    /// @brief what c_run_check has found
    /// @note things the model cannot express are counted as well, like a change of memory that is atomic for other
    ///       threads
    struct verification_t {
        std::size_t                m_register_divergences{ }; ///< a register has another value than in the run
        std::size_t                m_store_divergences{ };    ///< the same for a stored byte
        std::size_t                m_lost_to_unknown{ };      ///< a register has no value any more
        std::size_t                m_path_divergences{ };     ///< a condition of the path does not hold in the run
        std::size_t                m_atomics{ };              ///< instructions that order memory for other threads
        std::size_t                m_x87{ };                  ///< instructions of the x87 stack, which is not modelled
        std::size_t                m_beyond{ };               ///< others that change what the model has no place for
        std::vector< std::string > m_first{ };                ///< descriptions of the first k_kept of them

        static constexpr std::size_t k_kept{ 8 };

        /// @brief keeps @p text if it is among the first few
        void describe( std::string text ) {
            if ( m_first.size( ) < k_kept )
                m_first.push_back( std::move( text ) );
        }

        [[nodiscard]] bool clean( ) const noexcept { return clean_as_sample( ) && m_atomics == 0 && m_x87 == 0; }

        /// @brief the same, but atomics and x87 instructions are allowed
        [[nodiscard]] bool clean_as_sample( ) const noexcept {
            return m_register_divergences == 0
                && m_store_divergences == 0
                && m_lost_to_unknown == 0
                && m_path_divergences == 0
                && m_beyond == 0;
        }
    };

    /// @brief checks a walk against the run it follows. with the inputs of the run, every register and every stored
    ///        byte must have the real value, and every assumption must hold
    class c_run_check {
    public:
        /// @param values of the symbols in the run. the walk may add some, but it never changes one
        /// @param on if false nothing is compared. what the model cannot express is counted in any case
        c_run_check( const symbolic::c_arena& arena, const symbolic::bindings_t& values, bool on );

        void enter( const std::size_t step, const std::uint64_t rva ) noexcept {
            m_step = step;
            m_rva  = rva;
        }

        [[nodiscard]] bool is_on( ) const noexcept { return m_on; }

        /// @brief compares the registers before a step
        void registers( const arch::x64::c_registers& model, const arch::gprs_t& real );

        /// @brief whether @p model and @p real are different, but have the same low half
        [[nodiscard]] bool differs_in_upper_half( symbolic::id_t model, std::uint64_t real );

        /// @brief accepts @p model for the value @p real of register @p r, without a check
        void accept( const std::size_t r, const symbolic::id_t model, const std::uint64_t real ) {
            m_checked[ r ] = model;
            m_against[ r ] = real;
        }

        /// @brief the model is certain that a branch goes to the other side
        void wrong_branch( );

        void orders_memory( );
        void uses_x87( );
        void goes_beyond( );

        /// @brief compares the byte @p cell that the model has stored at @p at with what @p access of the run wrote
        void stored_byte( binary::c_address at, const arch::x64::byte_cell_t& cell, const emulation::access_t& access );

        /// @brief only the model has stored a byte at @p at
        void stored_alone( binary::c_address at );

        /// @brief checks conditions of the path. if one does not hold in the run itself, it cannot describe its
        ///        decision
        void assumptions( std::span< const symbolic::id_t > assumed );

        /// @brief everything found, at the end of the walk
        [[nodiscard]] verification_t finish( );

    private:
        [[nodiscard]] std::optional< std::uint64_t > value_of( const symbolic::id_t e ) {
            return m_arena.evaluate( e, m_values, m_memo );
        }

        void check_register( std::size_t r, symbolic::id_t model, std::uint64_t real );

        const symbolic::c_arena&    m_arena;
        const symbolic::bindings_t& m_values;
        bool                        m_on{ };
        verification_t              m_found{ };
        std::size_t                 m_step{ };
        std::uint64_t               m_rva{ };

        /// kept for the whole walk, because neither nodes nor values change
        symbolic::c_arena::eval_memo_t m_memo{ };

        std::array< symbolic::id_t, arch::k_gpr_count > m_checked{ }; ///< the expression of the last check
        arch::gprs_t                                    m_against{ }; ///< the real value it was compared with
        std::array< bool, arch::k_gpr_count >           m_known{ };   ///< whether it had a value

        /// where a register has lost its value. junk code does that and overwrites the register soon after, so only
        /// those that never get a value again count
        std::array< std::optional< std::string >, arch::k_gpr_count > m_unknown_since{ };
    };

} // namespace devmp::devirt::replay
