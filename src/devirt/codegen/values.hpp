#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <llvm/IR/BasicBlock.h>
#include <llvm/IR/Value.h>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "devirt/codegen/code.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "emulation/emulator.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::codegen {

    /// a page of the analysis, which contains one buffer
    inline constexpr std::uint64_t k_page{ emulation::c_emulator::k_scratch_size };

    /// @brief the buffers with their addresses in the generated code
    struct buffers_t {
        std::span< const buffer_argument_t > m_given{ };
        std::vector< llvm::Value* >          m_bases{ }; ///< of those looked at so far
    };

    /// @brief @p address, one of the analysis, in terms of the caller's buffer. none if it is in no buffer
    [[nodiscard]] llvm::Value* buffer_address( c_code& code, const buffers_t& buffers, binary::c_address address );

    /// @brief what a read of memory is
    enum class e_reads : std::uint8_t {
        process,   ///< real memory, read only where the model reads it
        constants, ///< data that the module carries. anything outside of it has no value
    };

    /// @brief turns expressions into code where they are asked for, each once per scope. what one arm of a branch
    ///        computed is not available after it and is forgotten with undo
    class c_values {
    public:
        c_values(
            const symbolic::c_arena&        arena,
            c_code&                         code,
            e_reads                         reads,
            std::span< const c_constant_t > constants,
            image_base_t                    image = std::nullopt );

        void bind( const std::string& symbol, const value_t& value ) { m_symbols[ symbol ] = value; }

        /// @brief sets the caller's pointers. addresses in the buffers of the analysis are translated from then on
        void bind_buffers( const buffers_t& buffers ) { m_buffers = &buffers; }

        /// @brief allows divisions with e_reads::process: the code only comes to one where it has a result
        void divisions_decided( ) noexcept { m_divides = true; }

        /// @brief the same for symbols that may have been bound before. values made from the old ones are forgotten
        void bind_again( const std::map< std::string, value_t >& values );

        void unbind( const std::string& symbol ) { m_symbols.erase( symbol ); }

        /// @brief a point to go back to with undo
        [[nodiscard]] std::size_t mark( ) const { return m_made.size( ); }

        void undo( std::size_t mark );

        /// @brief why an expression could not be written, empty if all could
        [[nodiscard]] const std::string& error( ) const { return m_error; }

        value_t value( symbolic::id_t root );

        /// @brief the values of @p roots. the code refuses unless all of them are known
        std::vector< value_t > known( const std::vector< symbolic::id_t >& roots );

    private:
        const symbolic::c_arena&                      m_arena;
        c_code&                                       m_code;
        bool                                          m_divides{ }; ///< see divisions_decided
        e_reads                                       m_reads;
        std::span< const c_constant_t >               m_constants;
        image_base_t                                  m_image;
        std::vector< bool >                           m_touches{ }; ///< per node: it reads the process's memory
        std::unordered_map< std::string, value_t >    m_symbols{ };
        const buffers_t*                              m_buffers{ };
        std::unordered_map< symbolic::id_t, value_t > m_values{ };
        std::vector< symbolic::id_t >                 m_made{ }; ///< the keys of m_values, in order
        std::string                                   m_error{ };
        std::size_t                                   m_depth{ };

        /// @brief whether only the chosen arm of @p n may be computed, because one of them reads memory that may not
        ///        exist
        [[nodiscard]] bool one_arm( const symbolic::node_t& n ) const;

        /// @brief the nodes computed whenever @p root is, not computed yet
        [[nodiscard]] std::unordered_set< symbolic::id_t > always( symbolic::id_t root ) const;

        /// @brief @p n, a choice (its condition computed) of which one arm is computed. what both arms compute anyway
        ///        is computed before it, once: written in each, a chain of choices would double at every step
        value_t chosen( const symbolic::node_t& n );

        /// @brief @p x computed in a block of its own, @p block, which goes on to @p join: its part of the phi there,
        ///        and the block it comes from
        std::pair< llvm::Value*, llvm::BasicBlock* > arm(
            llvm::BasicBlock* block, symbolic::id_t x, unsigned bits, llvm::BasicBlock* join );

        value_t missing( unsigned bits, const std::string& why );

        /// @brief @p n from its operands, all computed
        value_t made( const symbolic::node_t& n );

        /// @brief whether division @p n is by a constant the processor always divides by
        [[nodiscard]] bool never_traps( const symbolic::node_t& n ) const;

        /// @brief a division. where the processor would trap it divides by one and the value counts as unknown
        value_t divided( const symbolic::node_t& n );

        value_t read( const symbolic::node_t& n );
    };

    /// @brief the arguments of @p code's function, each by its symbol
    void bind_arguments( c_values& values, c_code& code, const calling_t& calling );

} // namespace devmp::devirt::codegen
