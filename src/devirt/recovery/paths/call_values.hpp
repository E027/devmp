#pragma once

#include <cstddef>
#include <map>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "devirt/recovery/paths/call_inputs.hpp"
#include "emulation/program.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::recovery {

    class c_call_values {
    public:
        /// @param runs may only grow until forget is called
        c_call_values(
            symbolic::c_arena& arena, const emulation::c_program& image, const std::vector< recorded_run_t >& runs )
            : m_arena{ arena },
              m_image{ image },
              m_runs{ runs } {}

        /// @brief @p e, an expression of the tree for piece @p piece of run @p run, in terms of the function's inputs
        ///        and of the answers and reads of that run
        [[nodiscard]] symbolic::id_t expanded( std::size_t run, std::size_t piece, symbolic::id_t e );

        /// @brief to be called when the runs are replaced
        void forget( ) {
            m_of_runs.clear( );
            m_of_pieces.clear( );
        }

    private:
        /// @brief what symbols stand for, and the expressions rebuilt with that
        struct names_t {
            std::unordered_map< std::string, symbolic::id_t >    m_names{ };
            std::unordered_map< symbolic::id_t, symbolic::id_t > m_memo{ };
        };

        /// @brief what every read and every part of a loop state is in run @p run
        /// @note a read of bytes that were read before, with no change in between, is the earlier read: no input can
        ///       give the two different values. a read of constants stays a load from its address
        [[nodiscard]] const names_t& of_run( std::size_t run );

        [[nodiscard]] symbolic::id_t constant( const model::effect_t& load, names_t& known ) const;

        symbolic::c_arena&                   m_arena;
        const emulation::c_program&          m_image;
        const std::vector< recorded_run_t >& m_runs;

        std::map< std::size_t, names_t >                           m_of_runs{ };
        std::map< std::pair< std::size_t, std::size_t >, names_t > m_of_pieces{ };
    };

} // namespace devmp::devirt::recovery
