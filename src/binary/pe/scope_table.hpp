#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/image.hpp"
#include "binary/pe/object.hpp"
#include "binary/unwinding.hpp"

namespace devmp::binary::pe {

    /// @brief whose handler reads a table, which does not tell it itself
    enum class e_scopes : std::uint8_t {
        c,           ///< __C_specific_handler
        delphi,      ///< the one of Delphi's System unit
        free_pascal, ///< Free Pascal's
    };

    inline constexpr std::array k_all_scopes{ e_scopes::c, e_scopes::delphi, e_scopes::free_pascal };

    /// @brief the try blocks of a function as three handlers have them in their tables: Windows' own for C, Delphi's
    ///        and Free Pascal's. the fields are the same, their meaning is not
    class c_scope_table {
    public:
        /// @brief the table of @p handler read as one of @p whose. none if it is not one or has a safecall block, which
        ///        is not supported
        [[nodiscard]] static std::optional< c_scope_table > read(
            const c_image& image, const handler_t& handler, e_scopes whose );

        /// @brief whether some block catches
        [[nodiscard]] bool catches( ) const noexcept;

        /// @brief the code of every __finally: a function of its own that only an exception runs
        [[nodiscard]] std::vector< c_rva > finally_blocks( ) const;

        /// @brief the code behind a block that catches everything. only Free Pascal's tables tell where it ends
        struct handling_t {
            c_rva m_begin{ };
            c_rva m_end{ };
        };

        [[nodiscard]] std::vector< handling_t > handling( ) const;

        /// @brief every place in code that it names: its blocks, their filters, and where the function goes on
        [[nodiscard]] std::vector< c_rva > places_in_code( ) const;

        /// @brief whether a catching block begins between @p begin and @p end, or goes on there
        [[nodiscard]] bool catches_in( c_rva begin, c_rva end ) const;

        /// @brief moves the handling code @p from to @p to, in another function with a table of its own
        void move_handling( const handling_t& from, c_rva to );

        /// @brief what an exception goes through that comes out of the call returning to @p at, or of the instruction
        ///        there. the frame is rsp after the prologue. none if the table does not tell enough, see
        ///        ends_only_inner
        [[nodiscard]] std::optional< std::vector< unwinding_t > > steps_after( c_rva at ) const;

    private:
        struct scope_t {
            c_rva                  m_begin{ };
            c_rva                  m_end{ };     ///< one past the last byte
            destructor_t           m_finally{ }; ///< its __finally, not there if it catches
            std::vector< catch_t > m_catches{ }; ///< in the order they are asked

            /// end of the code that handles what was caught, which begins at m_end. if another exception comes out of
            /// it the handler destroys the first one. 0 if there is no such code
            c_rva m_handled{ };

            /// it goes on in another part of the function, which is the protector's code
            bool m_goes_elsewhere{ };

            [[nodiscard]] constexpr bool contains( const c_rva at ) const noexcept {
                return at >= m_begin && at < m_end;
            }

            [[nodiscard]] bool catches_anything( ) const {
                return !m_catches.empty( ) && m_catches.front( ).takes_all( );
            }
        };

        /// @brief whether an exception at @p at ends only the blocks inside of the one that catches it. Free Pascal's
        ///        handler ends every block up to the first __finally around the place where the function goes on
        /// @note once the protector has moved that place no block is around it, and the protected program ends all of
        ///       them. the original did not, and that is what is rebuilt
        [[nodiscard]] bool ends_only_inner( c_rva at ) const;

        e_scopes               m_whose{ };
        c_rva                  m_at{ };
        std::vector< scope_t > m_scopes{ }; ///< inner ones first
    };

    /// @brief rewrites the tables a compiler made for C's handler for Delphi's, with the class where C has a filter
    ///        (catch_t::condition). false if there are none
    [[nodiscard]] bool convert_to_delphi( object::block_t& block );

    /// @brief a jump in the code of a block, as offsets
    struct jump_t {
        std::size_t m_end{ }; ///< where the next instruction begins
        std::size_t m_to{ };
    };

    /// @brief the jump at an offset of some code, none if something else is there
    using jump_at_t = std::function< std::optional< jump_t >( std::span< const std::uint8_t >, std::size_t ) >;

    /// @brief the same for Free Pascal's. behind each guarded piece of code there has to be a jump over a row of
    ///        others, one to each place where the function goes on, in the order of the blocks
    /// @param done_with name of the filter of a block that is none: the handler destroys there what was caught before
    [[nodiscard]] bool convert_to_free_pascal(
        object::block_t& block, const jump_at_t& jump_at, std::string_view done_with );

} // namespace devmp::binary::pe
