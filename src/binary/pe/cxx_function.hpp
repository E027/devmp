#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "binary/pe/image.hpp"
#include "binary/pe/object.hpp"
#include "binary/unwinding.hpp"

namespace devmp::binary::pe {

    /// @brief what MSVC's tables tell about a function: destructors to run and handlers that catch. reads the FuncInfo
    ///        of __CxxFrameHandler3 and its packed form for __CxxFrameHandler4
    class c_cxx_function {
    public:
        enum class e_version : std::uint8_t {
            third,
            fourth,
        };

        /// @brief none if @p handler is neither of the two or its tables are not what the compiler writes
        [[nodiscard]] static std::optional< c_cxx_function > read( const c_image& image, const handler_t& handler );

        [[nodiscard]] e_version version( ) const noexcept { return m_version; }

        /// @brief the table @p tried is from, without the code ranges. none: see read
        [[nodiscard]] static std::optional< c_cxx_function > read_table( const c_image& image, const try_t& tried );

        /// @brief false if the function has an exception specification, which is not supported
        [[nodiscard]] bool is_supported( ) const noexcept { return m_supported; }

        [[nodiscard]] bool catches( ) const noexcept { return !m_tries.empty( ); }

        /// @brief whether it describes a catch handler, which has a table of its own
        [[nodiscard]] bool describes_handler( ) const noexcept { return m_describes_handler; }

        /// @brief whether @p part has code of a try block outside of all handlers. handlers are listed as functions
        ///        too, with the table of the function they belong to
        [[nodiscard]] bool has_try_code( const function_t& part ) const;

        /// @brief whether @p part has code of a handler. code of the try block can be missing: if nothing in it throws
        ///        the compiler lists none
        [[nodiscard]] bool has_handler_code( const function_t& part ) const;

        [[nodiscard]] std::vector< destructor_t > destructors( ) const;

        [[nodiscard]] std::vector< c_rva > handlers( ) const;

        /// @brief every place in code that its tables name: handlers, destructors and where a state begins
        [[nodiscard]] std::vector< c_rva > places_in_code( ) const;

        /// @brief whether a throw that gets here ends the program
        [[nodiscard]] bool is_noexcept( ) const noexcept { return m_noexcept; }

        /// @brief whether destructors also run for exceptions of the processor (/EHa), not only for a throw
        [[nodiscard]] bool is_asynchronous( ) const noexcept { return m_asynchronous; }

        /// @brief what an exception goes through that comes out of the call returning to @p at. the frame is rsp after
        ///        the prologue
        [[nodiscard]] std::vector< unwinding_t > steps_after( c_rva at ) const;

        /// @brief the same for an exception out of a handler of try block @p index
        [[nodiscard]] std::vector< unwinding_t > steps_out_of( std::uint32_t index ) const;

        /// @brief how many handlers @p at is nested in
        [[nodiscard]] std::size_t depth_at( c_rva at ) const;

    private:
        /// @brief what is alive in a part of the function: the object to destroy next and the state after that
        struct state_t {
            std::int32_t m_next{ };
            destructor_t m_destructor{ }; ///< not there: nothing
        };

        /// @brief a try block is the states m_low to m_high, its handlers are the ones up to m_last
        struct try_block_t {
            std::int32_t           m_low{ };
            std::int32_t           m_high{ };
            std::int32_t           m_last{ };
            std::vector< catch_t > m_catches{ };
        };

        struct place_t {
            c_rva        m_begin{ };
            std::int32_t m_state{ };
        };

        static constexpr std::int32_t k_nothing{ -1 }; ///< the state in which nothing has to be destroyed

        /// @brief tries version 3 first, which has a magic number
        [[nodiscard]] static std::optional< c_cxx_function > read_any(
            const c_image& image, c_rva at, const function_t& function );

        [[nodiscard]] static std::optional< c_cxx_function > read_third( const c_image& image, c_rva at );

        [[nodiscard]] static std::optional< c_cxx_function > read_fourth(
            const c_image& image, c_rva at, const function_t& function );

        [[nodiscard]] bool read_packed_states( const c_image& image, c_rva at );
        [[nodiscard]] bool read_packed_tries( const c_image& image, c_rva at );
        [[nodiscard]] bool read_packed_catches( const c_image& image, c_rva at, std::vector< catch_t >& out ) const;
        [[nodiscard]] bool read_packed_places( const c_image& image, c_rva at, const function_t& function );

        /// @brief whether states and places make sense
        [[nodiscard]] bool is_sound( const c_image& image ) const;

        [[nodiscard]] bool has_sound_tries( const c_image& image ) const;

        [[nodiscard]] std::int32_t state_at( c_rva at ) const;

        [[nodiscard]] std::size_t depth_of( std::int32_t state ) const;

        /// @brief from @p state outwards
        [[nodiscard]] std::vector< unwinding_t > steps_from( std::int32_t state ) const;

        c_rva                      m_table{ };    ///< where it was read from
        c_rva                      m_function{ }; ///< see try_t
        std::vector< state_t >     m_states{ };
        std::vector< try_block_t > m_tries{ };  ///< inner ones first
        std::vector< place_t >     m_places{ }; ///< in order
        e_version                  m_version{ };
        bool                       m_supported{ };
        bool                       m_describes_handler{ };
        bool                       m_asynchronous{ };
        bool                       m_noexcept{ };
    };

    /// @brief makes the function in @p block end the program if something is thrown out of it. false if it has no
    ///        tables of version 3
    [[nodiscard]] bool make_noexcept( object::block_t& block );

    /// @brief fills in the handlers of @p block, whose compiler was given an index into @p catches where the way of
    ///        catching goes. the object goes m_object bytes into the memory named there. false if there are no tables
    ///        of version 3
    [[nodiscard]] bool fill_in_catches( object::block_t& block, std::span< const catch_t > catches );

    /// @brief turns tables of version 3 into version 4, false if there are none
    [[nodiscard]] bool convert_to_fourth_version( object::block_t& block );

} // namespace devmp::binary::pe
