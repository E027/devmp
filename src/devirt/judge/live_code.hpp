#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

#include "binary/address.hpp"
#include "binary/pe/object.hpp"
#include "devirt/codegen/ir_writer.hpp"
#include "devirt/function/arguments.hpp"
#include "symbolic/llvm/module.hpp"

namespace devmp::devirt::judge {

    class c_live_code {
    public:
        /// @brief function @p name of @p module (devirt/codegen/compile, then binary/pe/object)
        [[nodiscard]] static std::expected< c_live_code, std::string > make(
            symbolic::llvm::c_module module, const std::string& name );

        /// @brief function @p name of the module of IR text @p ir
        [[nodiscard]] static std::expected< c_live_code, std::string > make(
            const std::string& ir, const std::string& name );

        /// @brief what code that was made for an image needs to run without that image
        struct surroundings_t {
            std::span< const codegen::c_constant_t > m_constants{ }; ///< constant data of the image, by address
            binary::c_address                        m_base{ };      ///< address of the image that they refer to
            std::size_t                              m_size{ };      ///< size of the image
            std::uint64_t                            m_refused{ }; ///< returned by a refusal, which calls the fallback
        };

        /// @brief function @p name of @p code, with exactly the bytes that go into the image
        /// @note references to the image lead to a copy that contains only constant data. the rest is filled with int3,
        ///       so that a read of anything else gives a wrong answer
        [[nodiscard]] static std::expected< c_live_code, std::string > place(
            const binary::pe::object::block_t& code, const std::string& name, const surroundings_t& around );

        /// @brief calls the code with @p arguments and returns rax. a bad pointer crashes this process
        [[nodiscard]] std::uint64_t operator( )( const function::arguments_t& arguments ) const;

        /// @brief the same, but returns none if the code faults
        [[nodiscard]] std::optional< std::uint64_t > guarded( const function::arguments_t& arguments ) const;

        [[nodiscard]] std::size_t size( ) const { return m_size; } ///< in bytes, with the data of the module

        /// @brief the copy of the image that the code refers to, for setting and reading variables and import slots.
        ///        empty if the code refers to none
        [[nodiscard]] std::span< std::uint8_t > image( ) const { return m_image; }

    private:
        struct release_t {
            void operator( )( void* block ) const;
        };

        template < std::size_t >
        using argument_t = std::uint64_t;

        template < std::size_t... K >
        static auto function_of( std::index_sequence< K... > ) -> std::uint64_t ( * )( argument_t< K >... );

        using function_t =
            decltype( function_of( std::make_index_sequence< std::tuple_size_v< function::arguments_t > >{ } ) );

        std::unique_ptr< void, release_t > m_block{ };
        std::size_t                        m_size{ };
        std::span< std::uint8_t >          m_image{ }; ///< inside m_block
        function_t                         m_function{ };
    };

    /// @brief the memory for buffers of live code. it has the same address in every process and zeros around it, so
    ///        that code depending on either gives the same answer in every run
    class c_live_page {
    public:
        /// size of the largest buffer, and of the zeros on each side of it
        static constexpr std::size_t k_max{ 0x20000 };

        /// @brief the page of this process, reserved for the caller while the result exists. @p also asks for a second
        ///        one at that address, unless it is 0
        [[nodiscard]] static std::expected< c_live_page, std::string > take(
            std::optional< binary::c_address > also = std::nullopt );

        /// @brief the address of the buffer for code that runs in @ref with
        [[nodiscard]] binary::c_address address( ) const;

        /// @brief whether the system could provide the second one
        [[nodiscard]] bool has_other( ) const { return m_other != nullptr; }

        /// @brief calls @p run with the contents of @p page placed @p shift bytes behind address, and copies them back
        ///        afterwards. both sizes are limited by k_max
        /// @param hole offset of k_hole bytes, a multiple of that size, that are inaccessible meanwhile
        /// @return false if something was written outside of the buffer
        [[nodiscard]] bool with(
            std::vector< std::uint8_t >&    page,
            const std::function< void( ) >& run,
            std::size_t                     shift = 0,
            std::optional< std::int64_t >   hole  = std::nullopt ) const;

        static constexpr std::size_t k_hole{ 0x1000 };

        /// @brief the same in the second page
        /// @pre has_other( )
        [[nodiscard]] bool with_other( std::vector< std::uint8_t >& page, const std::function< void( ) >& run ) const;

    private:
        c_live_page( std::uint8_t* const memory, std::uint8_t* const other, std::unique_lock< std::mutex > held )
            : m_memory{ memory },
              m_other{ other },
              m_held{ std::move( held ) } {}

        std::uint8_t*                  m_memory{ };
        std::uint8_t*                  m_other{ };
        std::unique_lock< std::mutex > m_held{ };
    };

} // namespace devmp::devirt::judge
