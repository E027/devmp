#pragma once

#include <expected>
#include <memory>
#include <string>
#include <string_view>

namespace llvm {
    class LLVMContext;
    class Module;
} // namespace llvm

namespace devmp::symbolic::llvm {

    /// @brief a module of llvm with a context of its own, so that threads can work on different ones. whoever only
    ///        passes it on does not need llvm's headers
    class c_module {
    public:
        explicit c_module( std::string_view name = "devmp" );

        ~c_module( );

        c_module( c_module&& other ) noexcept;
        c_module& operator=( c_module&& other ) noexcept;

        c_module( const c_module& )            = delete;
        c_module& operator=( const c_module& ) = delete;

        /// @brief the module written as text in @p ir, or what llvm says is wrong with it
        [[nodiscard]] static std::expected< c_module, std::string > parse( std::string_view ir );

        [[nodiscard]] ::llvm::Module& get( );

        [[nodiscard]] const ::llvm::Module& get( ) const;

        [[nodiscard]] ::llvm::LLVMContext& context( );

        [[nodiscard]] std::string text( ) const;

    private:
        struct impl_t;

        explicit c_module( std::unique_ptr< impl_t > impl );

        std::unique_ptr< impl_t > m_impl;
    };

} // namespace devmp::symbolic::llvm
