#include "module.hpp"

#include <llvm/IR/LLVMContext.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/raw_ostream.h>
#include <utility>

#include "pipeline.hpp"

namespace devmp::symbolic::llvm {

    namespace lib = ::llvm;

    struct c_module::impl_t {
        lib::LLVMContext               m_context{ }; ///< has to outlive the module
        std::unique_ptr< lib::Module > m_module{ };
    };

    c_module::c_module( const std::string_view name ) : m_impl{ std::make_unique< impl_t >( ) } {
        m_impl->m_module = std::make_unique< lib::Module >( lib::StringRef{ name }, m_impl->m_context );
    }

    c_module::c_module( std::unique_ptr< impl_t > impl ) : m_impl{ std::move( impl ) } {}

    c_module::~c_module( ) = default;

    c_module::c_module( c_module&& other ) noexcept = default;

    c_module& c_module::operator=( c_module&& other ) noexcept = default;

    std::expected< c_module, std::string > c_module::parse( const std::string_view ir ) {
        auto impl{ std::make_unique< impl_t >( ) };

        return llvm::parse( ir, impl->m_context ).transform( [ & ]( std::unique_ptr< lib::Module > module ) {
            impl->m_module = std::move( module );

            return c_module{ std::move( impl ) };
        } );
    }

    lib::Module& c_module::get( ) {
        return *m_impl->m_module;
    }

    const lib::Module& c_module::get( ) const {
        return *m_impl->m_module;
    }

    lib::LLVMContext& c_module::context( ) {
        return m_impl->m_context;
    }

    std::string c_module::text( ) const {
        std::string             out{ };
        lib::raw_string_ostream to{ out };

        m_impl->m_module->print( to, nullptr );

        return out;
    }

} // namespace devmp::symbolic::llvm
