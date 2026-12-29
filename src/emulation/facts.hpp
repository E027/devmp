#pragma once

#include <map>
#include <memory>
#include <mutex>
#include <typeindex>

namespace devmp::emulation {

    /// @brief results that hold for a whole program, one of each type. a program never changes, so each is worked out
    ///        once
    class c_facts {
    public:
        /// @brief calls @p make the first time, other threads wait for it. the result must not refer to the program,
        ///        which may be moved
        template < class Fact, class Make >
        [[nodiscard]] std::shared_ptr< const Fact > get( const Make& make ) {
            const std::scoped_lock lock{ m_mutex };

            auto& fact{ m_facts[ typeid( Fact ) ] };

            if ( fact == nullptr )
                fact = std::make_shared< const Fact >( make( ) );

            return std::static_pointer_cast< const Fact >( fact );
        }

    private:
        std::mutex                                                 m_mutex{ };
        std::map< std::type_index, std::shared_ptr< const void > > m_facts{ };
    };

} // namespace devmp::emulation
