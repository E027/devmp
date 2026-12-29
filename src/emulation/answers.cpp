#include "answers.hpp"

#include "random.hpp"

namespace devmp::emulation {

    answer_t any_answer( const std::string_view name, const std::size_t index ) noexcept {
        constexpr std::uint64_t k_address{
            0x0000'3FFF'FFFF'FFF0 }; // in user space, aligned like memory from an allocator

        std::uint64_t h{ 0xCBF2'9CE4'8422'2325ULL }; // FNV-1a

        for ( const char c : name )
            h = ( h ^ static_cast< std::uint8_t >( c ) ) * 0x100'0000'01B3ULL;

        const c_random numbers{ h };
        const c_random seconds{ ~h };

        return { .m_rax    = numbers.peek( 3 * index ) & k_address,
                 .m_second = seconds.peek( index ),
                 .m_xmm0   = { numbers.peek( 3 * index + 1 ), numbers.peek( 3 * index + 2 ) } };
    }

} // namespace devmp::emulation
