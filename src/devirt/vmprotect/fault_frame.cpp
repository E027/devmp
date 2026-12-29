#include "fault_frame.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <tuple>
#include <utility>
#include <vector>

#include "arch/registers.hpp"
#include "binary/bytes.hpp"
#include "binary/pe/cxx_function.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::k_word;
        using emulation::c_emulator;
        using emulation::fault_frame_t;

        /// @brief the scratch memory of a run of the handler. every word of the VM's frame has a mark that tells which
        ///        one it is and is a good stack pointer too
        class c_marked_stack {
        public:
            c_marked_stack( ) : m_bytes( k_context + c_emulator::k_scratch_size ) {
                for ( std::uint64_t i{ }; i < k_words; ++i )
                    put( k_frame + i * k_word, mark( i ) );

                // whatever register the handler looks up in the context points to readable memory
                for ( std::uint64_t i{ }; i < c_emulator::k_scratch_size; i += k_word )
                    put( k_context + i, address( k_frame ) );
            }

            [[nodiscard]] std::span< std::uint8_t > bytes( ) noexcept { return m_bytes; }

            /// @brief what the system calls the @p handler of the VM with, for an exception at @p place
            [[nodiscard]] std::array< std::uint64_t, 4 > arguments(
                const emulation::c_program&  image,
                const binary::c_address      place,
                const binary::pe::handler_t& handler ) {
                // a DISPATCHER_CONTEXT. the entry of the function and the target of an unwinding are not needed
                const std::array< std::uint64_t, 8 > dispatcher{ place.value( ),
                                                                 image.base( ).value( ),
                                                                 0,
                                                                 address( k_frame ),
                                                                 0,
                                                                 address( k_context ),
                                                                 image.address_of( handler.m_code ).value( ),
                                                                 image.address_of( handler.m_data ).value( ) };

                for ( std::size_t i{ }; i < dispatcher.size( ); ++i )
                    put( k_dispatcher + i * k_word, dispatcher[ i ] );

                return { address( k_context ), address( k_frame ), address( k_context ), address( k_dispatcher ) };
            }

            /// @brief what the handler has taken, after the run. it has pushed the return address to where the stack
            ///        pointer of the function was, and moved saved registers to where the unwind data wants them
            [[nodiscard]] std::optional< fault_frame_t > taken( ) const {
                auto out{ pushed( ) };

                for ( std::uint64_t i{ }; out && i < k_words; ++i ) {
                    const auto from{ word_marked( read( k_frame + i * k_word ) ) };

                    if ( !from )
                        return std::nullopt;

                    if ( *from != i )
                        out->m_moved.emplace( i * k_word, *from * k_word );
                }

                return out;
            }

        private:
            /// @brief the word that was pushed and where, none unless there is exactly one
            [[nodiscard]] std::optional< fault_frame_t > pushed( ) const {
                std::optional< fault_frame_t > out{ };

                for ( std::uint64_t i{ }; i < k_words; ++i ) {
                    const auto value{ read( i * k_cell ) };

                    if ( value == 0 )
                        continue;

                    const auto from{ word_marked( value ) };

                    if ( out || !from )
                        return std::nullopt;

                    out = { .m_place = *from * k_word, .m_rsp = i * k_word };
                }

                return out;
            }

            static constexpr std::uint64_t k_words{ 128 }; ///< of the frame, far more than the VM has registers

            // a push through the mark of a word goes to a cell of its own. all cells are below the frame, because the
            // handler fills the stack from the pushed word up to the frame
            static constexpr std::uint64_t k_cell{ std::uint64_t{ 2 } * k_word };
            static constexpr std::uint64_t k_frame{ k_words * k_cell };
            static constexpr std::uint64_t k_dispatcher{ k_frame + k_words * k_word };
            static constexpr std::uint64_t k_context{ c_emulator::k_scratch_stride };

            [[nodiscard]] static std::uint64_t address( const std::uint64_t offset ) {
                return ( c_emulator::k_scratch + offset ).value( );
            }

            /// @brief what word @p i of the frame holds: the end of its cell
            [[nodiscard]] static std::uint64_t mark( const std::uint64_t i ) { return address( i * k_cell + k_word ); }

            /// @brief the word of the frame that @p value is the mark of
            [[nodiscard]] static std::optional< std::uint64_t > word_marked( const std::uint64_t value ) {
                const auto i{ ( value - mark( 0 ) ) / k_cell };

                return i < k_words && mark( i ) == value ? std::optional{ i } : std::nullopt;
            }

            [[nodiscard]] std::uint64_t read( const std::uint64_t offset ) const {
                return binary::read< std::uint64_t >( m_bytes, offset ).value_or( 0 );
            }

            void put( const std::uint64_t offset, const std::uint64_t value ) {
                std::ignore = binary::write( std::span{ m_bytes }, offset, value );
            }

            std::vector< std::uint8_t > m_bytes;
        };

    } // namespace

    std::optional< fault_frame_t > c_fault_frames::at( const binary::c_address address ) {
        const std::scoped_lock lock{ m_mutex };

        const auto [ known, is_new ]{ m_known.try_emplace( address ) };

        if ( is_new )
            known->second = find( address );

        return known->second;
    }

    std::optional< binary::pe::handler_t > c_fault_frames::handler_at( const binary::c_address address ) const {
        const auto at{ m_image.rva_of( address ) };
        const auto begin{ at ? m_image.function_begin( *at ) : std::nullopt };
        const auto out{ begin ? m_image.handler_of( *begin ) : std::nullopt };

        // the handler of the VM is in the same section as the VM. all other functions have one of the compiler, even if
        // the protector has left pieces of its own in them
        const auto* const section{ out ? m_image.section_at( out->m_code ) : nullptr };

        if ( section == nullptr || section != m_image.section_at( *at ) || has_usual_name( *section ) )
            return std::nullopt;

        // the handler of a virtual function may have been moved there as well. it belongs to the code next to the VM
        // and reads the tables of the function. what the entry names as its code is bytecode
        return binary::pe::c_cxx_function::read( m_image.pe( ), *out ) ? std::nullopt : out;
    }

    std::optional< fault_frame_t > c_fault_frames::find( const binary::c_address address ) {
        constexpr std::uint64_t k_max_steps{ 100'000'000 }; ///< it searches a list of the VM's instructions

        const auto handler{ handler_at( address ) };

        if ( !handler )
            return std::nullopt;

        if ( !m_emulator )
            m_emulator.emplace( m_image, emulation::e_call_mode::oracle );

        c_marked_stack stack{ };
        const auto     run{ m_emulator->call(
            handler->m_code, stack.arguments( m_image, address, *handler ), k_max_steps, stack.bytes( ) ) };

        return run ? stack.taken( ) : std::nullopt;
    }

} // namespace devmp::devirt::vmprotect
