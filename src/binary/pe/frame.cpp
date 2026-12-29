#include "frame.hpp"

#include <algorithm>
#include <cstddef>
#include <ranges>
#include <utility>

#include "binary/pe/unwind.hpp"

namespace devmp::binary::pe {

    namespace {

        constexpr std::uint32_t k_word{ sizeof( std::uint64_t ) };
        constexpr std::uint32_t k_vector{ 2 * k_word };

        /// @brief an unwind code and what the slots behind it say
        struct step_t {
            e_unwind_operation m_operation{ };
            std::uint8_t       m_end{ };  ///< of its instruction, from the start of the function
            std::uint8_t       m_info{ }; ///< a register or a small number
            std::uint16_t      m_units{ };
            std::uint32_t      m_bytes{ };

            /// @brief how many slots it takes, 0 if it is unknown
            [[nodiscard]] std::uint32_t slots( ) const noexcept {
                using enum e_unwind_operation;

                switch ( m_operation ) {
                    case push:
                    case small:
                    case set_frame:       return 1;
                    case large:           return m_info == 0 ? 2 : 3;
                    case save:
                    case save_vector:
                    case epilogue:        return 2;
                    case save_far:
                    case save_vector_far: return 3;
                    default:              return 0;
                }
            }

            /// @brief bytes of stack it takes
            [[nodiscard]] std::uint32_t taken( ) const noexcept {
                using enum e_unwind_operation;

                switch ( m_operation ) {
                    case push:  return k_word;
                    case small: return ( m_info + 1U ) * k_word;
                    case large: return m_info == 0 ? m_units * k_word : m_bytes;
                    default:    return 0;
                }
            }
        };

        /// @brief the steps of the prologue of @p part, the last one first. none if one is unknown
        [[nodiscard]] std::optional< std::vector< step_t > > steps_of( const c_image& image, const function_t& part ) {
            const auto head{ image.read< unwind_head_t >( part.m_unwind ) };

            if ( !head )
                return std::nullopt;

            const auto            codes{ part.m_unwind + static_cast< std::uint32_t >( sizeof( *head ) ) };
            std::vector< step_t > out{ };

            for ( std::uint32_t i{ }; i < head->m_codes; ) {
                const auto at{ codes + i * k_unwind_slot };
                const auto code{ image.read< unwind_code_t >( at ) };

                if ( !code )
                    return std::nullopt;

                out.push_back(
                    { .m_operation = code->operation( ),
                      .m_end       = code->m_end,
                      .m_info      = code->info( ),
                      .m_units     = image.read< std::uint16_t >( at + k_unwind_slot ).value_or( 0 ),
                      .m_bytes     = image.read< std::uint32_t >( at + k_unwind_slot ).value_or( 0 ) } );

                const auto slots{ out.back( ).slots( ) };

                if ( slots == 0 )
                    return std::nullopt;

                i += slots;
            }

            return out;
        }

        /// @brief undoes prologues step by step and notes where everything was
        class c_unwinder {
        public:
            explicit c_unwinder( const c_image& image ) : m_image{ image } {}

            /// @brief false if the unwind data does not tell
            [[nodiscard]] bool add( const function_t& part ) {
                const auto head{ m_image.read< unwind_head_t >( part.m_unwind ) };
                const auto steps{ steps_of( m_image, part ) };

                if ( !head || !steps || !count_from( *head ) )
                    return false;

                const auto begin{ m_frame.m_base ? 0 : m_frame.m_size };

                return std::ranges::all_of( *steps, [ & ]( const step_t& s ) { return undo( s, begin ); } );
            }

            /// @brief none if there is a frame register and no step that sets it
            [[nodiscard]] std::optional< frame_t > take( ) {
                return m_frame.m_base && !m_is_set ? std::nullopt : std::optional{ std::move( m_frame ) };
            }

        private:
            /// @brief the parts have to agree on the frame register
            [[nodiscard]] bool count_from( const unwind_head_t& head ) {
                constexpr unsigned k_register{ 0xF };

                const auto base{ static_cast< std::uint8_t >( head.m_frame_register & k_register ) };

                if ( base == 0 )
                    return !m_frame.m_base;

                const auto below{ static_cast< std::uint32_t >( head.m_frame_register >> 4U ) * k_vector };

                if ( m_frame == frame_t{ } ) {
                    m_frame.m_base  = base;
                    m_frame.m_below = below;
                }

                return m_frame.m_base == base && m_frame.m_below == below;
            }

            /// @param begin where the places of this part are counted from
            [[nodiscard]] bool undo( const step_t& s, const std::uint32_t begin ) {
                using enum e_unwind_operation;

                switch ( s.m_operation ) {
                    case push:
                        if ( m_frame.m_base && !m_is_set )
                            return false;

                        m_frame.m_gprs.push_back( { s.m_info, m_frame.m_size } );
                        break;
                    case set_frame:
                        m_frame.m_size = 0;

                        m_is_set = true;
                        break;
                    case save:            m_frame.m_gprs.push_back( { s.m_info, begin + s.m_units * k_word } ); break;
                    case save_far:        m_frame.m_gprs.push_back( { s.m_info, begin + s.m_bytes } ); break;
                    case save_vector:     m_frame.m_xmms.push_back( { s.m_info, begin + s.m_units * k_vector } ); break;
                    case save_vector_far: m_frame.m_xmms.push_back( { s.m_info, begin + s.m_bytes } ); break;
                    default:              break;
                }

                m_frame.m_size += s.taken( );

                return true;
            }

            const c_image& m_image;
            frame_t        m_frame{ };
            bool           m_is_set{ }; ///< the step that sets the frame register is undone already
        };

    } // namespace

    std::optional< frame_t > frame_t::read( const c_image& image, const c_rva at ) {
        const auto* const f{ image.function_at( at ) };

        if ( f == nullptr )
            return frame_t{ };

        c_unwinder out{ image };

        for ( const auto& part : image.parts_of( *f ) )
            if ( !out.add( part ) )
                return std::nullopt;

        return out.take( );
    }

    std::vector< taking_t > prologue_of( const c_image& image, const function_t& f ) {
        std::vector< taking_t > out{ };

        for ( const auto& s : steps_of( image, f ).value_or( std::vector< step_t >{ } ) | std::views::reverse )
            if ( s.taken( ) != 0 )
                out.push_back(
                    { s.m_end, s.taken( ),
                      s.m_operation == e_unwind_operation::push ? std::optional{ s.m_info } : std::nullopt } );

        return out;
    }

} // namespace devmp::binary::pe
