#include "no_return.hpp"

#include <algorithm>
#include <cstdint>
#include <format>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/x64/decoder.hpp"
#include "binary/windows/exception.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"
#include "emulation/emulator.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;
        using arch::x64::instruction_t;

        [[nodiscard]] bool goes_through_memory( const instruction_t& i ) noexcept {
            return i.m_operands[ 0 ].m_kind == e_operand_kind::memory;
        }

        [[nodiscard]] std::string own_name( const binary::c_rva at ) {
            return std::format( "{}{:x}", emulation::k_own_prefix, at );
        }

        /// @brief whether the second argument register has windows::k_noncontinuable behind @p i, @p before tells the
        ///        same for the place before it. RaiseException takes its flags there
        [[nodiscard]] bool is_final_after( const instruction_t& i, const bool before ) {
            const auto flags{ arch::k_win64.register_of( 1 ) };

            if ( i.m_flow != e_control_flow::call && !i.m_writes.m_registers.has_gpr( flags ) )
                return before;

            const auto& from{ i.m_operands[ 1 ] };

            return i.m_mnemonic == e_mnemonic::mov
                && from.m_kind == e_operand_kind::immediate
                && ( static_cast< std::uint64_t >( from.m_immediate ) & binary::windows::k_noncontinuable ) != 0;
        }

        class c_search {
        public:
            explicit c_search( const emulation::c_program& image ) : m_image{ image }, m_called{ image } {}

            [[nodiscard]] std::set< std::string > run( ) && {
                std::map< binary::c_rva, body_t > bodies{ };

                for ( const auto& f : m_image.functions( ) )
                    if ( is_program_code( m_image, f.m_begin ) && m_image.is_called_at( f.m_begin ) )
                        bodies.emplace( f.m_begin, body_of( f.m_begin ) );

                // to a fixed point: a function that calls one of them ends there and may be the next. the first round
                // is needed even if none is known yet, a function that never leaves its loop is one without any call
                std::set< std::string > done{ };

                do {
                    const auto known{ m_names };

                    for ( auto& [ begin, body ] : bodies )
                        if ( std::ranges::any_of( body.m_calls, [ & ]( const auto& called ) {
                                 return known.contains( called ) && !done.contains( called );
                             } ) )
                            body = body_of( begin );

                    for ( const auto& [ begin, body ] : bodies )
                        if ( !body.m_returns )
                            m_names.insert( name_of( begin ).value_or( own_name( begin ) ) );

                    done = known;
                } while ( done.size( ) != m_names.size( ) );

                for ( const auto& [ jump, import ] : m_jumps )
                    if ( m_names.contains( import ) )
                        m_names.insert( own_name( jump ) );

                return std::move( m_names );
            }

        private:
            struct body_t {
                std::set< std::string > m_calls{ };
                bool                    m_returns{ }; ///< or ends in something that may
            };

            struct place_t {
                binary::c_rva m_at{ };
                bool          m_is_final{ }; ///< see is_final_after

                [[nodiscard]] auto operator<=>( const place_t& ) const noexcept = default;
            };

            struct walk_t {
                binary::c_rva           m_begin{ };
                body_t                  m_body{ };
                std::vector< place_t >  m_to_do{ };
                std::set< std::string > m_last{ }; ///< called with nothing behind the call
            };

            /// @brief goes through the function at @p begin, whose calls end where they go to a function known not to
            ///        return. adds the functions found by nothing following their call
            [[nodiscard]] body_t body_of( const binary::c_rva begin ) {
                constexpr std::size_t k_max_instructions{ 20'000 };

                walk_t              walk{ .m_begin = begin, .m_to_do = { { .m_at = begin } } };
                std::set< place_t > seen{ };

                while ( !walk.m_to_do.empty( ) ) {
                    const auto place{ walk.m_to_do.back( ) };

                    walk.m_to_do.pop_back( );

                    if ( !seen.insert( place ).second )
                        continue;

                    const auto i{ seen.size( ) <= k_max_instructions ? program_instruction_at( m_image, place.m_at )
                                                                     : std::nullopt };

                    // the way into the VM is no compiled code, and behind it is only filling
                    if ( !i || goes_to_vm( *i, place.m_at + i->m_length ) )
                        return { .m_returns = true };

                    if ( i->m_flow == e_control_flow::call )
                        look_at_call( walk, *i, place );
                    else if ( !is_trap( place.m_at, *i ) )
                        look_past( walk, *i, { place.m_at + i->m_length, is_final_after( *i, place.m_is_final ) } );
                }

                m_names.merge( walk.m_last );

                return std::move( walk.m_body );
            }

            [[nodiscard]] bool goes_to_vm( const instruction_t& i, const binary::c_rva next ) const {
                const auto to{ target_of( i, next ) };

                // a compiler only calls the beginnings of functions, virtual ones too
                if ( to
                     && i.m_flow == e_control_flow::call
                     && is_program_code( m_image, *to )
                     && m_image.function_begin( *to ) )
                    return !m_image.is_called_at( *to );

                return to && leads_to_vm( m_image, *to );
            }

            void look_at_call( walk_t& walk, const instruction_t& i, const place_t& place ) {
                constexpr std::string_view k_raises{ "RaiseException" };

                const auto next{ place.m_at + i.m_length };
                const auto called{ called_by( i, next ) };

                if ( called == k_raises && place.m_is_final )
                    return;

                if ( is_followed_by_nothing( next, place.m_at ) ) {
                    if ( called )
                        walk.m_last.insert( *called );

                    return;
                }

                if ( called )
                    walk.m_body.m_calls.insert( *called );

                if ( !called || !m_names.contains( *called ) )
                    walk.m_to_do.push_back( { .m_at = next } );
            }

            /// @brief goes on behind any other instruction @p i, with @p next behind it
            void look_past( walk_t& walk, const instruction_t& i, const place_t& next ) {
                if ( i.m_flow == e_control_flow::none || i.m_flow == e_control_flow::conditional_branch )
                    walk.m_to_do.push_back( next );

                if ( i.m_flow == e_control_flow::none )
                    return;

                const auto to{ target_of( i, next.m_at ) };

                if ( to
                     && is_program_code( m_image, *to )
                     && ( *to == walk.m_begin || !m_image.is_called_at( *to ) ) ) {
                    walk.m_to_do.push_back( { *to, next.m_is_final } );
                    return;
                }

                // it ends in another function
                const auto called{ to ? name_of( *to ) : std::nullopt };

                if ( called )
                    walk.m_body.m_calls.insert( *called );

                walk.m_body.m_returns = walk.m_body.m_returns || !called || !m_names.contains( *called );
            }

            /// @brief whether the function that has the call at @p call ends at @p at, right behind the call, with
            ///        nothing but padding
            /// @note that may be another function than the one the walk began in, compilers move code that seldom runs
            [[nodiscard]] bool is_followed_by_nothing( const binary::c_rva at, const binary::c_rva call ) const {
                constexpr std::uint32_t k_max_padding{ 32 };

                for ( auto next{ at }; next.value( ) < at.value( ) + k_max_padding; ) {
                    if ( m_image.whole_function_begin( next ) != m_image.whole_function_begin( call ) )
                        return true;

                    const auto i{ instruction_at( m_image, next ) };

                    if ( !i || ( i->m_mnemonic != e_mnemonic::nop && !is_trap( next, *i ) ) )
                        return false;

                    next = next + i->m_length;
                }

                return false;
            }

            /// @brief whether @p i ends the program by itself
            [[nodiscard]] bool is_trap( const binary::c_rva at, const instruction_t& i ) const {
                return arch::x64::trap_of( m_image.mapped( ).subspan( at.value( ), i.m_length ) ) != arch::e_trap::none;
            }

            /// @brief as c_called_names does it, but remembers jumps to imports on the way
            [[nodiscard]] std::optional< std::string > name_of( const binary::c_rva at ) {
                if ( auto import{ is_program_code( m_image, at ) ? m_called.jumps_to( at ) : std::nullopt } )
                    return m_jumps[ at ] = *std::move( import );

                return m_called.name_of( at );
            }

            [[nodiscard]] std::optional< std::string > called_by( const instruction_t& i, const binary::c_rva next ) {
                const auto to{ target_of( i, next ) };

                return to ? name_of( *to ) : m_called.called_by( i, next );
            }

            const emulation::c_program&            m_image;
            c_called_names                         m_called;
            std::map< binary::c_rva, std::string > m_jumps{ }; ///< where jumps to imports are, and to which
            std::set< std::string >                m_names{ };
        };

    } // namespace

    c_called_names::c_called_names( const emulation::c_program& image ) : m_image{ image } {
        for ( const auto& i : image.imports( ) )
            m_imports.emplace( i.m_slot_rva, i.m_name );
    }

    std::optional< std::string > c_called_names::called_by( const instruction_t& i, const binary::c_rva next ) const {
        const auto place{ place_named_by( i, next ) };

        if ( !place )
            return std::nullopt;
        if ( !goes_through_memory( i ) )
            return name_of( *place );

        const auto slot{ m_imports.find( *place ) };

        return slot != m_imports.end( ) ? std::optional{ slot->second } : std::nullopt;
    }

    std::optional< std::string > c_called_names::name_of( const binary::c_rva at ) const {
        if ( !is_program_code( m_image, at ) )
            return std::nullopt;

        auto import{ jumps_to( at ) };

        return import ? std::move( import ) : own_name( at );
    }

    std::optional< std::string > c_called_names::jumps_to( const binary::c_rva at ) const {
        const auto i{ instruction_at( m_image, at ) };

        if ( !i || i->m_flow != e_control_flow::unconditional_branch || !goes_through_memory( *i ) )
            return std::nullopt;

        const auto slot{ place_named_by( *i, at + i->m_length ) };
        const auto import{ slot ? m_imports.find( *slot ) : m_imports.end( ) };

        return import != m_imports.end( ) ? std::optional{ import->second } : std::nullopt;
    }

    c_no_return::c_no_return( const emulation::c_program& image )
        : m_called{ image },
          m_known{ image.facts( ).get< known_t >( [ &image ] { return known_t{ c_search{ image }.run( ) }; } ) } {}

    bool c_no_return::ends_in( const instruction_t& i, const binary::c_rva next ) const {
        const auto called{ m_called.called_by( i, next ) };

        return called && names( ).contains( *called );
    }

} // namespace devmp::devirt::vmprotect
