#include "taken_registers.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <optional>
#include <ranges>
#include <set>
#include <utility>

#include "arch/calling_convention.hpp"
#include "arch/x64/instruction.hpp"
#include "devirt/vmprotect/native_code.hpp"
#include "devirt/vmprotect/sections.hpp"

namespace devmp::devirt::vmprotect {

    namespace {

        using arch::c_calling_convention;
        using arch::c_register_set;
        using arch::x64::e_control_flow;
        using arch::x64::e_mnemonic;
        using arch::x64::e_operand_kind;
        using arch::x64::instruction_t;

        constexpr std::uint16_t k_whole_gpr{ 64 }; ///< bits of an operand
        constexpr auto          k_result{ c_register_set::gpr( arch::k_win64.result( ) ) };

        /// @brief the registers the convention passes no arguments in, rsp aside
        [[nodiscard]] c_register_set without_arguments( ) {
            auto out{ c_register_set::every_gpr( ) - c_register_set::gpr( arch::k_rsp ) };

            for ( auto i{ c_calling_convention::k_registers }; i < arch::k_xmm_count; ++i )
                out |= c_register_set::xmm( i );

            for ( std::size_t k{ }; k < c_calling_convention::k_registers; ++k )
                out = out - c_register_set::gpr( arch::k_win64.register_of( k ) );

            return out;
        }

        /// @brief the xmm registers of arguments. an argument is only in the lower half
        [[nodiscard]] c_register_set argument_vectors( ) {
            c_register_set out{ };

            for ( std::size_t k{ }; k < c_calling_convention::k_registers; ++k )
                out |= c_register_set::xmm( k );

            return out;
        }

        /// @brief whether the upper half of the result of @p i depends on nothing but the upper halves it reads
        [[nodiscard]] bool keeps_halves_apart( const instruction_t& i ) {
            using enum arch::x64::e_vector_op;
            constexpr std::array k_such{ pxor,  xorps, xorpd, por,   orps,  pand,  andps, pandn,   andnps,  paddb,
                                         paddw, paddd, paddq, psubb, psubw, psubd, psubq, pcmpeqb, pcmpeqw, pcmpeqd };

            return i.m_operands[ 0 ].m_kind == e_operand_kind::reg
                && ( arch::x64::moves_whole( i.m_vector ) || std::ranges::contains( k_such, i.m_vector ) );
        }

        [[nodiscard]] bool is_argument( const arch::x64::register_t& r ) {
            const auto gpr{ r.gpr( ) };

            return gpr
                && std::ranges::any_of(
                       std::views::iota( 0UZ, c_calling_convention::k_registers ),
                       [ &gpr ]( const auto k ) { return arch::k_win64.register_of( k ) == gpr->m_index; } );
        }

        /// @brief the registers whose values @p i really uses: neither one it only saves in memory nor one that does
        ///        not change its result
        /// @param saves_vectors the function may put its xmm registers aside
        [[nodiscard]] c_register_set used_by( const instruction_t& i, const bool saves_vectors ) {
            const auto& to{ i.m_operands[ 0 ] };
            const auto& from{ i.m_operands[ 1 ] };

            if ( i.m_mnemonic == e_mnemonic::nop
                 || ( i.m_mnemonic == e_mnemonic::push && to.m_kind == e_operand_kind::reg )
                 || is_fixed( i ) )
                return { };

            const auto is_move{ i.m_mnemonic == e_mnemonic::mov || arch::x64::moves_whole( i.m_vector ) };

            // a vector that goes where an argument points to is the answer of the function, nobody saves one there
            const auto is_answer{ i.m_vector != arch::x64::e_vector_op::none
                                  && ( !saves_vectors || is_argument( to.m_base ) ) };

            if ( !is_move || is_answer || to.m_kind != e_operand_kind::memory || from.m_kind != e_operand_kind::reg )
                return i.m_reads;

            c_register_set of_address{ };

            for ( const auto& r : { to.m_base, to.m_index } )
                if ( const auto gpr{ r.gpr( ) } )
                    of_address |= c_register_set::gpr( gpr->m_index );

            return of_address;
        }

        struct copy_t {
            c_register_set m_from{ };
            c_register_set m_to{ };
        };

        /// @brief set if @p i copies one general register to another. a copy to rax is not one, it may be the result
        [[nodiscard]] std::optional< copy_t > copy_made_by( const instruction_t& i ) {
            const auto& to{ i.m_operands[ 0 ] };
            const auto& from{ i.m_operands[ 1 ] };

            if ( i.m_mnemonic != e_mnemonic::mov
                 || to.m_kind != e_operand_kind::reg
                 || from.m_kind != e_operand_kind::reg
                 || to.m_size != k_whole_gpr )
                return std::nullopt;

            const auto r_to{ to.m_register.gpr( ) };
            const auto r_from{ from.m_register.gpr( ) };

            if ( !r_to || !r_from || r_to->m_index == arch::k_win64.result( ) || r_to->m_index == arch::k_rsp )
                return std::nullopt;

            return copy_t{ .m_from = c_register_set::gpr( r_from->m_index ),
                           .m_to   = c_register_set::gpr( r_to->m_index ) };
        }

        /// @brief the register @p i saves for the caller by a push or a move to the stack, empty if it saves none
        [[nodiscard]] c_register_set saved_by( const instruction_t& i ) {
            const auto& to{ i.m_operands[ 0 ] };
            const auto  base{ to.m_base.gpr( ) };
            const auto  is_move{ i.m_mnemonic == e_mnemonic::mov
                                 && to.m_kind == e_operand_kind::memory
                                 && to.m_size == k_whole_gpr
                                 && base
                                 && base->m_index == arch::k_rsp };

            const auto& saved{ i.m_operands[ is_move ? 1 : 0 ] };
            const auto  r{ saved.m_register.gpr( ) };

            return ( is_move || i.m_mnemonic == e_mnemonic::push ) && saved.m_kind == e_operand_kind::reg && r
                     ? c_register_set::gpr( r->m_index ) - arch::k_win64.volatiles( )
                     : c_register_set{ };
        }

        /// @brief the registers of @p before that hold a value of the caller behind @p i too. one that is saved belongs
        ///        to the function from then on, reading it later takes nothing from the caller
        [[nodiscard]] c_register_set still_given( const c_register_set before, const instruction_t& i ) {
            const auto out{ before - i.m_writes.m_registers - saved_by( i ) };
            const auto copy{ copy_made_by( i ) };

            return copy && copy->m_from.meets( before ) ? out | copy->m_to : out;
        }

        /// @brief whether a function that calls nothing and never moves rsp may contain @p i
        [[nodiscard]] bool fits_a_leaf( const instruction_t& i ) {
            return i.m_flow == e_control_flow::ret
                || ( i.m_flow != e_control_flow::call && !i.m_writes.m_registers.has_gpr( arch::k_rsp ) );
        }

        /// @brief whether code that calls nothing and leaves the stack as it was may contain @p i, with @p pushed bytes
        ///        on the stack
        [[nodiscard]] bool fits_a_helper( const instruction_t& i, const std::int64_t pushed ) {
            if ( i.m_flow == e_control_flow::ret )
                return pushed == 0;

            const auto by{ pushed_by( i ) };

            return i.m_flow != e_control_flow::call && by && pushed + *by >= 0;
        }

    } // namespace

    c_taken_registers::c_upper_halves c_taken_registers::c_upper_halves::of_arguments( ) {
        c_upper_halves out{ };

        for ( std::size_t k{ }; k < c_calling_convention::k_registers; ++k )
            out.m_of[ k ] = c_register_set::xmm( k );

        return out;
    }

    c_register_set c_taken_registers::c_upper_halves::in( const c_register_set registers ) const {
        c_register_set out{ };

        for ( std::size_t r{ }; r < m_of.size( ); ++r )
            if ( registers.has_xmm( r ) )
                out |= m_of[ r ];

        return out;
    }

    void c_taken_registers::c_upper_halves::put( const c_register_set to, const c_register_set arguments ) {
        for ( std::size_t r{ }; r < m_of.size( ); ++r )
            if ( to.has_xmm( r ) )
                m_of[ r ] = arguments;
    }

    bool c_taken_registers::c_upper_halves::join( const c_upper_halves& o ) {
        const auto before{ m_of };

        for ( std::size_t r{ }; r < m_of.size( ); ++r )
            m_of[ r ] |= o.m_of[ r ];

        return m_of != before;
    }

    /// @brief follows all ways through one body
    class c_taken_registers::c_walk {
    public:
        /// @param is_function it begins at a function, and not behind a call
        c_walk( const emulation::c_program& image, const c_no_return& no_return, const bool is_function ) noexcept
            : m_image{ image },
              m_no_return{ no_return },
              m_begins_function{ is_function } {}

        [[nodiscard]] body_t run( const binary::c_rva begin ) && {
            constexpr std::size_t k_max_instructions{ 20'000 };

            std::map< binary::c_rva, scenario_t > seen{ };

            m_to_do.push_back(
                { .m_at    = begin,
                  .m_given = { .m_unwritten = without_arguments( ),
                               .m_halves    = c_upper_halves::of_arguments( ),
                               .m_result    = true } } );

            while ( !m_to_do.empty( ) && seen.size( ) < k_max_instructions ) {
                const auto place{ m_to_do.back( ) };

                m_to_do.pop_back( );

                if ( !place.m_given.empty( )
                     && is_program_code( m_image, place.m_at )
                     && seen[ place.m_at ].join( place.m_given ) )
                    step( place );
            }

            // one that writes rax on some other way has a result
            m_out.m_leaves_result     = m_keeps_result && !m_writes_result;
            m_out.m_comes_back_itself = m_keeps_result_itself;

            // a function that is not in the exception table is a leaf, though it may end in a jump to one that is
            // listed. the protector's pieces in the bodies of virtual functions call and move rsp
            m_out.m_is_function = m_is_leaf
                               || m_image.function_begin( begin ).has_value( )
                               || ( m_is_helper && m_out.m_moves_mode );

            m_out.m_is_helper = m_is_helper;

            return std::move( m_out );
        }

    private:
        /// @brief what is still in the registers as the caller left it
        struct scenario_t {
            c_register_set m_unwritten{ }; ///< registers with a value of one that carries no argument
            c_upper_halves m_halves{ };
            bool           m_result{ }; ///< rax

            [[nodiscard]] bool empty( ) const { return m_unwritten.empty( ) && m_halves.empty( ) && !m_result; }

            /// @brief adds what is so on another way
            /// @return whether some of it is new
            bool join( const scenario_t& o ) {
                const auto more_halves{ m_halves.join( o.m_halves ) };
                const auto is_new{
                    more_halves || !( o.m_unwritten - m_unwritten ).empty( ) || ( o.m_result && !m_result ) };

                m_unwritten |= o.m_unwritten;

                m_result = m_result || o.m_result;

                return is_new;
            }
        };

        struct place_t {
            binary::c_rva m_at{ };
            scenario_t    m_given{ };
            bool          m_own{ true }; ///< the walk has not gone on into a function this one ends in a jump to
            bool          m_listed{ };   ///< it has, and that one is in the exception table
            std::int64_t  m_pushed{ };   ///< bytes on the stack since the beginning
        };

        /// @brief a call of a real function, not of a piece on the way into the VM
        [[nodiscard]] bool is_call( const instruction_t& i, const std::optional< binary::c_rva > to ) const {
            return i.m_flow == e_control_flow::call && ( !to || may_be_function( m_image, *to ) );
        }

        void step( const place_t& place ) {
            const auto i{ instruction_at( m_image, place.m_at ) };

            if ( !i )
                return;

            const auto next{ place.m_at + i->m_length };
            const auto direct{ target_of( *i, next ) };

            // what calls through a register goes by way of such a pointer if the compiler checks the targets of calls
            const auto to{ direct ? direct : target_through_pointer( m_image, *i, next ) };
            const auto calls{ is_call( *i, to ) };

            // of the program's own functions it is found out later whether they leave rax alone
            const auto calls_own{ calls && to && is_program_code( m_image, *to ) };

            look_at_shape( *i, place );
            look_at_result( *i, place, to.has_value( ) );

            auto after{ place };

            after.m_given.m_halves    = use( *i, place.m_given );
            after.m_given.m_unwritten = still_given( place.m_given.m_unwritten, *i );
            after.m_given.m_result    = place.m_given.m_result
                                     && !i->m_writes.m_registers.meets( k_result )
                                     && ( !calls || calls_own );
            after.m_pushed += pushed_by( *i ).value_or( 0 );

            m_out.m_leads_to_vm |= to && is_protector_code( m_image, *to );

            if ( calls && to ) {
                m_out.m_calls.push_back( { *to, after.m_given.m_unwritten, after.m_given.m_halves, place.m_own } );
            }
            else if ( to ) {
                auto there{ after };

                there.m_at     = *to;
                there.m_own    = place.m_own && !m_image.is_called_at( *to );
                there.m_listed = place.m_listed || m_image.function_begin( *to ) == to;
                m_to_do.push_back( there );
            }

            if ( calls ) {
                // one that was copied to where the callee has an argument
                m_out.m_taken |= after.m_given.m_unwritten - without_arguments( );

                after.m_given.m_unwritten = after.m_given.m_unwritten - arch::k_win64.volatiles( );
                after.m_given.m_halves.put( arch::k_win64.volatiles( ), { } );

                m_writes_result = m_writes_result || ( place.m_own && !calls_own );
            }

            // behind a call that does not come back there is another function, and no code behind a way into the VM
            const auto ends{ i->m_flow == e_control_flow::call && ( !calls || m_no_return.ends_in( *i, next ) ) };

            if ( !ends && goes_on( *i ) ) {
                after.m_at = next;
                m_to_do.push_back( after );
            }
        }

        void look_at_shape( const instruction_t& i, const place_t& place ) {
            m_out.m_moves_mode |= i.m_moves_mode;

            m_is_leaf   = m_is_leaf && ( place.m_listed || fits_a_leaf( i ) );
            m_is_helper = m_is_helper && fits_a_helper( i, place.m_pushed );
        }

        void look_at_result( const instruction_t& i, const place_t& place, const bool has_target ) {
            const auto keeps{ i.m_flow == e_control_flow::ret && place.m_given.m_result };

            m_keeps_result        = m_keeps_result || keeps;
            m_keeps_result_itself = m_keeps_result_itself || ( keeps && place.m_own );

            // a jump through a pointer goes to an import
            m_writes_result = m_writes_result
                           || ( i.m_flow == e_control_flow::unconditional_branch && !has_target )
                           || ( place.m_own && i.m_writes.m_registers.meets( k_result ) );
        }

        /// @brief notes what @p i uses of @p given
        /// @return the upper halves behind it
        [[nodiscard]] c_upper_halves use( const instruction_t& i, const scenario_t& given ) {
            // a copy is no use yet. a function may put its arguments aside, but the number that a call has left is not
            // stored with the rest of its register
            const auto used{ copy_made_by( i ) ? c_register_set{ } : used_by( i, m_begins_function ) };
            const auto upper{ given.m_halves.in( used & i.m_reads_upper ) };
            const auto stays_upper{ keeps_halves_apart( i ) };

            m_out.m_taken |= ( used & given.m_unwritten ) | ( stays_upper ? c_register_set{ } : upper );

            auto halves{ given.m_halves };

            halves.put( i.m_writes.m_registers, stays_upper ? upper : given.m_halves.in( i.m_upper_half_of ) );

            return halves;
        }

        const emulation::c_program& m_image;
        const c_no_return&          m_no_return;
        const bool                  m_begins_function;
        std::vector< place_t >      m_to_do{ };
        body_t                      m_out{ };
        bool                        m_is_leaf{ true }; ///< it calls nothing and never moves rsp
        bool                        m_is_helper{ true };
        bool                        m_keeps_result{ };        ///< some way out leaves rax alone
        bool                        m_keeps_result_itself{ }; ///< and that is one of its own
        bool                        m_writes_result{ };
    };

    const c_taken_registers::body_t& c_taken_registers::body_of( const binary::c_rva at ) {
        const auto [ body, is_new ]{ m_bodies.try_emplace( at ) };

        if ( is_new )
            body->second = c_walk{ m_image, m_no_return, true }.run( at );

        return body->second;
    }

    c_taken_registers::taken_t c_taken_registers::with_callees( const binary::c_rva at ) {
        constexpr unsigned k_max_depth{ 3 };

        taken_t                      out{ { at, { } } };
        std::vector< binary::c_rva > level{ at };

        for ( unsigned depth{ }; depth < k_max_depth && !level.empty( ); ++depth ) {
            std::vector< binary::c_rva > next{ };

            for ( const auto f : level )
                for ( const auto& call : body_of( f ).m_calls )
                    if ( is_program_code( m_image, call.m_to ) && out.try_emplace( call.m_to ).second )
                        next.push_back( call.m_to );

            level = std::move( next );
        }

        return out;
    }

    c_register_set c_taken_registers::taken_by( const body_t& body, const taken_t& callees ) {
        if ( !body.m_is_function && !body.m_is_helper )
            return without_arguments( );

        // on its way into the VM it runs junk that reads any register and does nothing with it
        if ( body.m_leads_to_vm )
            return { };

        auto out{ body.m_taken };

        for ( const auto& call : body.m_calls )
            if ( const auto callee{ callees.find( call.m_to ) }; callee != callees.end( ) )
                out |= ( callee->second & call.m_unwritten ) | call.m_halves.in( callee->second & argument_vectors( ) );

        return out;
    }

    bool c_taken_registers::leaves_result( const binary::c_rva at ) {
        std::set< binary::c_rva >    seen{ at };
        std::vector< binary::c_rva > to_do{ at };

        while ( !to_do.empty( ) ) {
            const auto& body{ body_of( to_do.back( ) ) };

            to_do.pop_back( );

            if ( !body.m_leaves_result )
                return false;

            for ( const auto& call : body.m_calls )
                if ( ( call.m_own || !body.m_comes_back_itself ) && seen.insert( call.m_to ).second )
                    to_do.push_back( call.m_to );
        }

        return true;
    }

    c_register_set c_taken_registers::taken_by( const binary::c_rva at ) {
        if ( const auto known{ m_taken.find( at ) }; known != m_taken.end( ) )
            return known->second;

        auto taken{ with_callees( at ) };

        // to a fixed point, since functions may call themselves and each other
        for ( auto changed{ true }; changed; ) {
            changed = false;

            for ( auto& [ f, registers ] : taken )
                if ( const auto now{ taken_by( body_of( f ), taken ) }; !( now - registers ).empty( ) ) {
                    registers = now;
                    changed   = true;
                }
        }

        auto out{ body_of( at ).m_is_function ? taken[ at ] : without_arguments( ) };

        // rax passes it untouched, and a compiler that knows the function keeps a value there over the call, as it does
        // with the check of the stack cookie
        if ( !body_of( at ).m_moves_mode && leaves_result( at ) )
            out |= k_result;

        return m_taken[ at ] = out;
    }

    bool c_taken_registers::takes_only_arguments( const binary::c_rva at ) {
        return ( taken_by( at ) - argument_vectors( ) ).empty( );
    }

    c_register_set c_taken_registers::whole_vectors( const binary::c_rva at ) {
        return taken_by( at ) & argument_vectors( );
    }

    bool c_taken_registers::takes_vector( const binary::c_rva place ) {
        const auto body{ c_walk{ m_image, m_no_return, false }.run( place ) };
        const auto vector{ c_register_set::xmm( 0 ) };

        return body.m_taken.meets( vector ) || std::ranges::any_of( body.m_calls, [ & ]( const body_t::call_t& call ) {
                   return call.m_halves.in( whole_vectors( call.m_to ) ).meets( vector );
               } );
    }

    bool c_taken_registers::leads_to_vm( const binary::c_rva at ) {
        return body_of( at ).m_leads_to_vm;
    }

} // namespace devmp::devirt::vmprotect
