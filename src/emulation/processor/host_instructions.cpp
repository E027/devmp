#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <tuple>

#include "arch/x64/decoder.hpp"
#include "emulation/processor/machine_state.hpp"

// Unicorn takes an AVX instruction for the SSE one it looks like. a hook before each of them runs it on the processor
// of this computer instead, with the registers and the memory of the emulated one

namespace devmp::emulation {

    namespace {

        using state_t = c_machine::state_t;

        /// @brief a copy of the instruction's memory operand
        struct operand_memory_t {
            alignas( 32 ) std::array< std::uint8_t, 32 > m_bytes{ };
            binary::c_address m_at{ };
            std::size_t       m_size{ }; ///< 0 if it has no such operand

            /// @brief calls @p f( address, bytes ) for each word of it, until one call returns false
            template < class F >
            [[nodiscard]] bool each_word( const F& f ) {
                for ( std::size_t i{ }; i < m_size; i += arch::k_word )
                    if ( !f( m_at + i,
                             std::span{ m_bytes }.subspan( i, std::min< std::size_t >( arch::k_word, m_size - i ) ) ) )
                        return false;

                return true;
            }
        };

        // both end the run the way Unicorn does for its own instructions

        [[nodiscard]] bool can_write( state_t& s, operand_memory_t& to ) {
            uc_mem_region* found{ };
            std::uint32_t  count{ };
            check( uc_mem_regions( s.m_uc.get( ), &found, &count ), "list the memory" );

            const std::unique_ptr< uc_mem_region, decltype( &uc_free ) > owner{ found, &uc_free };
            const std::span                                              regions{ found, count };

            return to.each_word( [ & ]( const binary::c_address at, const std::span< std::uint8_t > bytes ) {
                const auto last{ at.value( ) + bytes.size( ) - 1 };
                const auto in{ std::ranges::find_if( regions, [ last ]( const uc_mem_region& r ) {
                    return last >= r.begin && last <= r.end;
                } ) };

                if ( in == regions.end( ) ) {
                    on_unmapped(
                        s.m_uc.get( ), UC_MEM_WRITE_UNMAPPED, at.value( ), static_cast< int >( bytes.size( ) ), 0, &s );

                    s.fail( UC_ERR_WRITE_UNMAPPED );

                    return false;
                }

                if ( ( in->perms & k_write ) != 0 )
                    return true;

                s.fail( UC_ERR_WRITE_PROT );

                return false;
            } );
        }

        [[nodiscard]] bool load( state_t& s, operand_memory_t& to ) {
            return to.each_word( [ & ]( const binary::c_address at, const std::span< std::uint8_t > bytes ) {
                const auto size{ static_cast< int >( bytes.size( ) ) };

                if ( uc_mem_read( s.m_uc.get( ), at.value( ), bytes.data( ), bytes.size( ) ) != UC_ERR_OK ) {
                    on_unmapped( s.m_uc.get( ), UC_MEM_READ_UNMAPPED, at.value( ), size, 0, &s );

                    s.fail( UC_ERR_READ_UNMAPPED );

                    return false;
                }

                on_memory( s.m_uc.get( ), UC_MEM_READ, at.value( ), size, 0, &s );
                return true;
            } );
        }

        void store( state_t& s, operand_memory_t& from ) {
            std::ignore = from.each_word( [ & ]( const binary::c_address at, const std::span< std::uint8_t > bytes ) {
                std::int64_t value{ };
                std::memcpy( &value, bytes.data( ), bytes.size( ) );
                on_memory( s.m_uc.get( ), UC_MEM_WRITE, at.value( ), static_cast< int >( bytes.size( ) ), value, &s );
                check( uc_mem_write( s.m_uc.get( ), at.value( ), bytes.data( ), bytes.size( ) ), "write memory" );
                return true;
            } );
        }

        /// @brief the registers of the emulated processor, to be changed and given back
        class c_borrowed_registers {
        public:
            explicit c_borrowed_registers( uc_engine* const uc ) : m_uc{ uc } {
                std::array< int, k_count >   ids{ };
                std::array< void*, k_count > places{ };
                std::size_t                  next{ };
                const auto                   add{ [ & ]( const int id, void* const place ) {
                    ids[ next ]      = id;
                    places[ next++ ] = place;
                } };

                for ( std::size_t i{ }; i < arch::k_xmm_count; ++i )
                    add( ymm( i ), &m_now.m_vectors[ i ] );

                for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
                    add( gpr( i ), &m_now.m_gprs[ i ] );

                add( UC_X86_REG_RFLAGS, &m_now.m_flags );
                add( UC_X86_REG_MXCSR, &m_now.m_mxcsr );
                check( uc_reg_read_batch( uc, ids.data( ), places.data( ), k_count ), "read registers" );
                m_before = m_now;
            }

            [[nodiscard]] host_registers_t& now( ) noexcept { return m_now; }

            void give_back( ) const {
                for ( std::size_t i{ }; i < arch::k_xmm_count; ++i )
                    put( ymm( i ), m_before.m_vectors[ i ], m_now.m_vectors[ i ] );

                for ( std::size_t i{ }; i < arch::k_gpr_count; ++i )
                    put( gpr( i ), m_before.m_gprs[ i ], m_now.m_gprs[ i ] );

                put( UC_X86_REG_RFLAGS, m_before.m_flags, m_now.m_flags );
            }

        private:
            static constexpr int k_count{ arch::k_xmm_count + arch::k_gpr_count + 2 };

            [[nodiscard]] static int ymm( const std::size_t i ) noexcept {
                return UC_X86_REG_YMM0 + static_cast< int >( i );
            }

            [[nodiscard]] static int gpr( const std::size_t i ) noexcept {
                return id_of( static_cast< e_register >( i ) );
            }

            template < class T >
            void put( const int id, const T& before, const T& now ) const {
                if ( before != now )
                    check( uc_reg_write( m_uc, id, &now ), "write a register" );
            }

            uc_engine*       m_uc{ };
            host_registers_t m_before{ };
            host_registers_t m_now{ };
        };

        void run_on_host( state_t& s, const binary::c_address address ) {
            const auto bytes{ bytes_at( s.m_uc.get( ), address, arch::x64::k_max_length ) };
            const auto instruction{ arch::x64::decode( bytes ) };

            // the code may have changed since the hook was set
            if ( !instruction || !instruction->m_avx )
                return;

            const auto detached{ arch::x64::detach( bytes ) };

            if ( !detached ) {
                s.fail( UC_ERR_INSN_INVALID );
                return;
            }

            const auto           next{ address + instruction->m_length };
            c_borrowed_registers registers{ s.m_uc.get( ) };
            auto&                now{ registers.now( ) };
            operand_memory_t     memory{ };
            const auto           operands{ instruction->operands( ) };

            if ( const auto op{
                     std::ranges::find( operands, arch::x64::e_operand_kind::memory, &arch::x64::operand_t::m_kind ) };
                 op != operands.end( ) ) {
                memory.m_at   = address_of( *op, next, now.m_gprs );
                memory.m_size = op->m_size / 8U;
            }

            if ( memory.m_size > memory.m_bytes.size( ) ) {
                s.fail( UC_ERR_INSN_INVALID );
                return;
            }

            if ( !( detached->m_stores ? can_write( s, memory ) : load( s, memory ) ) )
                return;

            // the detached instruction finds its operand through this register
            auto&      base{ now.m_gprs[ detached->m_base ] };
            const auto base_before{ base };

            if ( memory.m_size != 0 )
                base = std::bit_cast< std::uint64_t >( memory.m_bytes.data( ) );

            if ( !s.m_host.run( detached->m_code, now ) ) {
                s.fail( UC_ERR_INSN_INVALID );
                return;
            }

            if ( memory.m_size != 0 )
                base = base_before;

            if ( detached->m_stores )
                store( s, memory );

            registers.give_back( );

            // written in a hook, rip makes Unicorn leave its block and go on there
            const auto rip{ next.value( ) };
            check( uc_reg_write( s.m_uc.get( ), UC_X86_REG_RIP, &rip ), "go on" );
        }

        /// @note the size is that of what Unicorn takes the instruction for
        void on_host_instruction( uc_engine* uc, const std::uint64_t at, const std::uint32_t, void* user ) noexcept {
            auto&         s{ *static_cast< state_t* >( user ) };
            std::uint64_t rip{ };
            uc_reg_read( uc, UC_X86_REG_RIP, &rip );

            // rip differs if an earlier hook has sent the run elsewhere
            if ( s.m_run == nullptr || rip != at )
                return;

            s.guarded( [ & ] { run_on_host( s, binary::c_address{ at } ); } );
        }

    } // namespace

    bool c_machine::state_t::finds_host_instructions( const binary::c_address address, const std::uint32_t size ) {
        constexpr std::array< std::uint8_t, 2 > k_vex_prefixes{ 0xC4, 0xC5 };

        if ( !m_scanned.insert( block_key( address, size ) ).second )
            return false;

        // an instruction unknown to Unicorn ends the block, and the size then has only those of its bytes that were
        // read
        const auto bytes{ bytes_at( m_uc.get( ), address, std::size_t{ size } + arch::x64::k_max_length ) };

        if ( std::ranges::find_first_of( bytes, k_vex_prefixes ) == bytes.end( ) )
            return false;

        for ( std::size_t at{ }; at < size && at < bytes.size( ); ) {
            const auto instruction{ arch::x64::decode( std::span{ bytes }.subspan( at ) ) };

            if ( !instruction )
                break;

            if ( instruction->m_avx && !m_host_hooked.contains( address.value( ) + at ) )
                m_host_found.push_back( address + at );

            at += instruction->m_length;
        }

        if ( m_host_found.empty( ) )
            return false;

        uc_emu_stop( m_uc.get( ) );
        return true;
    }

    void c_machine::state_t::hook_host_instructions( ) {
        for ( const auto at : m_host_found ) {
            m_host_hooked.insert( at.value( ) );

            add_code_hook( as_hook( &on_host_instruction ), this, { at, at + 1 } );
        }

        m_host_found.clear( );
    }

} // namespace devmp::emulation
