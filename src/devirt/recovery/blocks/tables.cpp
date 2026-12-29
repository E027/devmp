#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "binary/windows/shared_data.hpp"
#include "devirt/recovery/blocks/machine.hpp"
#include "symbolic/expr/known_bits.hpp"

namespace devmp::devirt::recovery::blocks {

    namespace {

        using model::effect_t;
        using symbolic::e_kind;
        using symbolic::id_t;
        using symbolic::k_none;

        constexpr std::size_t k_max_entries{ 256 };

        // without its table the whole function is lost, so the entries may cost a larger diagram than other values
        constexpr std::size_t k_max_nodes{ 10 * symbolic::solver::k_nodes_for_values };

        [[nodiscard]] std::set< std::string > symbols_in( const symbolic::c_arena& arena, const id_t e ) {
            std::set< std::string > out{ };

            arena.collect_symbols( e, out );

            return out;
        }

        /// @brief what @p e is if the memory that was read as @p read holds @p entry, @p size bytes. none if that is
        ///        not enough to make it a number
        [[nodiscard]] std::optional< std::uint64_t > with_entry(
            symbolic::c_arena&  arena,
            const id_t          e,
            const std::string&  read,
            const std::uint64_t entry,
            const std::uint8_t  size ) {
            const std::unordered_map< std::string, id_t > to{ { read, arena.constant( entry, size ) } };
            std::unordered_map< id_t, id_t >              memo{ };

            return arena.constant_of( arena.substitute( e, to, memo ) );
        }

        /// @brief whether @p read looks like a read of code at @p place by the VM. it reads parts of a word, forwards
        ///        or backwards. a whole word would be a pointer of the program
        [[nodiscard]] bool is_of_code_at( const effect_t& read, const binary::c_address place ) {
            constexpr std::uint64_t k_near{ 16 };

            return read.m_kind == effect_t::e_kind::load
                && read.m_size < arch::k_word
                && read.m_at + k_near >= place
                && place + k_near >= read.m_at;
        }

    } // namespace

    /// @brief finds out which entries of a jump table a computed address can come from
    class c_static_machine::c_tables {
    public:
        explicit c_tables( c_static_machine& machine ) : m_machine{ machine }, m_arena{ machine.m_arena } {}

        [[nodiscard]] std::optional< choice_t > entry_in( const id_t e ) {
            for ( const auto& name : tables_in( e ) )
                if ( auto entries{ entries_of( name ) } ) {
                    if ( !m_machine.m_on_trial )
                        drop_bad_entries( *entries, e );

                    return entries;
                }

            return std::nullopt;
        }

        [[nodiscard]] std::optional< choice_t > uncounted_entry_in( const id_t e ) {
            if ( m_machine.m_on_trial )
                return std::nullopt;

            for ( const auto& name : tables_in( e ) )
                if ( auto around{ entries_around( name ) }; around && cut_to_run( *around, e ) )
                    return std::move( around->m_entries );

            return std::nullopt;
        }

    private:
        /// @brief an address in constant data and the index that is added to it
        struct table_t {
            std::uint64_t m_begin{ };
            id_t          m_index{ k_none };
        };

        /// @brief entries around the start of a table, and the addresses between which they were looked for
        struct around_t {
            choice_t      m_entries{ };
            std::uint64_t m_lowest{ };
            std::uint64_t m_highest{ };
        };

        /// @brief whether an entry is a bad one, by the place it leads to. many entries lead to the same
        using verdicts_t = std::map< std::uint64_t, bool >;

        [[nodiscard]] std::optional< table_t > table_at( const id_t address ) const {
            const auto& sum{ m_arena.at( address ) };

            if ( sum.m_kind != e_kind::add )
                return std::nullopt;

            for ( const auto& [ begin, index ] : { std::pair{ sum.m_a, sum.m_b }, std::pair{ sum.m_b, sum.m_a } } )
                if ( const auto at{ m_arena.constant_of( begin ) }; at && m_machine.constant_at( *at, 1 ) )
                    return table_t{ *at, index };

            return std::nullopt;
        }

        /// @brief the symbols of everything in @p e that was read from a table. if the index of a table comes from
        ///        another one, that one is first, because it has to be decided first
        [[nodiscard]] std::vector< std::string > tables_in( const id_t e ) const {
            const auto&                reads{ m_machine.m_reads };
            std::vector< id_t >        look{ e };
            std::vector< std::string > out{ };

            for ( std::set< std::string > seen{ }; !look.empty( ); ) {
                const auto names{ symbols_in( m_arena, look.back( ) ) };

                look.pop_back( );

                for ( const auto& name : names )
                    if ( const auto read{ reads.find( name ) };
                         read != reads.end( ) && table_at( read->second.m_address ) && seen.insert( name ).second ) {
                        out.push_back( name );
                        look.push_back( read->second.m_address );
                    }
            }

            std::ranges::reverse( out );

            return out;
        }

        /// @brief the entries that the symbol @p name can be. none if there are too many or some are not constant
        [[nodiscard]] std::optional< choice_t > entries_of( const std::string& name ) const {
            const auto [ address, size ]{ m_machine.m_reads.at( name ) };

            auto places{ m_machine.values_of( address, k_max_entries, k_max_nodes ) };

            if ( !places )
                return std::nullopt;

            std::ranges::sort( *places );

            const auto is_outside{
                [ & ]( const std::uint64_t at ) { return m_machine.section_at( at, size ) == nullptr; } };

            const auto is_constant{ [ & ]( const std::uint64_t at ) { return m_machine.constant_at( at, size ); } };

            // an index that leads out of the image never comes up
            const auto outside{ std::erase_if( *places, is_outside ) };

            if ( places->empty( ) || !std::ranges::all_of( *places, is_constant ) )
                return std::nullopt;

            auto out{ entries_at( name, *places ) };

            out.m_is_cut = outside != 0;

            return out;
        }

        /// @brief what the symbol @p name is at each of @p places, except for those that contradict a decision
        [[nodiscard]] choice_t entries_at( const std::string& name, const std::vector< std::uint64_t >& places ) const {
            const auto [ address, size ]{ m_machine.m_reads.at( name ) };

            // the entry itself may have been compared with something before, with null for example
            std::vector< std::pair< id_t, std::uint64_t > > decided{ };

            for ( const auto& known : m_machine.m_now.m_known )
                if ( symbols_in( m_arena, known.first ).contains( name ) )
                    decided.emplace_back( known );

            choice_t out{ .m_of = address, .m_read = name };

            for ( const auto at : places ) {
                const auto entry{ m_machine.m_image.read_number( binary::c_address{ at }, size ).value_or( 0 ) };

                const auto contradicts{ [ & ]( const auto& known ) {
                    const auto [ e, value ]{ known };
                    return with_entry( m_arena, e, name, entry, size ).value_or( value ) != value;
                } };

                if ( std::ranges::any_of( decided, contradicts ) )
                    continue;

                out.m_values.push_back( at );
                out.m_found.push_back( entry );
            }

            return out;
        }

        /// @brief drops the entries that do not lead to code: holes in the table, or whatever lies behind it
        /// @param e the address that is computed from the entry
        /// @note a table of pointers to data is not touched, they may lead anywhere
        void drop_bad_entries( choice_t& entries, const id_t e ) {
            const auto size{ m_machine.m_reads.at( entries.m_read ).m_size };
            const auto count{ entries.m_found.size( ) };
            verdicts_t known{ };

            const auto is_bad{ [ & ]( const std::size_t k ) { return is_bad_entry( entries, k, e, known ); } };

            const auto is_outside{ [ & ]( const std::uint64_t entry ) {
                const auto at{ with_entry( m_arena, e, entries.m_read, entry, size ) };
                return at && m_machine.section_at( *at, 1 ) == nullptr;
            } };

            // a switch that checks its index has few entries and all of them are fine. running each one costs too much
            if ( std::ranges::none_of( entries.m_found, is_outside )
                 && ( count < k_max_entries || ( !is_bad( 0 ) && !is_bad( count - 1 ) ) ) )
                return;

            choice_t good{ .m_of = entries.m_of, .m_read = entries.m_read, .m_is_cut = true };

            for ( std::size_t k{ }; k < count; ++k )
                if ( !is_bad( k ) ) {
                    good.m_values.push_back( entries.m_values[ k ] );
                    good.m_found.push_back( entries.m_found[ k ] );
                }

            // if all of them look bad, the check is wrong and not the table
            if ( !good.m_values.empty( ) && good.m_values.size( ) != count )
                entries = std::move( good );
        }

        /// @brief the entries before and behind the start of the table that the symbol @p name was read from. none if
        ///        the distance between two entries is not known
        [[nodiscard]] std::optional< around_t > entries_around( const std::string& name ) const {
            constexpr std::uint64_t k_before{ 16 }; // the first index is negative if the smallest case was subtracted

            const auto [ address, size ]{ m_machine.m_reads.at( name ) };
            const auto table{ table_at( address ) };

            if ( !table )
                return std::nullopt;

            symbolic::c_known_bits bits{ m_arena, k_max_nodes };

            const auto [ zeros, ones ]{ bits.of( table->m_index ) };
            const auto step{ std::uint64_t{ 1 } << ( std::countr_one( zeros ) % 64 ) };

            if ( step < size )
                return std::nullopt;

            const auto lowest{ table->m_begin - k_before * step };
            const auto highest{ table->m_begin + k_max_entries * step };

            std::vector< std::uint64_t > places{ };

            for ( auto at{ lowest }; at != highest + step; at += step )
                if ( const auto index{ at - table->m_begin };
                     ( index & zeros ) == 0 && ( ones & ~index ) == 0 && m_machine.constant_at( at, size ) )
                    places.push_back( at );

            return around_t{ entries_at( name, places ), lowest, highest };
        }

        /// @brief cuts @p around to the entries that lead to code. false if they are not one run with an end on both
        ///        sides
        /// @param e the address that is computed from the entry
        [[nodiscard]] bool cut_to_run( around_t& around, const id_t e ) {
            auto& [ entries, lowest, highest ]{ around };

            const auto count{ entries.m_values.size( ) };
            verdicts_t known{ };

            const auto is_bad{ [ & ]( const std::size_t k ) { return is_bad_entry( entries, k, e, known ); } };

            // pointers to data never look bad, the last entry is enough to see that
            if ( count == 0 || ( entries.m_values.back( ) == highest && !is_bad( count - 1 ) ) )
                return false;

            std::vector< bool > bad( count );

            for ( std::size_t k{ }; k < count; ++k )
                bad[ k ] = is_bad( k );

            const auto first{ std::ranges::find( bad, false ) - bad.begin( ) };
            const auto run{ std::ranges::count( bad, false ) };

            // a bad entry between good ones is not the end of the table. and if the very first one is good, there may
            // be more before it
            if ( run == 0
                 || std::ranges::contains( bad | std::views::drop( first ) | std::views::take( run ), true )
                 || entries.m_values[ first ] == lowest )
                return false;

            for ( auto* const of : { &entries.m_values, &entries.m_found } )
                *of = *of | std::views::drop( first ) | std::views::take( run ) | std::ranges::to< std::vector >( );

            entries.m_is_cut = true;

            return true;
        }

        /// @brief whether entry @p k of @p entries leads nowhere
        /// @param e the address that is computed from the entry
        [[nodiscard]] bool is_bad_entry(
            const choice_t& entries, const std::size_t k, const id_t e, verdicts_t& known ) {
            const auto size{ m_machine.m_reads.at( entries.m_read ).m_size };
            const auto place{ with_entry( m_arena, e, entries.m_read, entries.m_found[ k ], size ) };

            if ( !place )
                return false;

            const auto [ verdict, is_new ]{ known.try_emplace( *place ) };

            if ( is_new )
                verdict->second = leads_nowhere( entries, k, binary::c_address{ *place } );

            return verdict->second;
        }

        /// @brief runs the code a bit further with entry @p k of @p entries, which leads to @p place, and sees whether
        ///        it ends up where there is no code or accesses memory that nobody has
        [[nodiscard]] bool leads_nowhere(
            const choice_t& entries, const std::size_t k, const binary::c_address place ) const {
            constexpr std::size_t k_max_steps{ 200 }; // a few handlers of the VM

            c_static_machine        trial{ m_arena, m_machine.m_image, nullptr, { } };
            std::vector< effect_t > effects{ };

            trial.m_on_trial = true;
            trial.m_loads    = m_machine.m_loads; // so that what it reads gets names of its own
            trial.resume( m_machine.decide( m_machine.state( ), entries, k ), effects );

            const auto is_of_nothing{ [ this ]( const effect_t& f ) {
                return ( f.m_kind == effect_t::e_kind::load || f.m_kind == effect_t::e_kind::store )
                    && f.m_at != binary::c_address{ }
                    && !f.m_of_thread
                    && !m_machine.m_image.contains( f.m_at )
                    && !emulation::c_emulator::in_stack( f.m_at )
                    && !binary::windows::in_shared_data( f.m_at, f.m_size );
            } };

            // it would go by bytecode that is not there
            const auto goes_by_unknown{ [ & ]( const id_t to ) {
                const auto names{ symbols_in( m_arena, to ) };

                return std::ranges::any_of( effects, [ & ]( const effect_t& read ) {
                    return is_of_code_at( read, place ) && names.contains( m_arena.at( read.m_value ).m_symbol );
                } );
            } };

            for ( std::size_t n{ }, seen{ }; n < k_max_steps && !trial.returned( ); ++n ) {
                const auto* const dec{ trial.fetch( ) };

                if ( dec == nullptr )
                    return true;

                if ( const auto to{ trial.goes_to( *dec ) }; to != k_none && goes_by_unknown( to ) )
                    return true;

                if ( trial.undecided( *dec ) )
                    return false;

                trial.step( *dec );

                if ( std::ranges::any_of( effects | std::views::drop( seen ), is_of_nothing ) )
                    return true;

                seen = effects.size( );

                if ( !trial.error( ).empty( ) )
                    return !m_machine.is_code( trial.m_next ) && m_machine.m_image.import_at( trial.m_next ) == nullptr;
            }

            return false;
        }

        c_static_machine&  m_machine;
        symbolic::c_arena& m_arena;
    };

    std::optional< choice_t > c_static_machine::entry_in( const id_t e ) {
        return c_tables{ *this }.entry_in( e );
    }

    std::optional< choice_t > c_static_machine::uncounted_entry_in( const id_t e ) {
        return c_tables{ *this }.uncounted_entry_in( e );
    }

} // namespace devmp::devirt::recovery::blocks
