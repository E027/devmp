#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "arch/registers.hpp"
#include "binary/address.hpp"
#include "devirt/judge/moved_frame.hpp"
#include "devirt/judge/seen_run.hpp"

namespace devmp::devirt::judge {

    /// @brief a word in which a run differs from the known one, and where it is
    struct differing_word_t {
        enum class e_what : std::uint8_t {
            argument, ///< argument m_index of call m_call
            xmm,      ///< xmm argument m_index of it
            frame,    ///< word m_index of the frame at it, see seen_run_t::call_t::m_frame
            memory,   ///< word m_index of the memory changed by then
            at_end,   ///< word m_index of the memory changed at the end of the run
            rax,
            second, ///< seen_run_t::m_second
            xmm0,   ///< half m_index
        };

        e_what      m_what{ };
        std::size_t m_call{ };
        std::size_t m_index{ };

        binary::c_address m_at{ };    ///< null for a register
        std::uint64_t     m_bytes{ }; ///< a mask of the bytes that differ

        [[nodiscard]] bool in_register( ) const noexcept { return m_at == binary::c_address{ }; }

        /// @brief whether only a called function can see it
        [[nodiscard]] bool is_passed( ) const noexcept { return m_what == e_what::argument || m_what == e_what::frame; }

        /// @brief the same word in @p run, which has to be the known one
        [[nodiscard]] seen_value_t& in( seen_run_t& run ) const;
    };

    /// @brief returns a mask of the bytes of a differing word that do not matter
    using excuse_t = std::function< std::uint64_t( const differing_word_t& ) >;

    /// @brief compares a run with a known one. addresses in the frame may differ, as long as the frame has moved as a
    ///        whole
    class c_run_comparison {
    public:
        enum class e_code : std::uint8_t {
            same, ///< both runs are of the protected function, so the frame has the same size in both
            other,
        };

        /// @param excuse asked about every word that differs. none for a comparison that accepts no difference
        c_run_comparison(
            const known_run_t& known, const seen_run_t& seen, excuse_t excuse = { }, const e_code code = e_code::other )
            : m_known{ known },
              m_seen{ seen },
              m_excuse{ std::move( excuse ) },
              m_moved{ known.m_input.m_taken, seen.m_stack_moved,
                       code == e_code::same ? moves_of_rsp( known.m_seen, seen ) : std::vector< std::uint64_t >{ } } {}

        /// @brief the first difference that matters, empty if there is none
        /// @param kept registers the protected function leaves unchanged in every run
        [[nodiscard]] std::string difference( arch::c_register_set kept );

        /// @brief how far the frame has moved, after difference( )
        [[nodiscard]] const c_moved_frame& moved( ) const noexcept { return m_moved; }

        /// @brief the words that differ and were excused, after difference( )
        [[nodiscard]] const std::vector< differing_word_t >& excused( ) const noexcept { return m_excused; }

    private:
        /// @brief how far the stack pointer has moved: with the stack, or a little more or less during the calls of a
        ///        function that aligns its frame
        [[nodiscard]] static std::vector< std::uint64_t > moves_of_rsp( const seen_run_t& was, const seen_run_t& now );

        [[nodiscard]] std::string in_calls( );
        [[nodiscard]] std::string in_call( std::size_t c );
        [[nodiscard]] std::string in_arguments( std::size_t c );
        [[nodiscard]] std::string in_results( );
        [[nodiscard]] std::string in_registers( arch::c_register_set kept ) const;

        /// @param word which memory this is. its index and address are filled in here
        [[nodiscard]] std::string in_memory(
            const seen_memory_t& was, const seen_memory_t& now, differing_word_t word );

        /// @brief compares the words of the frame written before call @p c
        [[nodiscard]] std::string in_frame( std::size_t c );
        [[nodiscard]] std::string in_known_frame( std::size_t c );

        /// @brief compares one of them, number @p index. if it may have moved to several places, one that agrees is
        ///        enough
        [[nodiscard]] std::string in_word(
            std::size_t c, std::size_t index, const frame_word_t& w, const seen_value_t& was );

        /// @brief whether the input lets a called function write into the frame. the write may hit a register that the
        ///        protected function has saved there, and the new code saves it somewhere else
        [[nodiscard]] bool is_frame_written( ) const;

        /// @brief the size of argument @p k of call @p c in bytes, 0 if there is no such argument
        [[nodiscard]] std::uint8_t argument_size( std::size_t c, std::size_t k ) const;

        /// @brief whether argument @p k of call @p c is on the stack and put together from several writes. in_frame
        ///        compares what is left of each
        [[nodiscard]] bool is_written_in_parts( std::size_t c, std::size_t k ) const;

        /// @brief the word at @p at of the input's objects, none for any other address
        [[nodiscard]] std::optional< std::uint64_t > initial_word( binary::c_address at ) const;

        [[nodiscard]] bool same_or_excused( const seen_value_t& was, std::uint64_t here, differing_word_t word );
        [[nodiscard]] bool is_excused( const differing_word_t& word );

        /// @brief whether @p here is what the protected function had there, or the same address in the moved frame
        [[nodiscard]] bool same( const seen_value_t& was, std::uint64_t here );
        [[nodiscard]] bool is_alike( const seen_value_t& was, std::uint64_t here );

        /// @brief whether the two differ only in halves that belong to an address in the moved frame, or to its
        ///        negation or complement. the VM computes in full words and stores narrower values over them
        [[nodiscard]] bool has_half_of_address( const seen_value_t& was, std::uint64_t here );

        /// @brief whether both are the upper bytes of an address in the frame, with the lower ones overwritten
        [[nodiscard]] bool is_rest_of_address( const seen_value_t& was, std::uint64_t here ) const;

        /// @brief whether both are the same number xor-ed with an address of the frame. only asked for words of the
        ///        frame, where this is a stack cookie. anywhere else it could be a hidden address that somebody uses
        [[nodiscard]] bool is_cookie( const seen_value_t& was, std::uint64_t here ) const;

        const known_run_t&              m_known;
        const seen_run_t&               m_seen;
        excuse_t                        m_excuse{ };
        std::vector< differing_word_t > m_excused{ };
        c_moved_frame                   m_moved;
        bool                            m_gives_frame{ }; ///< a called function has got an address of the frame
    };

} // namespace devmp::devirt::judge
