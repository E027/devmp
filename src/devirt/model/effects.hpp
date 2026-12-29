#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "arch/calling_convention.hpp"
#include "arch/registers.hpp"
#include "arch/trap.hpp"
#include "binary/address.hpp"
#include "binary/unwinding.hpp"
#include "symbolic/expr/expr.hpp"

namespace devmp::devirt::model {

    /// @brief symbol of a half of xmm register @p r when the function is entered
    [[nodiscard]] std::string xmm_name( std::size_t r, std::size_t half );

    using vector_t = std::array< symbolic::id_t, 2 >; ///< an xmm register, low half first

    inline constexpr vector_t k_no_vector{ symbolic::k_none, symbolic::k_none };

    /// @brief symbols of the halves of xmm0 after a call: this and the number of the call
    inline constexpr std::array< std::string_view, 2 > k_answers_in_xmm0{ "fcall", "vcall" };

    /// @brief half @p half of xmm0 after call number @p call
    [[nodiscard]] std::string answer_name( std::size_t call, std::size_t half );

    /// @brief symbol of a second result: this and the number of the call
    inline constexpr std::string_view k_second_answer{ "dcall" };

    /// @brief what call number @p call leaves in the register of a second result
    [[nodiscard]] std::string second_name( std::size_t call );

    /// @brief number of the call whose second result has that name, none if it is the name of something else
    [[nodiscard]] std::optional< std::size_t > call_of_second( std::string_view name );

    /// @brief symbol of the function's own return address
    inline constexpr std::string_view k_returns_to{ "entry_return" };

    /// @brief memory of effect_t::e_kind::reserve has a size only the program knows. an address up to this far above
    ///        its beginning, or half as far below, is taken for a place in it
    inline constexpr std::uint64_t k_reserved_reach{ 0x10000 };

    /// @brief such memory gets addresses this far below the stack pointer, so that no two pieces overlap and none
    ///        touches the frame
    inline constexpr std::uint64_t k_reserved_below{ 2 * k_reserved_reach };

    /// @brief one thing a run has done
    /// @note addresses are expressions over the inputs. places in the stack frame, in a buffer or in the image are the
    ///       numbers they were in the run, and the code generator moves them to where that memory really is
    struct effect_t {
        enum class e_kind : std::uint8_t {
            load,
            store,
            call,
            compute, ///< by an instruction of the processor
            reserve, ///< memory taken from the stack, m_address bytes from m_at on, see k_reserved_reach
            arrive,  ///< at a place where runs come back to

            /// the end of something run for an exception, see m_unwinding. behind a handler the function goes on, and
            /// m_value is the exception code if that was an __except
            leave,
            raise, ///< the way ends with an instruction that raises an exception, see m_unwinding
        };

        /// @brief a part of the state of such a place: its symbol, and the value the run brings there. k_none if that
        ///        is whatever happened to be there
        struct state_t {
            symbolic::id_t m_symbol{ symbolic::k_none };
            symbolic::id_t m_value{ symbolic::k_none };
        };

        e_kind      m_kind{ };
        std::size_t m_path_before{ }; ///< decisions made before it

        symbolic::id_t    m_address{ symbolic::k_none };
        binary::c_address m_at{ }; ///< the address in the run
        std::uint8_t      m_size{ };
        bool              m_in_frame{ };   ///< in the stack frame of the function, or in its home
        bool              m_of_thread{ };  ///< a load relative to gs, m_address is the offset
        bool              m_fails{ };      ///< a load or store that gets a null pointer from some input
        bool              m_unfollowed{ }; ///< it stores what the analysis does not follow
        std::uint64_t     m_left_over{ };  ///< bytes of a store that registers just happened to hold

        /// for a store to the frame: how many calls had been made when that memory was given back or taken anew. later
        /// calls find nothing there. none if it stays
        std::optional< std::size_t > m_lasts_until{ };

        symbolic::id_t m_value{ symbolic::k_none }; ///< symbol of a load, value of a store, rax of a call

        /// for a store that is one operation with the load before it, as other threads see it: the symbol of the
        /// overwritten value. k_none for a plain store
        symbolic::id_t m_was{ symbolic::k_none };

        // of a call
        std::string                    m_import{ };
        binary::c_rva                  m_slot{ }; ///< where the image keeps the address of the function
        std::optional< binary::c_rva > m_own{ };  ///< where it is, for a function of the image itself
        symbolic::id_t                 m_target{ symbolic::k_none }; ///< its address, if the function has computed it
        std::vector< symbolic::id_t >  m_arguments{ }; ///< k_none if it is nothing the function has made or was given

        /// low halves of the xmm registers that may carry arguments. k_none if it is what was there anyway
        arch::register_arguments_t< symbolic::id_t > m_xmms{ };
        symbolic::id_t       m_second{ symbolic::k_none }; ///< second result, k_none if it has none
        vector_t             m_xmm0{ k_no_vector };        ///< after the call
        arch::c_register_set m_kept{ };                    ///< volatile registers it leaves alone
        binary::c_address    m_rsp{ };                     ///< where its return address is
        bool                 m_is_end{ };                  ///< a tail call, it returns to the caller of this function

        /// what an exception out of the call does, step by step, or one raised by a load or store because nothing is
        /// mapped there. m_frame is where the function's frame begins. a handler goes on as node_t::m_caught says, and
        /// so does a step that is a part of the function (binary::destructor_t::is_part): that one ends with
        /// e_kind::leave, which has the remaining steps, and arch::e_trap::thrown
        std::vector< binary::unwinding_t > m_unwinding{ };
        binary::c_address                  m_frame{ };
        bool m_unwinds_arguments{ }; ///< others get the address of something in its argument area

        /// @brief a register an instruction reads or writes, or a flag it writes
        struct held_t {
            enum class e_where : std::uint8_t {
                gpr,
                xmm,
                flag, ///< m_index is its bit in the flags register
            };

            e_where      m_where{ };
            std::uint8_t m_index{ };

            /// both halves of an xmm register, otherwise only the first is used
            std::array< symbolic::id_t, 2 > m_value{ };

            [[nodiscard]] bool operator==( const held_t& ) const noexcept = default;
        };

        // of a computation: what it reads, and the symbols of what it writes. one without either changes how the
        // processor computes
        std::vector< std::uint8_t > m_code{ };
        std::vector< held_t >       m_reads{ };
        std::vector< held_t >       m_writes{ };

        // of an arrival
        std::size_t            m_head{ };  ///< which place
        std::vector< state_t > m_state{ }; ///< by part. one without a symbol does not vary

        /// @brief whether @p other does the same with the same values, no matter where in its run
        [[nodiscard]] bool same_as( const effect_t& other ) const;
    };

    /// @brief a run: what it has done, its decisions in order (0/1 expressions that were 1), and its results
    struct effect_run_t {
        std::vector< effect_t >       m_effects{ };
        std::vector< symbolic::id_t > m_path{ };
        symbolic::id_t                m_rax{ symbolic::k_none };    ///< k_none if it is nothing of the function's
        symbolic::id_t                m_second{ symbolic::k_none }; ///< second result, k_none if there is none
        vector_t                      m_xmm0{ k_no_vector };        ///< k_none if it is what was there anyway

        /// how it ended if it did not return. m_rax then is what goes with that, like the address of a failed access
        arch::e_trap m_trap{ arch::e_trap::none };
    };

    /// @brief a value of @p size bytes the analysis has lost. nothing can be said about what depends on it
    [[nodiscard]] symbolic::id_t lost_value( symbolic::c_arena& arena, std::uint8_t size );

    /// @brief whether @p name is the name of such a value
    [[nodiscard]] bool is_lost( std::string_view name ) noexcept;

    /// @brief symbol of part @p part in the state of a place, @p size bytes wide
    [[nodiscard]] std::string state_symbol( std::size_t part, std::uint8_t size );

    /// @brief number of the part with that symbol
    [[nodiscard]] std::optional< std::size_t > state_part( std::string_view name );

    /// @brief what a function does, as trees of effects and decisions. runs of a function start alike and part at
    ///        decisions, so together they are a tree. where runs come back to one place, the tree ends and the tree of
    ///        that place goes on, with expressions over the state it is entered with
    /// @note nothing is known of a called function, so nothing is moved past a call. what has been written is there
    ///       when it is made, and what is read later is a new value
    class c_effect_tree {
    public:
        using index_t = std::uint32_t;

        static constexpr index_t k_nowhere{ ~index_t{ } };

        struct node_t {
            enum class e_kind : std::uint8_t {
                effect,
                decision,
                jump, ///< to the tree of place m_head, with m_state
                end,
            };

            e_kind   m_kind{ };
            effect_t m_effect{ };

            symbolic::id_t m_condition{ symbolic::k_none };
            index_t        m_next{ k_nowhere };  ///< behind the effect, or where the condition holds
            index_t        m_other{ k_nowhere }; ///< where it does not hold. k_nowhere if no run went there
            bool           m_never{ };           ///< proven that nothing goes to m_other

            symbolic::id_t m_rax{ symbolic::k_none };
            symbolic::id_t m_second{ symbolic::k_none }; ///< see effect_run_t::m_second
            vector_t       m_xmm0{ k_no_vector };
            arch::e_trap   m_trap{ arch::e_trap::none };

            /// of an end: registers it may change, without those known to hold something else than before
            arch::c_register_set m_kept{ arch::k_win64.volatiles( ) };

            std::size_t                   m_head{ };
            std::vector< symbolic::id_t > m_state{ }; ///< by part, k_none if it is whatever is there

            /// for an effect with m_unwinding: a jump for each handler in case it catches, in order, up to the first
            /// step that is a part of the function, and a jump to that step
            std::vector< index_t > m_caught{ };

            index_t m_parent{ k_nowhere }; ///< none for the root of a tree
        };

        /// @brief a decision on the way to a node, and which way was taken
        struct taken_t {
            symbolic::id_t m_condition{ symbolic::k_none };
            bool           m_held{ };
        };

        /// @brief a place where runs come back to
        struct head_t {
            index_t                     m_first{ k_nowhere }; ///< root of its tree, k_nowhere if no run came there
            std::vector< std::uint8_t > m_sizes{ }; ///< of the parts of its state in bytes, 0 for one that is not used
        };

        c_effect_tree( ) = default;

        /// @brief takes trees made elsewhere. a node has to come after its parent, and the function begins at the first
        ///        one. a division has to come after the decisions that make sure it has a result
        c_effect_tree( std::vector< node_t > nodes, std::vector< head_t > heads ) noexcept
            : m_nodes{ std::move( nodes ) },
              m_heads{ std::move( heads ) },
              m_divisions_decided{ true } {}

        /// @brief whether two conditions never hold together, none if that is unknown
        using apart_t = std::function< std::optional< bool >( symbolic::id_t, symbolic::id_t ) >;

        /// @brief adds @p run and returns the nodes it goes through. if it contradicts an earlier run that has decided
        ///        alike, that is an error, and the trees stay as they were
        [[nodiscard]] std::expected< std::vector< index_t >, std::string > add(
            const symbolic::c_arena& arena, const effect_run_t& run, const apart_t& apart );

        [[nodiscard]] const std::vector< node_t >& nodes( ) const noexcept { return m_nodes; }

        /// @brief to replace expressions with equal ones, or to mark a side that is never taken
        [[nodiscard]] std::vector< node_t >& nodes( ) noexcept { return m_nodes; }

        [[nodiscard]] const std::vector< head_t >& heads( ) const noexcept { return m_heads; }

        /// @brief whether every division in here has a result for sure. false if some may have none, which nobody has
        ///        looked at
        [[nodiscard]] bool divisions_decided( ) const noexcept { return m_divisions_decided; }

        /// @brief decisions before @p node in its tree, in order
        [[nodiscard]] std::vector< taken_t > path_to( index_t node ) const;

        /// @brief loads and stores before @p node in its tree that go to memory of others
        [[nodiscard]] std::vector< index_t > accesses_before( index_t node ) const;

        /// @brief whether the function has called something or written to memory of others before @p node. it cannot be
        ///        started over then
        [[nodiscard]] bool acted_before( index_t node ) const;

    private:
        /// @brief whether other runs may go on from the end @p n: at an access of a null pointer, or at a call that did
        ///        not return this time
        [[nodiscard]] static bool others_go_on( const node_t& n ) noexcept;

        class c_adding;

        index_t append( node_t node, index_t parent );

        [[nodiscard]] index_t root_of( index_t node ) const;

        /// @brief the same as acted_before, but only within the tree of @p node
        [[nodiscard]] bool acts_before( index_t node ) const;

        std::vector< node_t > m_nodes{ };
        std::vector< head_t > m_heads{ };
        bool                  m_divisions_decided{ };
    };

    /// @brief takes out of the jumps what nothing in the trees depends on: whole parts of a state, and unused bits of
    ///        the others. of a word of flags, for example, a function looks at one bit if at any
    void drop_unused_state( symbolic::c_arena& arena, c_effect_tree& tree );

    /// @brief makes every value of @p tree be computed once, where parts of it were asked for (see
    ///        symbolic/expr/wholes.hpp)
    /// @note asking for bits after this makes new copies, so it comes last before code is generated
    void use_wholes( symbolic::c_arena& arena, c_effect_tree& tree );

    /// @brief takes out decisions that make no difference, and what only they depended on. the protector branches on
    ///        whatever is in the registers
    void drop_idle_decisions( symbolic::c_arena& arena, c_effect_tree& tree );

    /// @brief volatile registers the caller may still rely on: every call on a way back to it preserves them, and
    ///        nothing else is known to be in them at an end
    [[nodiscard]] arch::c_register_set may_be_kept( const c_effect_tree& tree );

    /// @brief whether an instruction taken over as it was computes in xmm registers. nothing else can be kept there
    ///        then
    [[nodiscard]] bool computes_in_vectors( const c_effect_tree& tree );

    /// @brief takes out of @p tree what calls get in xmm registers and what the function returns there, if each value
    ///        is in its register already, from the caller or from the call before. code that does not touch these
    ///        registers passes them on by itself. if one value on any way is not in place, all of them stay
    /// @param is_anything whether nobody has given a value to that symbol, so that anything in the register will do
    void drop_passed_on_vectors(
        symbolic::c_arena& arena, c_effect_tree& tree, const std::function< bool( std::string_view ) >& is_anything );

    /// @brief calls @p f for every expression in @p tree. it may replace them
    void for_each_expression( c_effect_tree& tree, const std::function< void( symbolic::id_t& ) >& f );

} // namespace devmp::devirt::model
