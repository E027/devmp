#include "output.hpp"

#include <format>
#include <fstream>
#include <ostream>
#include <print>
#include <utility>

namespace devmp::diagnostics {

    namespace {

        class c_file_sink final : public c_sink {
        public:
            explicit c_file_sink( std::ofstream file ) : m_file{ std::move( file ) } {}

            void write( const std::string_view heading, const line_t& line ) override {
                std::println( m_file, "{} {:7} {}", heading, name_of( line.m_level ), line.m_text );
            }

            void flush( ) override { m_file.flush( ); }

        private:
            std::ofstream m_file;
        };

        class c_console_sink final : public c_sink {
        public:
            explicit c_console_sink( std::string indent ) : m_indent{ std::move( indent ) } {}

            void write( std::string_view, const line_t& line ) override {
                std::println( "{}{}: {}", m_indent, name_of( line.m_level ), line.m_text );
            }

        private:
            std::string m_indent;
        };

    } // namespace

    std::expected< sink_t, std::string > file_sink( const std::filesystem::path& path ) {
        std::ofstream file{ path };

        if ( !file )
            return std::unexpected( std::format( "cannot write {}", path.string( ) ) );

        return std::make_unique< c_file_sink >( std::move( file ) );
    }

    sink_t console_sink( std::string indent ) {
        return std::make_unique< c_console_sink >( std::move( indent ) );
    }

    std::string brief( const std::string_view text, const std::size_t most ) {
        if ( text.size( ) <= most )
            return std::string{ text };

        return std::format( "{} ... {}", text.substr( 0, most / 2 ), text.substr( text.size( ) - ( most / 2 ) ) );
    }

    void c_output::add( sink_t sink, const e_level least ) {
        const std::scoped_lock lock{ m_mutex };

        m_sinks.push_back( { std::move( sink ), least } );
    }

    void c_output::write( const std::string_view heading, const c_journal& journal ) {
        const std::scoped_lock lock{ m_mutex };

        for ( const auto& line : journal.lines( ) )
            for ( const auto& [ sink, least ] : m_sinks )
                if ( line.m_level >= least )
                    sink->write( heading, line );

        for ( const auto& [ sink, least ] : m_sinks )
            sink->flush( );
    }

} // namespace devmp::diagnostics
