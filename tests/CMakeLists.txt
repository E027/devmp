function( devmp_test name )
    add_executable( ${name}_check ${name}_check.cpp )
    target_link_libraries( ${name}_check PRIVATE devmp_core devmp_warnings )
    add_test( NAME ${name} COMMAND ${name}_check )
endfunction( )

devmp_test( blocks )
devmp_test( callees )
devmp_test( calling_frame )
devmp_test( calling_values )
devmp_test( code )
devmp_test( cxx_function )
devmp_test( excepting )
devmp_test( exceptions )
devmp_test( explore )
devmp_test( expr )
devmp_test( expr_rules )
devmp_test( failure )
devmp_test( instruction )
devmp_test( judge )
devmp_test( llvm )
devmp_test( machine )
devmp_test( pe )
devmp_test( program )
devmp_test( restored_imports )
devmp_test( scope_table )
devmp_test( vector_results )
devmp_test( vm_entry )
devmp_test( x64 )
devmp_test( x64_execute )

# built from the sources, with the checks of the standard library on
set( expr ${CMAKE_SOURCE_DIR}/src/symbolic/expr )
add_executable( expr_random_check expr_random_check.cpp
    ${expr}/compiled.cpp ${expr}/evaluate.cpp ${expr}/expr.cpp ${expr}/fold.cpp ${expr}/known_bits.cpp
    ${expr}/print.cpp ${expr}/simplify.cpp
    ${CMAKE_SOURCE_DIR}/src/symbolic/solver/needed_bits.cpp ${CMAKE_SOURCE_DIR}/src/symbolic/solver/table_values.cpp
    ${CMAKE_SOURCE_DIR}/src/diagnostics/profile.cpp )
target_compile_features( expr_random_check PRIVATE cxx_std_23 )
target_include_directories( expr_random_check PRIVATE ${CMAKE_SOURCE_DIR}/src )
target_link_libraries( expr_random_check PRIVATE devmp_warnings )
target_compile_definitions( expr_random_check PRIVATE _MSVC_STL_HARDENING=1 )
add_test( NAME expr_random COMMAND expr_random_check )

# a copy of this program stands for one with a manifest
add_executable( dll_search_check dll_search_check.cpp )
target_link_libraries( dll_search_check PRIVATE devmp_windows devmp_warnings )
target_link_options( dll_search_check PRIVATE
    "/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='amd64' publicKeyToken='6595b64144ccf1df' language='*'" )
add_test( NAME dll_search COMMAND dll_search_check )

target_compile_options( x64_execute_check PRIVATE $<$<CXX_COMPILER_ID:Clang>:-mssse3 -msse4.1> )
