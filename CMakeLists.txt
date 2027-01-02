cmake_minimum_required( VERSION 3.25 )

project( devmp VERSION 0.3.0 LANGUAGES C CXX ASM_MASM )

if( NOT CMAKE_GENERATOR MATCHES "Multi-Config" )
    message( FATAL_ERROR "Use the presets: cmake --preset msvc or clang (Ninja Multi-Config)." )
endif( )

if( NOT CMAKE_SIZEOF_VOID_P EQUAL 8 )
    message( FATAL_ERROR "devmp is x64 only: configure from an x64 developer prompt." )
endif( )

if( NOT EXISTS "${CMAKE_SOURCE_DIR}/third_party/unicorn/CMakeLists.txt" OR NOT EXISTS "${CMAKE_SOURCE_DIR}/third_party/zydis/CMakeLists.txt" )
    message( FATAL_ERROR "The submodules are missing: git submodule update --init --recursive" )
endif( )

set( UNICORN_ARCH "x86" CACHE STRING "" FORCE )
set( UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE )
set( UNICORN_INSTALL OFF CACHE BOOL "" FORCE )
add_subdirectory( third_party/unicorn EXCLUDE_FROM_ALL SYSTEM )

set( ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE )
set( ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE )
set( ZYDIS_BUILD_TESTS OFF CACHE BOOL "" FORCE )
set( ZYDIS_FEATURE_ENCODER OFF CACHE BOOL "" FORCE )
set( ZYDIS_FEATURE_FORMATTER OFF CACHE BOOL "" FORCE )
set( ZYDIS_FEATURE_SEGMENT OFF CACHE BOOL "" FORCE )
add_subdirectory( third_party/zydis EXCLUDE_FROM_ALL SYSTEM )

include( cmake/llvm.cmake )

add_library( devmp_warnings INTERFACE )
target_compile_options( devmp_warnings INTERFACE
    $<$<COMPILE_LANGUAGE:C,CXX>:/W4;/WX;/external:W0;/permissive-;/utf-8;/Zc:__cplusplus>
    $<$<COMPILE_LANG_AND_ID:CXX,MSVC>:/external:anglebrackets>
    $<$<COMPILE_LANG_AND_ID:CXX,Clang>:-Wno-unused-command-line-argument;-Wno-missing-designated-field-initializers> )

target_compile_definitions( devmp_warnings INTERFACE
    $<$<COMPILE_LANGUAGE:C,CXX>:NOMINMAX;WIN32_LEAN_AND_MEAN> )

add_library( devmp_core STATIC )
add_library( devmp_diagnostics STATIC
    src/diagnostics/environment.hpp
    src/diagnostics/failure.cpp
    src/diagnostics/failure.hpp
    src/diagnostics/journal.hpp
    src/diagnostics/journal.cpp
    src/diagnostics/output.cpp
    src/diagnostics/output.hpp
    src/diagnostics/profile.cpp
    src/diagnostics/profile.hpp
)
target_compile_features( devmp_diagnostics PUBLIC cxx_std_23 )
target_include_directories( devmp_diagnostics PUBLIC src )
target_link_libraries( devmp_diagnostics PRIVATE devmp_warnings )

add_library( devmp_instruction STATIC
    src/arch/calling_convention.hpp
    src/arch/registers.hpp
    src/arch/x64/branches.hpp
    src/arch/x64/decoder.cpp
    src/arch/x64/decoder.hpp
    src/arch/x64/encoder.cpp
    src/arch/x64/encoder.hpp
    src/arch/x64/instruction.hpp
)
target_compile_features( devmp_instruction PUBLIC cxx_std_23 )
target_include_directories( devmp_instruction PUBLIC src )
target_link_libraries( devmp_instruction PRIVATE Zydis devmp_warnings )

add_library( devmp_pe STATIC
    src/binary/windows/exception.hpp
    src/binary/windows/dll_search.cpp
    src/binary/windows/dll_search.hpp
    src/binary/windows/image_check.cpp
    src/binary/windows/image_check.hpp
    src/binary/windows/pe.hpp
    src/binary/address.hpp
    src/binary/bytes.hpp
    src/binary/pe/call_sites.cpp
    src/binary/pe/cxx_function.cpp
    src/binary/pe/call_sites.hpp
    src/binary/pe/editor.cpp
    src/binary/pe/editor.hpp
    src/binary/pe/file.cpp
    src/binary/pe/file.hpp
    src/binary/pe/guard_tables.cpp
    src/binary/pe/guard_tables.hpp
    src/binary/pe/image.cpp
    src/binary/pe/image.hpp
    src/binary/pe/object.cpp
    src/binary/pe/object.hpp
    src/binary/pe/frame.cpp
    src/binary/pe/frame.hpp
    src/binary/pe/scope_table.cpp
    src/binary/pe/scope_table.hpp
    src/binary/pe/unwind.hpp
)
target_compile_features( devmp_pe PUBLIC cxx_std_23 )
target_include_directories( devmp_pe PUBLIC src )
target_link_libraries( devmp_pe PRIVATE devmp_warnings )
add_library( devmp_emulation STATIC
    src/emulation/processor/code_memory.cpp
    src/emulation/processor/code_memory.hpp
    src/emulation/processor/fault.hpp
    src/emulation/processor/host_instructions.cpp
    src/emulation/processor/host_processor.cpp
    src/emulation/processor/host_processor.hpp
    src/emulation/processor/host_step.asm
    src/emulation/processor/layout.hpp
    src/emulation/processor/machine.cpp
    src/emulation/processor/machine.hpp
    src/emulation/processor/machine_state.hpp
    src/emulation/processor/processor.cpp
    src/emulation/processor/processor.hpp
    src/emulation/processor/steps.cpp
    src/emulation/processor/steps.hpp
    src/emulation/processor/watched_memory.cpp
    src/emulation/processor/watched_memory.hpp
)
target_compile_features( devmp_emulation PUBLIC cxx_std_23 )
target_include_directories( devmp_emulation PUBLIC src )
target_link_libraries( devmp_emulation PRIVATE devmp_instruction unicorn devmp_warnings )

add_library( devmp_windows STATIC
    src/emulation/windows/api.cpp
    src/emulation/windows/api.hpp
    src/emulation/windows/exceptions.cpp
    src/emulation/windows/exceptions.hpp
    src/emulation/windows/process.cpp
    src/emulation/windows/process.hpp
)
target_link_libraries( devmp_windows PUBLIC devmp_emulation devmp_diagnostics devmp_pe PRIVATE devmp_warnings )
target_sources( devmp_core PRIVATE
    src/emulation/call_spec.cpp
    src/emulation/call_spec.hpp
    src/emulation/emulator.cpp
    src/emulation/emulator_calls.cpp
    src/emulation/emulator.hpp
    src/emulation/emulator_pool.cpp
    src/emulation/emulator_pool.hpp
    src/emulation/answers.cpp
    src/emulation/answers.hpp
    src/emulation/facts.hpp
    src/emulation/program.cpp
    src/emulation/program.hpp
    src/emulation/caller.cpp
    src/emulation/caller.hpp
    src/emulation/thrown.cpp
    src/emulation/thrown.hpp
    src/emulation/windows/loader.cpp
    src/emulation/windows/loader.hpp
)

target_sources( devmp_core PRIVATE
    src/random.hpp
    src/symbolic/expr/bit_test.cpp
    src/symbolic/expr/bit_test.hpp
    src/symbolic/expr/compiled.cpp
    src/symbolic/expr/compiled.hpp
    src/symbolic/expr/demanded.cpp
    src/symbolic/expr/demanded.hpp
    src/symbolic/expr/evaluate.cpp
    src/symbolic/expr/expr.cpp
    src/symbolic/expr/expr.hpp
    src/symbolic/expr/fold.cpp
    src/symbolic/expr/fold.hpp
    src/symbolic/expr/known_bits.cpp
    src/symbolic/expr/known_bits.hpp
    src/symbolic/expr/print.cpp
    src/symbolic/expr/simplify.cpp
    src/symbolic/expr/statistics.hpp
    src/symbolic/expr/value.hpp
    src/symbolic/expr/value_set.cpp
    src/symbolic/expr/value_set.hpp
    src/symbolic/expr/walk.hpp
    src/symbolic/expr/wholes.cpp
    src/symbolic/expr/wholes.hpp
)

target_sources( devmp_core PRIVATE
    src/symbolic/llvm/expressions.cpp
    src/symbolic/llvm/expressions.hpp
    src/symbolic/llvm/module.cpp
    src/symbolic/llvm/module.hpp
    src/symbolic/llvm/operation.cpp
    src/symbolic/llvm/operation.hpp
    src/symbolic/llvm/pipeline.cpp
    src/symbolic/llvm/pipeline.hpp
)

target_sources( devmp_core PRIVATE
    src/symbolic/solver/bdd.cpp
    src/symbolic/solver/bdd.hpp
    src/symbolic/solver/bit_blaster.cpp
    src/symbolic/solver/bit_blaster.hpp
    src/symbolic/solver/bit_vectors.cpp
    src/symbolic/solver/bit_vectors.hpp
    src/symbolic/solver/cases.cpp
    src/symbolic/solver/cases.hpp
    src/symbolic/solver/comparison.cpp
    src/symbolic/solver/comparison.hpp
    src/symbolic/solver/conditions.cpp
    src/symbolic/solver/conditions.hpp
    src/symbolic/solver/needed_bits.cpp
    src/symbolic/solver/needed_bits.hpp
    src/symbolic/solver/replacement.cpp
    src/symbolic/solver/replacement.hpp
    src/symbolic/solver/statistics.hpp
    src/symbolic/solver/synthesis.cpp
    src/symbolic/solver/synthesis.hpp
    src/symbolic/solver/table_reads.cpp
    src/symbolic/solver/table_reads.hpp
    src/symbolic/solver/table_values.cpp
    src/symbolic/solver/table_values.hpp
    src/symbolic/solver/values.cpp
    src/symbolic/solver/values.hpp
)

target_sources( devmp_core PRIVATE
    src/arch/x64/execute.cpp
    src/arch/x64/execute.hpp
    src/arch/x64/flags.cpp
    src/arch/x64/flags.hpp
    src/arch/x64/lazy_flags.hpp
    src/arch/x64/machine.cpp
    src/arch/x64/machine.hpp
    src/arch/x64/memory.cpp
    src/arch/x64/memory.hpp
    src/arch/x64/operations.cpp
    src/arch/x64/operations.hpp
    src/arch/x64/registers.cpp
    src/arch/x64/registers.hpp
    src/arch/x64/vector.cpp
    src/arch/x64/vector.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/vmprotect/discover.cpp
    src/devirt/vmprotect/discover.hpp
    src/devirt/vmprotect/callees.cpp
    src/devirt/vmprotect/callers.cpp
    src/devirt/vmprotect/callers.hpp
    src/devirt/vmprotect/exceptions.cpp
    src/devirt/vmprotect/exceptions.hpp
    src/devirt/vmprotect/handler_behaviour.cpp
    src/devirt/vmprotect/handler_behaviour.hpp
    src/devirt/vmprotect/fault_frame.cpp
    src/devirt/vmprotect/fault_frame.hpp
    src/devirt/vmprotect/handlers.cpp
    src/devirt/vmprotect/import_references.cpp
    src/devirt/vmprotect/import_references.hpp
    src/devirt/vmprotect/kept_registers.cpp
    src/devirt/vmprotect/kept_registers.hpp
    src/devirt/vmprotect/left_code.cpp
    src/devirt/vmprotect/left_code.hpp
    src/devirt/vmprotect/native_code.cpp
    src/devirt/vmprotect/native_code.hpp
    src/devirt/vmprotect/no_return.cpp
    src/devirt/vmprotect/stack_arguments.cpp
    src/devirt/vmprotect/stack_pointer.cpp
    src/devirt/vmprotect/taken_registers.cpp
    src/devirt/vmprotect/stack_arguments.hpp
    src/devirt/vmprotect/handlers.hpp
    src/devirt/vmprotect/reach.cpp
    src/devirt/vmprotect/reach.hpp
    src/devirt/vmprotect/register_arguments.cpp
    src/devirt/vmprotect/register_arguments.hpp
    src/devirt/vmprotect/registers.cpp
    src/devirt/vmprotect/registers.hpp
    src/devirt/vmprotect/sections.cpp
    src/devirt/vmprotect/sections.hpp
    src/devirt/vmprotect/split.cpp
    src/devirt/vmprotect/split.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/replay/consumption.cpp
    src/devirt/replay/consumption.hpp
    src/devirt/replay/effects.cpp
    src/devirt/replay/effects.hpp
    src/devirt/replay/heads.cpp
    src/devirt/replay/heads.hpp
    src/devirt/replay/memory.cpp
    src/devirt/replay/memory.hpp
    src/devirt/replay/pinned_machine.cpp
    src/devirt/replay/pinned_machine.hpp
    src/devirt/replay/replay.cpp
    src/devirt/replay/replay.hpp
    src/devirt/replay/run_check.cpp
    src/devirt/replay/run_check.hpp
    src/devirt/replay/walk.cpp
    src/devirt/replay/walk.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/model/effects.cpp
    src/devirt/model/effects.hpp
    src/devirt/model/function_model.cpp
    src/devirt/model/function_model.hpp
    src/devirt/model/native_function.cpp
    src/devirt/model/native_function.hpp
    src/devirt/model/run.cpp
    src/devirt/model/run.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/recovery/loops/cut_run.cpp
    src/devirt/recovery/loops/cut_run.hpp
    src/devirt/recovery/loops/equal_exits.cpp
    src/devirt/recovery/loops/equal_exits.hpp
    src/devirt/recovery/loops/liveness.cpp
    src/devirt/recovery/loops/liveness.hpp
    src/devirt/recovery/loops/loop.cpp
    src/devirt/recovery/loops/loop.hpp
    src/devirt/recovery/loops/pool.cpp
    src/devirt/recovery/loops/pool.hpp
    src/devirt/recovery/loops/positions.cpp
    src/devirt/recovery/loops/positions.hpp
    src/devirt/recovery/loops/trace_state.cpp
    src/devirt/recovery/loops/trace_state.hpp
    src/devirt/recovery/loops/transitions.cpp
    src/devirt/recovery/loops/transitions.hpp
    src/devirt/recovery/loops/unify.cpp
    src/devirt/recovery/loops/unify.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/recovery/blocks/calls.cpp
    src/devirt/recovery/blocks/handlers.cpp
    src/devirt/recovery/blocks/left_over.cpp
    src/devirt/recovery/blocks/left_over.hpp
    src/devirt/recovery/blocks/lift.cpp
    src/devirt/recovery/blocks/lift.hpp
    src/devirt/recovery/blocks/machine.cpp
    src/devirt/recovery/blocks/machine.hpp
    src/devirt/recovery/blocks/parts.cpp
    src/devirt/recovery/blocks/parts.hpp
    src/devirt/recovery/blocks/places.hpp
    src/devirt/recovery/blocks/reserved.cpp
    src/devirt/recovery/blocks/tables.cpp
    src/devirt/recovery/blocks/separation.cpp
    src/devirt/recovery/blocks/separation.hpp
    src/devirt/recovery/blocks/shared_stack.cpp
    src/devirt/recovery/blocks/state.cpp
    src/devirt/recovery/blocks/state.hpp
    src/devirt/recovery/blocks/tree.cpp
    src/devirt/recovery/blocks/tree.hpp
    src/devirt/recovery/blocks/vm_entry.cpp
    src/devirt/recovery/blocks/vm_entry.hpp
    src/devirt/recovery/blocks/work_list.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/recovery/memory/branches.cpp
    src/devirt/recovery/memory/branches.hpp
    src/devirt/recovery/memory/cells.cpp
    src/devirt/recovery/memory/cells.hpp
    src/devirt/recovery/memory/native_memory.cpp
    src/devirt/recovery/memory/native_memory.hpp
    src/devirt/recovery/memory/rewriter.cpp
    src/devirt/recovery/memory/rewriter.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/recovery/measure.cpp
    src/devirt/recovery/measure.hpp
    src/devirt/recovery/refusal.hpp
    src/devirt/recovery/simplify.cpp
    src/devirt/recovery/simplify.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/recovery/paths/call_conditions.cpp
    src/devirt/recovery/paths/call_conditions.hpp
    src/devirt/recovery/paths/call_inputs.cpp
    src/devirt/recovery/paths/call_inputs.hpp
    src/devirt/recovery/paths/call_pieces.cpp
    src/devirt/recovery/paths/call_pieces.hpp
    src/devirt/recovery/paths/call_values.cpp
    src/devirt/recovery/paths/call_values.hpp
    src/devirt/recovery/paths/coverage.cpp
    src/devirt/recovery/paths/coverage.hpp
    src/devirt/recovery/paths/explore.cpp
    src/devirt/recovery/paths/explore.hpp
    src/devirt/recovery/paths/explore_calls.cpp
    src/devirt/recovery/paths/explore_calls.hpp
    src/devirt/recovery/paths/growing_model.cpp
    src/devirt/recovery/paths/growing_model.hpp
    src/devirt/recovery/paths/guarded_solver.cpp
    src/devirt/recovery/paths/guarded_solver.hpp
    src/devirt/recovery/paths/leftovers.cpp
    src/devirt/recovery/paths/leftovers.hpp
    src/devirt/recovery/paths/input_variation.cpp
    src/devirt/recovery/paths/input_variation.hpp
    src/devirt/recovery/paths/lent_memory.cpp
    src/devirt/recovery/paths/lent_memory.hpp
    src/devirt/recovery/paths/merge.cpp
    src/devirt/recovery/paths/merge.hpp
    src/devirt/recovery/paths/merge_state.cpp
    src/devirt/recovery/paths/merge_state.hpp
    src/devirt/recovery/paths/merge_trace.cpp
    src/devirt/recovery/paths/merge_trace.hpp
    src/devirt/recovery/paths/missing_inputs.cpp
    src/devirt/recovery/paths/missing_inputs.hpp
    src/devirt/recovery/paths/reach_code.cpp
    src/devirt/recovery/paths/reach_code.hpp
    src/devirt/recovery/paths/read_run.cpp
    src/devirt/recovery/paths/read_run.hpp
    src/devirt/recovery/paths/run_end.cpp
    src/devirt/recovery/paths/run_end.hpp
    src/devirt/recovery/paths/sampling.cpp
    src/devirt/recovery/paths/sampling.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/function/analysis.cpp
    src/devirt/function/analysis.hpp
    src/devirt/function/arguments.cpp
    src/devirt/function/arguments.hpp
    src/devirt/function/calls.cpp
    src/devirt/function/calls.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/codegen/code.cpp
    src/devirt/codegen/code.hpp
    src/devirt/codegen/compile.cpp
    src/devirt/codegen/compile.hpp
    src/devirt/codegen/effects_writer.cpp
    src/devirt/codegen/free_pascal.cpp
    src/devirt/codegen/free_pascal.hpp
    src/devirt/codegen/handler_entries.cpp
    src/devirt/codegen/handler_entries.hpp
    src/devirt/codegen/ir_writer.hpp
    src/devirt/codegen/model_writer.cpp
    src/devirt/codegen/native_writer.cpp
    src/devirt/codegen/values.cpp
    src/devirt/codegen/values.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/judge/calling.cpp
    src/devirt/judge/calling.hpp
    src/devirt/judge/calling_code.cpp
    src/devirt/judge/calling_code.hpp
    src/devirt/judge/choose.cpp
    src/devirt/judge/choose.hpp
    src/devirt/judge/choose_calling.cpp
    src/devirt/judge/clobbers.cpp
    src/devirt/judge/clobbers.hpp
    src/devirt/judge/compare.cpp
    src/devirt/judge/compare.hpp
    src/devirt/judge/failing.cpp
    src/devirt/judge/failing.hpp
    src/devirt/judge/idle_bytes.cpp
    src/devirt/judge/idle_bytes.hpp
    src/devirt/judge/live_code.cpp
    src/devirt/judge/live_code.hpp
    src/devirt/judge/moved_frame.cpp
    src/devirt/judge/moved_frame.hpp
    src/devirt/judge/moved_image.cpp
    src/devirt/judge/moved_image.hpp
    src/devirt/judge/results.cpp
    src/devirt/judge/results.hpp
    src/devirt/judge/run_comparison.cpp
    src/devirt/judge/run_comparison.hpp
    src/devirt/judge/seen_run.hpp
    src/devirt/judge/test_calls.cpp
    src/devirt/judge/test_calls.hpp
    src/devirt/judge/throws.cpp
    src/devirt/judge/throws.hpp
    src/devirt/judge/touched.cpp
    src/devirt/judge/touched.hpp
    src/devirt/judge/uncovered_code.cpp
    src/devirt/judge/uncovered_code.hpp
    src/devirt/judge/variants.cpp
    src/devirt/judge/variants.hpp
    src/devirt/judge/varied_inputs.cpp
    src/devirt/judge/varied_inputs.hpp
    src/devirt/judge/vector_use.cpp
    src/devirt/judge/vector_use.hpp
    src/devirt/judge/watched_run.cpp
    src/devirt/judge/watched_run.hpp
)

target_sources( devmp_core PRIVATE
    src/devirt/code_search.cpp
    src/devirt/code_search.hpp
    src/devirt/program.cpp
    src/devirt/program.hpp
    src/devirt/rebuild.cpp
    src/devirt/rebuild.hpp
    src/devirt/own_tables.cpp
    src/devirt/own_tables.hpp
    src/devirt/restored_imports.cpp
    src/devirt/restored_imports.hpp
    src/devirt/rebuilt_comparison.cpp
    src/devirt/rebuilt_comparison.hpp
)
target_compile_features( devmp_core PUBLIC cxx_std_23 )
target_include_directories( devmp_core PUBLIC ${CMAKE_SOURCE_DIR}/src )
target_link_libraries( devmp_core PUBLIC devmp_windows devmp_emulation devmp_diagnostics devmp_pe devmp_instruction PRIVATE devmp_llvm devmp_warnings )
target_link_options( devmp_core INTERFACE "/STACK:67108864" )

add_executable( devmp src/main.cpp src/devmp.manifest )
target_link_libraries( devmp PRIVATE devmp_core devmp_warnings )
target_compile_definitions( devmp PRIVATE DEVMP_VERSION="${PROJECT_VERSION}" )

option( DEVMP_TESTS "build the unit tests" OFF )

if( DEVMP_TESTS )
    enable_testing( )
    add_subdirectory( tests )
endif( )
