cmake_minimum_required(VERSION 3.20)
project(rhythia_ac LANGUAGES CXX)

if(NOT WIN32 OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
   CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM|arm|aarch)")
  message(FATAL_ERROR "Rhythia AC requires Windows x64")
endif()

function(rac_target target)
  target_compile_features(${target} PRIVATE cxx_std_20)
  target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE _WIN32_WINNT=0x0A00)
  if(MSVC)
    target_compile_options(${target} PRIVATE /W4 /permissive- /EHsc)
  else()
    target_compile_options(${target} PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endfunction()

add_library(rac STATIC
  src/scanner.cpp src/modules.cpp src/memory.cpp src/integrity.cpp
  src/threads.cpp src/handles.cpp src/input.cpp src/telemetry.cpp src/transport.cpp)
rac_target(rac)
target_include_directories(rac PUBLIC include PRIVATE src)
target_link_libraries(rac PRIVATE wintrust crypt32 user32 bcrypt winhttp version advapi32)

add_library(rac_agent SHARED src/agent.cpp)
rac_target(rac_agent)
target_link_libraries(rac_agent PRIVATE rac)
set_target_properties(rac_agent PROPERTIES PREFIX "")

add_executable(rac_scan src/cli.cpp)
rac_target(rac_scan)
target_include_directories(rac_scan PRIVATE src)
target_link_libraries(rac_scan PRIVATE rac)
if(MINGW)
  target_link_options(rac_scan PRIVATE -municode)
endif()

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)
  add_library(rac_fixture SHARED tests/fixture.cpp)
  rac_target(rac_fixture)
  target_link_libraries(rac_fixture PRIVATE user32)
  set_target_properties(rac_fixture PROPERTIES PREFIX ""
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fixture"
    LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fixture")
  add_executable(rac_tests tests/tests.cpp)
  rac_target(rac_tests)
  target_include_directories(rac_tests PRIVATE src)
  target_link_libraries(rac_tests PRIVATE rac)
  add_executable(rac_agent_host tests/agent_host.cpp)
  rac_target(rac_agent_host)
  target_include_directories(rac_agent_host PRIVATE include src)
  add_dependencies(rac_agent_host rac_agent)
  if(MINGW)
    target_link_options(rac_tests PRIVATE -municode)
    target_link_options(rac_agent_host PRIVATE -municode)
  endif()
  add_test(NAME rac_self_tests COMMAND rac_tests $<TARGET_FILE:rac_fixture>)
  add_test(NAME rac_inert_image COMMAND rac_scan --inspect-image $<TARGET_FILE:rac_fixture>)
  add_test(NAME rac_map_demo COMMAND rac_scan --map-demo $<TARGET_FILE:rac_fixture>)
  add_test(NAME rac_live_input COMMAND rac_tests --input)
  set_tests_properties(rac_live_input PROPERTIES SKIP_RETURN_CODE 77)
  add_test(NAME rac_server_tests
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/telemetry_test.py")
  add_test(NAME rac_report_once
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/telemetry_test.py"
    --client ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:rac_scan>)
  add_test(NAME rac_agent_lifecycle
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/telemetry_test.py"
    --agent ${CMAKE_CROSSCOMPILING_EMULATOR} $<TARGET_FILE:rac_agent_host> $<TARGET_FILE:rac_agent>)
endif()
