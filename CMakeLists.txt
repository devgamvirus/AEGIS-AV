cmake_minimum_required(VERSION 3.25)
project(AegisAV VERSION 0.5.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "AEGIS AV currently targets Windows 10/11 x64 only.")
endif()
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "AEGIS AV must be configured for x64.")
endif()

add_library(aegis_core STATIC
    src/hash_win.cpp
    src/hash_db.cpp
    src/pe_analyzer.cpp
    src/signature_win.cpp
    src/yara_runner_win.cpp
    src/quarantine_win.cpp
    src/report.cpp
    src/scanner.cpp
    src/exclusions.cpp
    src/schedule.cpp
    src/watcher_win.cpp
)

target_include_directories(aegis_core PUBLIC include)
target_include_directories(aegis_core PRIVATE src)
target_compile_features(aegis_core PUBLIC cxx_std_20)
target_compile_definitions(aegis_core PUBLIC
    UNICODE
    _UNICODE
    WIN32_LEAN_AND_MEAN
    NOMINMAX
    _WIN32_WINNT=0x0A00
    AEGIS_CMAKE_VERSION="${PROJECT_VERSION}"
)
target_link_libraries(aegis_core PUBLIC bcrypt wintrust crypt32 ole32 advapi32)

add_executable(aegis src/main.cpp)
target_link_libraries(aegis PRIVATE aegis_core)
target_compile_features(aegis PRIVATE cxx_std_20)

add_executable(aegis_gui WIN32 src/gui_win32.cpp)
target_link_libraries(aegis_gui PRIVATE aegis_core shell32 uuid comdlg32)
target_compile_features(aegis_gui PRIVATE cxx_std_20)

# Both executables are emitted to the same configuration folder. Copy assets
# once and make the GUI depend on the CLI target so a GUI-only build also gets them.
add_custom_command(TARGET aegis POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/config" "$<TARGET_FILE_DIR:aegis>/config"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_SOURCE_DIR}/rules" "$<TARGET_FILE_DIR:aegis>/rules"
    VERBATIM
)
add_dependencies(aegis_gui aegis)

# Warnings remain visible: /W4 with no global warning suppressions.
# Hardening: SDL checks, stack cookies (/GS is on by default in Release),
# Control Flow Guard, ASLR (DYNAMICBASE/HIGHENTROPYVA) and DEP (NXCOMPAT).
function(aegis_apply_build_hardening target)
    if(MSVC)
        target_compile_options(${target} PRIVATE
            /W4 /permissive- /EHsc /utf-8 /sdl /guard:cf /GS /Zc:__cplusplus)
        target_link_options(${target} PRIVATE
            /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /guard:cf)
    endif()
endfunction()

foreach(target aegis_core aegis aegis_gui)
    aegis_apply_build_hardening(${target})
endforeach()

include(CTest)
if(BUILD_TESTING)
    add_executable(aegis_tests tests/core_tests.cpp)
    target_link_libraries(aegis_tests PRIVATE aegis_core)
    target_compile_features(aegis_tests PRIVATE cxx_std_20)
    aegis_apply_build_hardening(aegis_tests)
    add_test(NAME aegis_core_tests COMMAND aegis_tests)

    add_executable(aegis_watcher_tests tests/watcher_tests.cpp)
    target_link_libraries(aegis_watcher_tests PRIVATE aegis_core)
    target_compile_features(aegis_watcher_tests PRIVATE cxx_std_20)
    aegis_apply_build_hardening(aegis_watcher_tests)
    add_test(NAME aegis_watcher_tests COMMAND aegis_watcher_tests)
    set_tests_properties(aegis_watcher_tests PROPERTIES TIMEOUT 150)

    add_executable(aegis_quarantine_tests tests/quarantine_tests.cpp)
    target_link_libraries(aegis_quarantine_tests PRIVATE aegis_core)
    target_compile_features(aegis_quarantine_tests PRIVATE cxx_std_20)
    aegis_apply_build_hardening(aegis_quarantine_tests)
    add_test(NAME aegis_quarantine_tests COMMAND aegis_quarantine_tests)
    set_tests_properties(aegis_quarantine_tests PROPERTIES TIMEOUT 120)
endif()
