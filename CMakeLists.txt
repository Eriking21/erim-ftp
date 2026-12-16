cmake_minimum_required(VERSION 3.28.0)
project(erim_ftp VERSION 1.4.0 LANGUAGES C CXX)

option(ERIM_PORTABLE_DIST "Build portable binaries with static CRT for distribution" OFF)
set(ERIM_TARGET_ARCH "native" CACHE STRING "Target CPU architecture: native, x86-64, or i686")
set(ERIM_OUTPUT_DIR "" CACHE PATH "Override output directory for built executables")

if(ERIM_PORTABLE_DIST AND WIN32)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_C_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

set(srcs_dir "${PROJECT_SOURCE_DIR}/srcs")
set(includes_dir "${PROJECT_SOURCE_DIR}/includes")
set(deps_dir "${PROJECT_SOURCE_DIR}/dependencies")

include(CMake/compiler_options.cmake)
include(CMake/platform.cmake)
include(CMake/dependencies.cmake)

set(WORKSPACE_INCLUDES
    "${includes_dir}"
    "${deps_dir}"
    "${PROJECT_SOURCE_DIR}"
)

# Fontes compartilhadas do núcleo (exclui entrypoints e arquivos gui_*)
file(GLOB_RECURSE CORE_SRCS CONFIGURE_DEPENDS
    RELATIVE "${PROJECT_SOURCE_DIR}" "${srcs_dir}/*")
list(FILTER CORE_SRCS INCLUDE REGEX "^srcs/.*\\.(cpp|CPP|cc|CC|cxx|CXX)$")
list(FILTER CORE_SRCS EXCLUDE REGEX "(^|/)(main|gui_main)\\.cpp$")
list(FILTER CORE_SRCS EXCLUDE REGEX "(^|/)gui_")
list(FILTER CORE_SRCS EXCLUDE REGEX "(^|/)driver_")
erim_filter_platform_sources(CORE_SRCS)

# Fontes da interface gráfica (gui_*)
file(GLOB_RECURSE GUI_SRCS CONFIGURE_DEPENDS
    RELATIVE "${PROJECT_SOURCE_DIR}" "${srcs_dir}/gui_*")
list(FILTER GUI_SRCS INCLUDE REGEX "^srcs/.*\\.(cpp|CPP|cc|CC|cxx|CXX)$")
list(FILTER GUI_SRCS EXCLUDE REGEX "(^|/)gui_main\\.cpp$")
erim_filter_platform_sources(GUI_SRCS)

# ==============================================================================
# BIBLIOTECA COMPARTILHADA DO NÚCLEO (FTP / FTPS / SFTP / VFS / Registry)
# ==============================================================================
add_library(erim_ftp_core STATIC ${CORE_SRCS})
target_include_directories(erim_ftp_core PUBLIC ${WORKSPACE_INCLUDES})
target_link_libraries(erim_ftp_core PUBLIC erim_ftp_deps)
erim_apply_compiler_options(erim_ftp_core)
erim_apply_platform_libs(erim_ftp_core)

# ==============================================================================
# 1. BINÁRIO CLI: erim-ftp-cli
# ==============================================================================
if(WIN32)
    add_executable(erim-ftp-cli srcs/main.cpp resources/erim_ftp.rc)
else()
    add_executable(erim-ftp-cli srcs/main.cpp)
endif()
target_link_libraries(erim-ftp-cli PRIVATE erim_ftp_core)
erim_apply_compiler_options(erim-ftp-cli)

# ==============================================================================
# 2. BINÁRIO GUI: erim-ftp-gui
# ==============================================================================
if(WIN32)
    add_executable(erim-ftp-gui WIN32 srcs/gui_main.cpp ${GUI_SRCS} resources/erim_ftp.rc)
else()
    add_executable(erim-ftp-gui srcs/gui_main.cpp ${GUI_SRCS})
endif()
target_link_libraries(erim-ftp-gui PRIVATE erim_ftp_core)
erim_apply_compiler_options(erim-ftp-gui)
erim_apply_gui_libs(erim-ftp-gui)

if(ERIM_OUTPUT_DIR)
    set(ERIM_RUNTIME_OUT_DIR "${ERIM_OUTPUT_DIR}")
elseif(ERIM_PORTABLE_DIST)
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/dist")
else()
    set(ERIM_RUNTIME_OUT_DIR "${PROJECT_SOURCE_DIR}/bin")
endif()

foreach(tgt erim-ftp-cli erim-ftp-gui)
    set_target_properties(${tgt} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}"
    )
endforeach()

# ==============================================================================
# 3. DRIVER PLUGIN (opcional): drivers/ftp.dll (contrato erim_gallery/device_plugin.hpp)
#    So e gerado quando erim_gallery existe ao lado (workspace erim_projects),
#    mantendo os builds standalone/CI do erim-ftp inalterados.
# ==============================================================================
set(ERIM_GALLERY_DIR "${PROJECT_SOURCE_DIR}/../erim_gallery" CACHE PATH "Path to erim_gallery repository")
option(ERIM_FTP_BUILD_DRIVER "Build drivers/ftp.dll VirtualDevice plugin" ON)

set(ERIM_FTP_DRIVER_TARGETS "")
if(ERIM_FTP_BUILD_DRIVER AND EXISTS "${ERIM_GALLERY_DIR}/CMakeLists.txt")
    if(NOT TARGET erim::gallery)
        add_subdirectory("${ERIM_GALLERY_DIR}" "${CMAKE_BINARY_DIR}/erim_gallery")
    endif()

    add_library(ftp SHARED srcs/driver_ftp.cpp)
    # Os headers da gallery incluem "erim_primitives/..." e "erim_tickets/...": resolver
    # para as copias do workspace (as mesmas usadas pelo erim_gallery.dll), e nao para o
    # submodulo dependencies/erim_primitives fixado no erim-ftp.
    get_filename_component(ERIM_FTP_WORKSPACE_DIR "${ERIM_GALLERY_DIR}/.." ABSOLUTE)
    target_include_directories(ftp BEFORE PRIVATE "${ERIM_FTP_WORKSPACE_DIR}")
    target_link_libraries(ftp PRIVATE erim_ftp_core erim::gallery)
    erim_apply_compiler_options(ftp)
    set_target_properties(ftp PROPERTIES
        PREFIX ""
        OUTPUT_NAME "ftp"
        RUNTIME_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_DEBUG "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_RELEASE "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
        LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL "${ERIM_RUNTIME_OUT_DIR}/drivers"
    )
    list(APPEND ERIM_FTP_DRIVER_TARGETS ftp)
else()
    message(STATUS "[erim-ftp] erim_gallery nao encontrado em '${ERIM_GALLERY_DIR}' - drivers/ftp.dll ignorado.")
endif()

install(TARGETS erim-ftp-cli erim-ftp-gui RUNTIME DESTINATION bin)

add_custom_target(${PROJECT_NAME} DEPENDS erim-ftp-cli erim-ftp-gui ${ERIM_FTP_DRIVER_TARGETS})
