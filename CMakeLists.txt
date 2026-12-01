cmake_minimum_required(VERSION 3.28.0)
project(erim_ftp VERSION 1.2.0 LANGUAGES C CXX)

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

foreach(tgt erim-ftp-cli erim-ftp-gui)
    set_target_properties(${tgt} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_SOURCE_DIR}/bin"
        RUNTIME_OUTPUT_DIRECTORY_DEBUG "${PROJECT_SOURCE_DIR}/bin"
        RUNTIME_OUTPUT_DIRECTORY_RELEASE "${PROJECT_SOURCE_DIR}/bin"
        RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${PROJECT_SOURCE_DIR}/bin"
        RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL "${PROJECT_SOURCE_DIR}/bin"
    )
endforeach()

install(TARGETS erim-ftp-cli erim-ftp-gui RUNTIME DESTINATION bin)

add_custom_target(${PROJECT_NAME} DEPENDS erim-ftp-cli erim-ftp-gui)
