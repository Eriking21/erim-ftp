# ==============================================================================
# Custom CMake Module: Project Dependencies (dependencies/)
# ==============================================================================

add_library(erim_ftp_deps INTERFACE)

target_include_directories(erim_ftp_deps INTERFACE
    "${PROJECT_SOURCE_DIR}/dependencies"
)

if(EXISTS "${PROJECT_SOURCE_DIR}/dependencies/nlohmann/json.hpp")
    message(STATUS "[erim-ftp] Found vendored nlohmann/json.hpp in dependencies/")
else()
    find_package(nlohmann_json CONFIG REQUIRED)
    target_link_libraries(erim_ftp_deps INTERFACE nlohmann_json::nlohmann_json)
endif()
