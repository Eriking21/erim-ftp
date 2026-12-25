set(ERIM_FTP_APP_COMMON_SRCS
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/cli.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/registry.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/server_launcher.cpp"
)
if(WIN32)
    list(APPEND ERIM_FTP_APP_COMMON_SRCS "${PROJECT_SOURCE_DIR}/driver/srcs/process_mgr.win.cpp")
else()
    list(APPEND ERIM_FTP_APP_COMMON_SRCS "${PROJECT_SOURCE_DIR}/driver/srcs/process_mgr.unix.cpp")
endif()
add_library(erim_ftp_app_common STATIC ${ERIM_FTP_APP_COMMON_SRCS})
target_include_directories(erim_ftp_app_common PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/includes"
    "${PROJECT_SOURCE_DIR}/dependencies"
)
target_link_libraries(erim_ftp_app_common PUBLIC erim_ftp_core erim_ftp_deps)
erim_apply_compiler_options(erim_ftp_app_common)

if(WIN32)
    add_executable(erim-ftp-cli
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/main.cpp"
        "${PROJECT_SOURCE_DIR}/resources/erim_ftp.rc"
    )
else()
    add_executable(erim-ftp-cli "${CMAKE_CURRENT_SOURCE_DIR}/srcs/main.cpp")
endif()
target_link_libraries(erim-ftp-cli PRIVATE erim_ftp_app_common erim_ftp_core)
erim_apply_compiler_options(erim-ftp-cli)

set_target_properties(erim-ftp-cli PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}"
)
