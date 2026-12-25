set(ERIM_FTP_GUI_SRCS
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_main.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/presets.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/srcs/qr.cpp"
)
if(WIN32)
    list(APPEND ERIM_FTP_GUI_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_app.win.cpp"
        "${PROJECT_SOURCE_DIR}/resources/erim_ftp.rc"
    )
    add_executable(erim-ftp-gui WIN32 ${ERIM_FTP_GUI_SRCS})
else()
    list(APPEND ERIM_FTP_GUI_SRCS "${CMAKE_CURRENT_SOURCE_DIR}/srcs/gui_app.unix.cpp")
    add_executable(erim-ftp-gui ${ERIM_FTP_GUI_SRCS})
endif()

target_include_directories(erim-ftp-gui PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/includes"
    "${PROJECT_SOURCE_DIR}/dependencies"
)
target_link_libraries(erim-ftp-gui PRIVATE erim_ftp_app_common erim_ftp_core)
erim_apply_compiler_options(erim-ftp-gui)
erim_apply_gui_libs(erim-ftp-gui)

set_target_properties(erim-ftp-gui PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}"
    RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}"
)
