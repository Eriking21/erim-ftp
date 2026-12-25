if(NOT TARGET erim_ftp_core)
    set(ERIM_FTP_CORE_SRCS
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/auth.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/ftp_server.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/sftp_server.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/vfs.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/activity_log.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/srcs/crypto.cpp"
    )
    if(WIN32)
        list(APPEND ERIM_FTP_CORE_SRCS
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/process_mgr.win.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/net_socket.win.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/tls_transport.win.cpp"
        )
    else()
        list(APPEND ERIM_FTP_CORE_SRCS
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/process_mgr.unix.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/net_socket.unix.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/srcs/tls_transport.unix.cpp"
        )
    endif()

    add_library(erim_ftp_core STATIC ${ERIM_FTP_CORE_SRCS})
    add_library(erim::ftp_core ALIAS erim_ftp_core)
    target_include_directories(erim_ftp_core PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/includes")
    target_compile_features(erim_ftp_core PUBLIC cxx_std_23)

    if(WIN32)
        target_compile_definitions(erim_ftp_core PUBLIC
            WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0A00 SECURITY_WIN32
        )
        target_link_libraries(erim_ftp_core PUBLIC
            ws2_32 secur32 crypt32 ncrypt bcrypt iphlpapi
        )
    else()
        find_package(OpenSSL QUIET)
        if(OpenSSL_FOUND)
            target_compile_definitions(erim_ftp_core PUBLIC ERIM_HAS_OPENSSL=1)
            target_link_libraries(erim_ftp_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)
        endif()
    endif()

    if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(erim_ftp_core PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()

if(NOT TARGET erim_ftp_driver)
    if(TARGET erim::snapshot)
        add_library(erim_ftp_driver SHARED "${CMAKE_CURRENT_SOURCE_DIR}/srcs/shared.cpp")
        add_library(erim::ftp_driver ALIAS erim_ftp_driver)
        target_include_directories(erim_ftp_driver PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/includes")
        target_link_libraries(erim_ftp_driver PRIVATE
            erim_ftp_core
            erim::snapshot
            erim::tickets
            erim::primitives
        )
        target_compile_features(erim_ftp_driver PRIVATE cxx_std_23)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang|GNU")
            target_compile_options(erim_ftp_driver PRIVATE -Wall -Wextra -Wpedantic)
        endif()
        set_target_properties(erim_ftp_driver PROPERTIES
            OUTPUT_NAME "ftp"
            PREFIX ""
        )
        if(DEFINED ERIM_RUNTIME_OUT_DIR AND NOT "${ERIM_RUNTIME_OUT_DIR}" STREQUAL "")
            set_target_properties(erim_ftp_driver PROPERTIES
                RUNTIME_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}/drivers"
                RUNTIME_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}/drivers"
                RUNTIME_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}/drivers"
                RUNTIME_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
                RUNTIME_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}/drivers"
                LIBRARY_OUTPUT_DIRECTORY                "${ERIM_RUNTIME_OUT_DIR}/drivers"
                LIBRARY_OUTPUT_DIRECTORY_DEBUG          "${ERIM_RUNTIME_OUT_DIR}/drivers"
                LIBRARY_OUTPUT_DIRECTORY_RELEASE        "${ERIM_RUNTIME_OUT_DIR}/drivers"
                LIBRARY_OUTPUT_DIRECTORY_RELWITHDEBINFO "${ERIM_RUNTIME_OUT_DIR}/drivers"
                LIBRARY_OUTPUT_DIRECTORY_MINSIZEREL     "${ERIM_RUNTIME_OUT_DIR}/drivers"
            )
        endif()
    endif()
endif()
