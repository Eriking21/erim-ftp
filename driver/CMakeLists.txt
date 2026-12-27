if(NOT TARGET erim_ftp_headers)
    add_library(erim_ftp_headers INTERFACE)
    add_library(erim::ftp_headers ALIAS erim_ftp_headers)
    target_include_directories(erim_ftp_headers INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/includes>
    )
    if(TARGET erim::snapshots_headers)
        target_link_libraries(erim_ftp_headers INTERFACE
            erim::snapshots_headers
            erim::pools_headers
            erim::primitives
        )
    endif()
    target_compile_features(erim_ftp_headers INTERFACE cxx_std_23)
endif()

if(NOT TARGET ftp)
    if(NOT COMMAND erim_set_build_targets)
        if(ERIM_CMAKE_CONFIGS_DIR AND EXISTS "${ERIM_CMAKE_CONFIGS_DIR}/build_targets.cmake")
            include("${ERIM_CMAKE_CONFIGS_DIR}/build_targets.cmake")
        else()
            include("${CMAKE_CURRENT_SOURCE_DIR}/../../erim-cmake-configs/build_targets.cmake")
        endif()
    endif()
    erim_set_build_targets("srcs")
endif()
