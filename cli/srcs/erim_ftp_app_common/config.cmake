target_include_directories(${erim_target_name} PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/includes"
    "${PROJECT_SOURCE_DIR}/dependencies"
)
target_link_libraries(${erim_target_name} PUBLIC erim_ftp_core erim_ftp_deps)
erim_apply_compiler_options(${erim_target_name})
