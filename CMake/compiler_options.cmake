# ==============================================================================
# Custom CMake Module: Compiler Options (estilo SCADA_M / IMNE Marista)
# ==============================================================================

function(erim_apply_compiler_options target_name)
    if(MSVC AND NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        target_compile_options(${target_name} PRIVATE
            /W4
            /permissive-
            $<$<CONFIG:Release>:/O2>
        )
    else()
        target_compile_options(${target_name} PRIVATE
            -Wall
            -Wextra
            -Wpedantic
            -Werror
            $<$<CONFIG:Debug>:-g>
            $<$<CONFIG:Release>:-O3 -march=native>
        )
    endif()
endfunction()
