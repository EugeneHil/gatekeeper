# Warnings are errors in every build, matching the Guardian family convention.
include_guard(GLOBAL)

add_library(gatekeeper_warnings INTERFACE)
if(MSVC)
    target_compile_options(gatekeeper_warnings INTERFACE /W4 /WX)
else()
    target_compile_options(gatekeeper_warnings INTERFACE
        -Wall -Wextra -Wpedantic -Werror)
endif()
