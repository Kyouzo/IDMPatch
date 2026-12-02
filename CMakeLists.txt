cmake_minimum_required(VERSION 3.15)
project(IDMPatch LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(IDMPatch IDMPatch.cpp IDMPatch.h IDMPatch.rc)

# wmain is the entry point. MSVC finds it under UNICODE; MinGW needs -municode.
if(MSVC)
    add_compile_options(/W4 /permissive- /EHsc)
    # Embedding the .rc manifest and letting the linker generate one conflict.
    target_link_options(IDMPatch PRIVATE /MANIFEST:NO)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
    if(MINGW)
        target_link_options(IDMPatch PRIVATE -municode)
    endif()
endif()

target_link_libraries(IDMPatch PRIVATE advapi32)

install(TARGETS IDMPatch DESTINATION bin)
