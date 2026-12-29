cmake_minimum_required(VERSION 3.20)
project(kmdo_native LANGUAGES C CXX)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(kmdo-hook-core STATIC ../sidecar/hooks.c)
target_include_directories(kmdo-hook-core PUBLIC ../sidecar)
target_compile_features(kmdo-hook-core PRIVATE c_std_11)
add_library(kmdo-pegtl INTERFACE)
target_include_directories(kmdo-pegtl INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/vendor/PEGTL/include)
target_compile_features(kmdo-pegtl INTERFACE cxx_std_23)

if(NOT KMDO_NODE_INCLUDE_DIR)
  find_path(KMDO_NODE_INCLUDE_DIR node_api.h PATH_SUFFIXES node include/node)
endif()
if(NOT KMDO_NODE_INCLUDE_DIR)
  message(FATAL_ERROR "Set KMDO_NODE_INCLUDE_DIR to the Node.js headers")
endif()

add_library(kmdo-kmd MODULE native-addon.cpp)
target_include_directories(kmdo-kmd PRIVATE ${KMDO_NODE_INCLUDE_DIR})
target_link_libraries(kmdo-kmd PRIVATE kmdo-pegtl)
if(WIN32)
  find_library(KMDO_NODE_LIBRARY NAMES node PATHS "${KMDO_NODE_INCLUDE_DIR}/../..")
  if(NOT KMDO_NODE_LIBRARY)
    message(FATAL_ERROR "node.lib was not found beside the Node.js headers")
  endif()
  target_link_libraries(kmdo-kmd PRIVATE "${KMDO_NODE_LIBRARY}")
endif()
target_compile_features(kmdo-kmd PRIVATE cxx_std_23)
target_compile_definitions(kmdo-kmd PRIVATE NAPI_VERSION=8)
if(MSVC)
  target_compile_options(kmdo-kmd PRIVATE /W4 /WX)
else()
  target_compile_options(kmdo-kmd PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
set_target_properties(kmdo-kmd PROPERTIES
  PREFIX ""
  SUFFIX ".node"
  LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/output"
  RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/output"
)
if(APPLE)
  target_link_options(kmdo-kmd PRIVATE "-undefined" "dynamic_lookup")
endif()
