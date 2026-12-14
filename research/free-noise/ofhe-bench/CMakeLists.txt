cmake_minimum_required(VERSION 3.16)
project(ofhe_bench CXX)
set(CMAKE_CXX_STANDARD 17)
# Builds against an in-tree OpenFHE build (external/openfhe-development, not committed).
set(O "$ENV{HOME}/development/fully-homomorphic-encryption/external/openfhe-development")
find_package(OpenMP REQUIRED)
include_directories(${O}/src/pke/include ${O}/src/core/include ${O}/src/binfhe/include
                    ${O}/build/src/core ${O}/third-party/cereal/include ${O}/third-party/google-test/googletest/include)
link_directories(${O}/build/lib)
add_compile_options(-O3 -DMATHBACKEND=4)
add_executable(ckks_boot ckks_boot.cpp)
target_link_libraries(ckks_boot OPENFHEpke OPENFHEbinfhe OPENFHEcore OpenMP::OpenMP_CXX)
add_executable(workloads workloads.cpp)
target_link_libraries(workloads OPENFHEpke OPENFHEbinfhe OPENFHEcore OpenMP::OpenMP_CXX)
