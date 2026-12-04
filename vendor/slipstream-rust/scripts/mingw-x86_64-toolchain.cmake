# CMake toolchain for cross-compiling picoquic/picotls for
# x86_64-pc-windows-gnu from a Linux host. Used by build_picoquic.sh.
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)

set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
set(CMAKE_CXX_COMPILER x86_64-w64-mingw32-g++)
set(CMAKE_RC_COMPILER x86_64-w64-mingw32-windres)
set(CMAKE_AR x86_64-w64-mingw32-ar)
set(CMAKE_RANLIB x86_64-w64-mingw32-ranlib)

# Keep host programs (git, etc.) usable, but allow libraries and headers from
# the explicitly supplied OpenSSL prefix outside the sysroot.
set(CMAKE_FIND_ROOT_PATH /usr/x86_64-w64-mingw32)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)

# ws2tcpip.h's force-include pulls in Winsock entry points even for the
# compiler probe; keep the import libraries last on every link line.
set(CMAKE_C_STANDARD_LIBRARIES "-lws2_32 -liphlpapi" CACHE STRING "")
set(CMAKE_CXX_STANDARD_LIBRARIES "-lws2_32 -liphlpapi" CACHE STRING "")
