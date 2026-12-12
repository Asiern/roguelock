cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(roguelock_swift_prototype)

find_program(SWIFTC swiftc
  HINTS "$ENV{HOME}/.local/share/roguelock/swift-6.4.4/usr/bin"
  REQUIRED
)
set(SWIFT_OBJECT ${CMAKE_CURRENT_BINARY_DIR}/roguelock_swift.o)
add_custom_command(
  OUTPUT ${SWIFT_OBJECT}
  COMMAND ${SWIFTC}
    -target armv7em-none-none-eabi
    -enable-experimental-feature Embedded
    -whole-module-optimization -parse-as-library -Osize
    -Xfrontend -disable-stack-protector
    -Xfrontend -function-sections
    -Xcc -fshort-enums
    -emit-object ${CMAKE_CURRENT_SOURCE_DIR}/src/main.swift
    -o ${SWIFT_OBJECT}
  DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/main.swift
  VERBATIM
)
target_sources(app PRIVATE src/bridge.c ${SWIFT_OBJECT})
