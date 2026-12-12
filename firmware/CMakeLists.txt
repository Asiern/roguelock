cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})

project(roguelock LANGUAGES CXX)

target_include_directories(app PRIVATE include)

target_sources(app PRIVATE src/main.cpp
    include/config.h
    include/device.h
    include/lock.h
    include/bytes.h
    include/ble_pipe.h
    include/fragmenter.h
    include/secure_channel.h
    include/messages.h
    include/dispatcher.h
    include/control_channel.h
    src/device.cpp
    src/ble_pipe.cpp
    src/ble_gatt.c
    src/fragmenter.cpp
    src/secure_channel.cpp
    src/dispatcher.cpp
    src/control_channel.cpp
    src/control_json.c
    src/control_uart.c
    src/lock.cpp
    src/messages.cpp)
