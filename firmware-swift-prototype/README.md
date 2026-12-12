# Embedded Swift + Zephyr prototype

This is a separate proof of concept for the nRF52840 DK, not a port of
RogueLock. Swift calls a small C bridge to initialize Zephyr Bluetooth, advertise
as `RogueLock-Swift`, and blink LED1 every 500 ms. It does not expose the
RogueLock GATT service, implement its protocol or support the HIL tests.
The existing ESP32 firmware is unchanged.

## Build and flash

Install Zephyr 4.1.0 and its SDK using the
[Zephyr getting-started guide](https://docs.zephyrproject.org/4.1.0/develop/getting_started/index.html),
and install a Swift toolchain with Embedded Swift and the
`armv7em-none-none-eabi` target. This prototype was built with Apple Swift
6.4.4 from Swift.org and Zephyr SDK 0.17.0. The Swift compiler bundled with
Xcode may not include the embedded ARM standard library.

Activate the Python environment used by your Zephyr workspace and select the
Swift.org toolchain (its `swiftc` must appear before Xcode's in `PATH`). The
build also looks in `~/.local/share/roguelock/swift-6.4.4/usr/bin`, if present.
From this repository's root, set `ZEPHYR_BASE` to your Zephyr checkout:

```sh
export ZEPHYR_BASE=/path/to/zephyrproject/zephyr
west build -b nrf52840dk/nrf52840 -d projects/roguelock/firmware-swift-prototype/build projects/roguelock/firmware-swift-prototype
west flash -d projects/roguelock/firmware-swift-prototype/build
```

The default flash runner requires Nordic's `nrfjprog` and SEGGER J-Link
software. Alternatively, install the `device` command for Nordic's `nrfutil`
and J-Link software, then run `west flash -r nrfutil -d
projects/roguelock/firmware-swift-prototype/build`. The `nrfutil` executable
must be on `PATH`.

To select a specific compiler, append `-- -DSWIFTC=/path/to/swiftc` to the
build command. CMake caches this selection: if it previously chose Xcode's
compiler, pass the desired `SWIFTC` explicitly or add `-p always` to the build
command to select it again.

For VS Code, install the clangd extension and open the repository root. The
build above generates `build/compile_commands.json` and the board-specific
Zephyr headers; clangd picks them up using the prototype's `.clangd` file.
Rebuild after changing the board or Zephyr configuration. If the Zephyr SDK is
installed outside the paths allowed in `.vscode/settings.json`, add its
`arm-zephyr-eabi/bin/arm-zephyr-eabi-*` path to `--query-driver`.
The generated build directory caches the Swift compiler path; after installing
or changing the Embedded Swift toolchain, configure a pristine build as above.

Use the DK's J-Link USB port for flashing and the
115200-baud serial console. LED1 should blink and a BLE scanner should see
`RogueLock-Swift`. Initialization or LED errors are printed on the console.

This experiment does not establish that the full protocol, PSA cryptography,
serial control channel or HIL reset mechanism will work in Embedded Swift.
The prototype has been cross-compiled but not verified on hardware.
