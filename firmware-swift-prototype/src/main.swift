@_silgen_name("rl_initialize")
func initialize() -> Int32

@_silgen_name("rl_toggle_led")
func toggleLED() -> Int32

@_silgen_name("rl_sleep_ms")
func sleepMilliseconds(_ duration: Int32)

@_silgen_name("rl_report_error")
func reportError(_ error: Int32)

@_cdecl("rl_swift_main")
public func swiftMain() {
    let result = initialize()
    guard result == 0 else {
        reportError(result)
        return
    }

    while true {
        let result = toggleLED()
        guard result == 0 else {
            reportError(result)
            return
        }
        sleepMilliseconds(500)
    }
}
