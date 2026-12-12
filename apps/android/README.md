# Android Keychain

The Android client is written in Kotlin with a Jetpack Compose interface.

Open this directory in Android Studio and run the `app` configuration on an
Android device with BLE (Android 8.0 or later). Grant the requested Bluetooth
permissions; Android 8–11 also requires location permission and location
services for BLE scanning. If the lock is advertising but the app cannot
find it, enable the phone's system Location setting as well as granting the
app's location permission.

For a command-line debug build, set `ANDROID_HOME` to the Android SDK and run
`./gradlew :app:assembleDebug` from this directory. The Android Gradle plugin
requires JDK 17 or newer.

The offline HIL suite also builds the Kotlin protocol interoperability harness
with the Gradle wrapper: `cd ../../hil && uv run pytest -m "not hil"`.

The app scans for RogueLock and performs Info, Lock and Unlock in a fresh BLE
session. AEAD is the default; plaintext is available only for protocol testing.
DTLS is specified but not implemented. The mode is selected locally, never
from the lock's advertisement.

The public firmware development credentials are seeded on first use and
encrypted with a device-bound Android Keystore key. They are **not production
credentials**. The app disables backups; production deployment needs a secure
per-device enrollment mechanism.
