# Beyond HTTPS for Android

An Android Compose app for checking text that the user pastes or explicitly shares from another app. It flags a few common pressure and credential patterns on-device, then lets the user select a URL for the existing Beyond HTTPS API to assess.

## Privacy and behavior

- The app does not read SMS, WhatsApp, Gmail, or notification databases.
- Shared message text remains in the editor and is analyzed locally. The current backend receives only the selected URL.
- URL query values are removed before submission by default. The user can explicitly include them when required to assess the full URL.
- Optional reputation checks and AI explanation are off until selected.
- Result history is opt-in, local to the device, query-redacted, and clearable.

The local text patterns are explainable warning clues, not a trained classifier and not a definitive phishing verdict. No-link messages still get local wording checks.

## Build in Android Studio

Open this `mobile/` folder as a project in Android Studio, install the Android SDK platform and build tools requested by Gradle, then run the `app` configuration on an Android 8.0+ device or emulator. Internet access is needed for link assessment. The backend URL is configured in `app/src/main/java/com/beyondhttps/mobile/AnalysisApi.kt`.

The project currently has the Gradle wrapper distribution configuration but does not include wrapper scripts or the wrapper JAR. Generate them from Android Studio (`File > Sync Project with Gradle Files` / Gradle wrapper tooling) or install Gradle and run `gradle wrapper` from this directory before using `gradlew`.

## Main files

- `app/src/main/java/com/beyondhttps/mobile/MainActivity.kt`: paste/share UX, URL selection, assessment, and local history.
- `app/src/main/java/com/beyondhttps/mobile/MessageRules.kt`: on-device message wording clues.
- `app/src/main/java/com/beyondhttps/mobile/UrlExtractor.kt`: bounded extraction and URL query redaction.
- `app/src/main/java/com/beyondhttps/mobile/AnalysisApi.kt`: typed client for `POST /v1/analyze-link`.
- `ARCHITECTURE.md`: product, privacy, and API boundaries.
