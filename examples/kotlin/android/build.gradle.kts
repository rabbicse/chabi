// The Android plugin compiles Kotlin itself. This sets the compiler version,
// which must match the Compose compiler plugin's.
buildscript {
    dependencies { classpath(libs.kotlin.gradle.plugin) }
}
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
