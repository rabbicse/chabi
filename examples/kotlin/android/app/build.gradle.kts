import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// chabi.properties is yours (see chabi.properties.example). Without it the app
// still builds, and says that it is not configured.
val chabi = Properties().apply {
    val file = rootProject.file("chabi.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

android {
    namespace = "com.example.chabi"
    // Compose needs 37.1 or later; a plain 37 means 37.0.
    compileSdk { version = release(37) { minorApiLevel = 1 } }

    defaultConfig {
        applicationId = "com.example.chabi"
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "1.0"
        for (name in listOf("CHABI_URL", "CHABI_ISSUER", "CHABI_CLIENT_ID", "CHABI_REDIRECT_URI")) {
            val value = chabi.getProperty(name, "").trim()
            require(value.none { it == '"' || it == '\\' }) { "$name contains a quote or backslash" }
            buildConfigField("String", name, "\"$value\"")
        }
    }
    buildFeatures {
        buildConfig = true
        compose = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("com.example.chabi:chabi-auth") // the included build
    implementation(libs.coroutines.android)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.activity.compose)
    implementation(libs.lifecycle.viewmodel.compose)
}
