plugins { alias(libs.plugins.kotlin.jvm) }

group = "com.example.chabi"

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}
kotlin { compilerOptions { jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17 } }

dependencies {
    implementation(libs.coroutines.core)
    implementation(libs.okhttp)
    implementation(libs.serialization.json)
    testImplementation(libs.kotlin.test)
}

tasks.test {
    useJUnitPlatform()
    // The live test reads these, so a changed value must rerun the tests.
    listOf("CHABI_LIVE_TEST", "CHABI_URL", "CHABI_ISSUER", "CHABI_PKCE_CLIENT_ID", "CHABI_PKCE_REDIRECT_URI")
        .forEach { inputs.property(it, providers.environmentVariable(it).orElse("")) }
    testLogging { events("passed", "failed", "skipped") }
}
