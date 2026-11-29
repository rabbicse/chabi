pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode = RepositoriesMode.FAIL_ON_PROJECT_REPOS
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "chabi-android"
include(":app")
// Sign-in code without Android dependencies; see chabi-auth/settings.gradle.kts.
includeBuild("chabi-auth")
