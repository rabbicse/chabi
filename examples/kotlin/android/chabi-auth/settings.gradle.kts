// A build of its own, so the sign-in code can be tested without the Android
// SDK: ./gradlew -p chabi-auth test
dependencyResolutionManagement {
    repositories { mavenCentral() }
    versionCatalogs { create("libs") { from(files("../gradle/libs.versions.toml")) } }
}
rootProject.name = "chabi-auth"
