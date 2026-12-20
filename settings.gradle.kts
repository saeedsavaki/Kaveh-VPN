pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Local caching mirror (toolchain/local_maven.py) that fetches
        // from Google Maven / Maven Central via curl. Direct Gradle
        // HTTPS through this environment's egress proxy resets
        // connections during parallel dependency resolution.
        // On a normal network, replace with google() + mavenCentral().
        maven {
            url = uri("file:///home/hatch/workspace/toolchain/local-maven-cache")
            isAllowInsecureProtocol = true
        }
    }
}
rootProject.name = "Kaveh"
include(":app")
