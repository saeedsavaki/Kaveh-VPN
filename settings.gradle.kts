pluginManagement {
    repositories {
        google()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // Normal builds: Google Maven + Maven Central. The
        // maintainer's build VM sets KAVEH_LOCAL_MAVEN to a local
        // caching mirror (its egress proxy resets Gradle HTTPS);
        // unset everywhere else.
        val localMaven = System.getenv("KAVEH_LOCAL_MAVEN")
        if (!localMaven.isNullOrBlank()) {
            maven {
                url = uri("file://$localMaven")
                isAllowInsecureProtocol = true
            }
        } else {
            google()
            mavenCentral()
        }
    }
}
rootProject.name = "Kaveh"
include(":app")
