import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "app.kaveh.vpn"
    compileSdk = 34

    defaultConfig {
        applicationId = "app.kaveh.vpn"
        minSdk = 26
        targetSdk = 34
        // Base versionCode; per-ABI splits override it below as
        // base * 10 + abiCode. Base 20 (2026-12-23 deep bug-fix
        // round over base-19 GP HIP async + YPtun selective):
        // armv7=201, arm64=202, universal=200.
        versionCode = 20
        versionName = "0.3-beta"
        // Only these two ABIs ship; keeps x86/x86_64 native libs (from the
        // Xray/OpenVPN AARs) out of the universal APK.
        ndk { abiFilters += listOf("armeabi-v7a", "arm64-v8a") }
    }

    // Three APKs: armeabi-v7a + arm64-v8a splits (each light, own native
    // libs only) + universal APK carrying both ABIs (Saeid asked for all).
    splits {
        abi {
            isEnable = true
            reset()
            include("armeabi-v7a", "arm64-v8a")
            isUniversalApk = true
        }
    }

    // Release signing: dedicated keystore OUTSIDE the repo
    // (~/workspace/kaveh-signing/, git-ignored, never committed).
    // Debug-signed APKs triggered Android "unsafe app" warnings.
    signingConfigs {
        create("release") {
            val propsFile = File(
                System.getenv("HOME") ?: System.getProperty("user.home"),
                "workspace/kaveh-signing/keystore.properties")
            if (propsFile.exists()) {
                val props = Properties()
                propsFile.inputStream().use { props.load(it) }
                storeFile = File(props.getProperty("storeFile"))
                storePassword = props.getProperty("storePassword")
                keyAlias = props.getProperty("keyAlias")
                keyPassword = props.getProperty("keyPassword")
            }
        }
    }
    lint {
        // lint-gradle artifact is not in the offline local cache;
        // vital lint would fail the release build for infra
        // reasons, not code reasons.
        checkReleaseBuilds = false
    }
    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro")
            signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
        // Note: the Xray AAR also bundles an unused
        // geoip-only-cn-private.dat asset (~19KB compressed);
        // packaging excludes do not drop AAR assets, and
        // Kaveh's own full geoip.dat/geosite.dat in
        // src/main/assets win the merge over the AAR's.
        // Geo .dat assets must stay compressible (never add
        // them to noCompress): the full databases ship
        // deflate-compressed inside the APK.
        // Legacy packaging compresses libgojni.so inside the APK
        // (extracted at install) — much smaller download size.
        jniLibs.useLegacyPackaging = true
    }
}

// Distinct versionCode per output: base (20) * 10 + abiCode.
// Universal (no ABI filter) gets 200, lower than splits (201/202) so a
// split APK update always wins over the universal one.
val abiVersionCodes = mapOf("armeabi-v7a" to 1, "arm64-v8a" to 2)
androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters
                .firstOrNull { it.filterType.name == "ABI" }?.identifier
            val abiCode = abiVersionCodes[abi] ?: 0
            output.versionCode.set(20 * 10 + abiCode)
        }
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.09.00")
    implementation(composeBom)
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.foundation:foundation")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    // Real Xray core (AndroidLibXrayLite v26.12.11, libv2ray.aar).
    // Contains libgojni.so per ABI + its own geo assets, which
    // Kaveh's full bundled geo (src/main/assets) overrides.
    implementation(files("libs/libv2ray.aar"))
    // OpenVPN: lightweight Kotlin engine adapted from
    // Tunnelix 2.3.1 (GPL-3.0-or-later), no native lib.
    // QR decode:
    implementation("com.google.zxing:core:3.5.3")
    // Phase 3: background auto-ranking (6h, unmetered only).
    implementation("androidx.work:work-runtime-ktx:2.9.0")
    testImplementation("junit:junit:4.13.2")
}
