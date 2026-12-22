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
        // base * 10 + abiCode. Base 3 (2026-12-22 v0.2-beta release,
        // versionName 0.2-beta): armv7=31, arm64=32,
        // universal=30, so it installs over the v0.1 build
        // (codes 11/12/10) without uninstalling.
        versionCode = 3
        versionName = "0.2-beta"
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
        // Geo .dat assets from the Xray AAR must stay compressible to keep
        // the full geo files from bloating the APK.
        // Legacy packaging compresses libgojni.so inside the APK
        // (extracted at install) — much smaller download size.
        jniLibs.useLegacyPackaging = true
    }
}

// Distinct versionCode per output: base (3) * 10 + abiCode.
// Universal (no ABI filter) gets 30, lower than splits (31/32) so a
// split APK update always wins over the universal one.
val abiVersionCodes = mapOf("armeabi-v7a" to 1, "arm64-v8a" to 2)
androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters
                .firstOrNull { it.filterType.name == "ABI" }?.identifier
            val abiCode = abiVersionCodes[abi] ?: 0
            output.versionCode.set(3 * 10 + abiCode)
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
    // Contains libgojni.so per ABI + geoip.dat/geosite.dat assets.
    implementation(files("libs/libv2ray.aar"))
    // Phase 2: real OpenVPN3 engine (Maven Central AAR) + QR decode.
    implementation("io.github.tim06:openvpn:1.1.3")
    implementation("com.google.zxing:core:3.5.3")
    // Phase 3: background auto-ranking (6h, unmetered only).
    implementation("androidx.work:work-runtime-ktx:2.9.0")
    testImplementation("junit:junit:4.13.2")
}
