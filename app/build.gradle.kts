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
        versionCode = 4
        versionName = "0.1-beta"
        // Phase 1 targets arm64 (primary). Xray AAR ships other ABIs too;
        // filtering keeps the APK light (Xray light decision).
        ndk { abiFilters += "arm64-v8a" }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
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
