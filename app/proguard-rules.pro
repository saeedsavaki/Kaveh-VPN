# Kaveh release rules: keep JNI/native-facing classes intact.
-keep class libv2ray.** { *; }
-keep class go.** { *; }
-keep class org.infradead.libopenconnect.** { *; }
-keep class com.tim.** { *; }
-keep class app.kaveh.vpn.service.** { *; }
-keep class app.kaveh.vpn.MainActivity { *; }
-keep class app.kaveh.vpn.QrScanActivity { *; }
-dontwarn libv2ray.**
-dontwarn go.**
