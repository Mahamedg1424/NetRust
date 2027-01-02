# UniFFI generated bindings are loaded by name and call back through JNA.
-keep class uniffi.netrust_ffi.** { *; }

# Keep the API-level compatibility helpers as separate classes so ART on
# API 24-27 never verifies java.lang.ref.Reference.reachabilityFence or
# java.nio.file.Files in a caller class.
-keep class com.netrust.app.Api28Reachability { *; }
-keep class com.netrust.app.ReachabilityCompat { *; }
-keep class com.netrust.app.Api26FileMove { *; }
-keep class com.sun.jna.** { *; }
-keepclassmembers class * implements com.sun.jna.Library { *; }
-dontwarn java.awt.**
-keep class com.netrust.app.NetRustVpnService { *; }
-keep class com.netrust.app.NetRustTileService { *; }
# Shizuku's provider and binder wrapper are loaded from the manifest and the
# hidden test-network path is reached reflectively.
-keep class rikka.shizuku.** { *; }
-keep class org.lsposed.hiddenapibypass.** { *; }
