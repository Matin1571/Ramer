# R8 / ProGuard Rules for RAM VPN (Ramer) Release Build

# Preserve line numbers and stack attributes for crash diagnostics without exposing secrets
-keepattributes SourceFile,LineNumberTable,RuntimeVisibleAnnotations,RuntimeVisibleParameterAnnotations,AnnotationDefault,Signature,InnerClasses,EnclosingMethod

# Keep Kotlin Metadata & Reflection runtime intact
-keep class kotlin.Metadata { *; }
-dontwarn kotlin.reflect.**
-dontwarn java.lang.invoke.StringConcatFactory

# Keep WebView JavaScriptInterface bridge methods intact under R8
-keepattributes JavascriptInterface
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}

# CRITICAL: Preserve JNI Native Bridge & native methods untouched
-keep class org.ramer.client.RamerNative {
    *;
}
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Preserve AndroidManifest entry points (Activity & VpnService)
-keep public class org.ramer.client.MainActivity { *; }
-keep public class org.ramer.client.RamerVpnService { *; }

# Keep data structures serialized/deserialized or passed across JNI/JSON boundaries
-keep class org.ramer.client.CleanEndpoint { *; }
-keep class org.ramer.client.EndpointScanResult { *; }
-keep class org.ramer.client.WarpCredentials { *; }
-keep class org.ramer.client.ParsedProxyUri { *; }
-keep class org.ramer.client.PsiphonCdnScanResult { *; }
-keep class org.ramer.client.V2raySubscriptionData { *; }
-keep class org.ramer.client.DnsServerProfile { *; }
-keep class org.ramer.client.LegacyIkev2Server { *; }
-keep class org.ramer.client.InstalledAppEntry { *; }

# Strip verbose/debug logs in Release builds
-assumenosideeffects class android.util.Log {
    public static boolean isLoggable(java.lang.String, int);
    public static int v(...);
    public static int d(...);
}

# Keep ZXing QR generation classes
-keep class com.google.zxing.** { *; }
-dontwarn com.google.zxing.**

# AndroidX core & appcompat
-keepclassmembers class * extends androidx.appcompat.app.AppCompatActivity { *; }
-dontwarn androidx.**

# Bundled Tor binary wrapper (libtor.so executed directly via ProcessBuilder)
-keep class org.ramer.client.TorProcessManager { *; }
-dontwarn org.torproject.**
