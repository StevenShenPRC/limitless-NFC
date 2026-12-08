-keep class com.limitless.nfc.xposed.LimitlessNfcModule { *; }
-keep class io.github.libxposed.api.** { *; }
-dontwarn io.github.libxposed.annotation.**
-adaptresourcefilecontents META-INF/xposed/java_init.list
-keep,allowoptimization,allowobfuscation public class * extends io.github.libxposed.api.XposedModule {
    public <init>();
}
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keep,includedescriptorclasses class com.limitless.nfc.protocol.** { *; }
-keep class org.luckypray.dexkit.** { *; }
-keep class org.lsposed.hiddenapibypass.** { *; }
