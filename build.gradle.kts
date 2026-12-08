val jvmOnly = providers.gradleProperty("limitless.jvmOnly")
    .map { it.equals("true", ignoreCase = true) }
    .getOrElse(false)

if (jvmOnly) {
    // 仅注册纯 JVM 模块使用的插件，避免无 Android/Compose 离线缓存时报错
} else {
    // 完整多模块在 settings + 子模块各自 plugins 块声明（见 app/build.gradle.kts 与 nfc-protocol/build.gradle.kts）
}
