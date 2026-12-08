import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

val localProps = Properties().apply {
    val f = project.rootProject.file("local.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

val vMajor = localProps.getProperty("limitless.ver.major")?.trim()?.toIntOrNull() ?: 1
val vMinor = localProps.getProperty("limitless.ver.minor")?.trim()?.toIntOrNull() ?: 0
val releaseCode = 10000 + vMajor * 100 + vMinor
val releaseName = "$vMajor.$vMinor.0"
val debugCode = (System.currentTimeMillis() / 1000).toInt()
val debugName = "$releaseName-debug"

android {
    namespace = "com.limitless.nfc"

    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "com.limitless.nfc"
        minSdk = 31
        targetSdk = 37
        versionCode = releaseCode
        versionName = releaseName

        ndk {
            abiFilters.add("arm64-v8a")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
            excludes += "**/META-INF/*.kotlin_module"
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
        prefab = true
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/jni/CMakeLists.txt")
        }
    }
}

androidComponents {
    onVariants { variant ->
        val isRelease = variant.buildType == "release"
        variant.outputs.forEach { output ->
            output.versionCode.set(if (isRelease) releaseCode else debugCode)
            output.versionName.set(if (isRelease) releaseName else debugName)
        }
    }
}

dependencies {
    implementation(project(":nfc-protocol"))

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.material.icons)
    implementation(libs.androidx.material3)

    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.navigation.compose)
    implementation(libs.androidx.lifecycle.viewmodel)
    implementation(libs.androidx.lifecycle.runtime)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.datastore)
    implementation(libs.androidx.core.role)

    implementation(libs.kotlinx.serialization.json)

    compileOnly(libs.libxposed.api)
    implementation(libs.libxposed.service)
    implementation(libs.hiddenapibypass)
    implementation(libs.shadowhook)
    implementation(libs.dexkit)

    testImplementation(libs.junit)
}
