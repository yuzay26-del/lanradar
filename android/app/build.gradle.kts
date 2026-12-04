import java.util.Properties

plugins {
    id("com.android.application")
    id("com.chaquo.python")
}

val keyProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.lanradar.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.lanradar.app"
        minSdk = 24
        targetSdk = 34
        versionCode = 43
        versionName = "3.4.1"
    }

    // Her işlemci mimarisi için ayrı, küçük APK (Chaquopy'nin önerdiği yöntem)
    flavorDimensions += "abi"
    productFlavors {
        create("arm64") {
            dimension = "abi"
            ndk { abiFilters += "arm64-v8a" }
        }
        create("arm32") {
            dimension = "abi"
            ndk { abiFilters += "armeabi-v7a" }
        }
    }

    signingConfigs {
        create("release") {
            storeFile = rootProject.file(keyProps.getProperty("storeFile", "lanradar-release.jks"))
            storePassword = keyProps.getProperty("storePassword")
            keyAlias = keyProps.getProperty("keyAlias", "lanradar")
            keyPassword = keyProps.getProperty("keyPassword")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    packaging {
        jniLibs {
            // cloudflared, nativeLibraryDir'e çıkarılmalı (Android yalnızca oradan çalıştırmaya izin verir)
            useLegacyPackaging = true
            keepDebugSymbols += "**/libcloudflared.so"
        }
    }

    buildFeatures {
        buildConfig = true      // AppUpdate: BuildConfig.FLAVOR (arm64/arm32) ve sürüm
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

// Python kodu deponun kökünden gelir (lanradar.py + lanradar_static/): tek kaynak, kopya yok.
val repoRoot = rootProject.projectDir.parentFile
val syncLanradarPython = tasks.register<Sync>("syncLanradarPython") {
    from(repoRoot) {
        include("lanradar.py")
        include("lanradar_static/**")
        exclude("**/__pycache__/**", "**/*.pyc")
    }
    into(layout.buildDirectory.dir("generated/lanradar-python"))
}
tasks.named("preBuild") { dependsOn(syncLanradarPython) }
// Chaquopy kaynak birleştirme görevleri de kopyalamayı beklesin
tasks.matching { it.name.startsWith("merge") && it.name.endsWith("PythonSources") }
    .configureEach { dependsOn(syncLanradarPython) }

chaquopy {
    sourceSets {
        getByName("main") {
            srcDir(layout.buildDirectory.dir("generated/lanradar-python").get().asFile)
        }
    }
    defaultConfig {
        version = "3.12"
        pyc {
            src = false
        }
    }
    productFlavors {
        // Python 3.12+ 32-bit ARM için yayınlanmıyor; eski telefonlarda 3.11 kullanılır
        getByName("arm32") { version = "3.11" }
    }
}
