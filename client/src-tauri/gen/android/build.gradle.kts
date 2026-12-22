buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        classpath("com.android.tools.build:gradle:9.3.1")
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.2.10")
        classpath("com.google.gms:google-services:4.4.4")
    }
}

allprojects {
    repositories {
        google()
        mavenCentral()
    }

    configurations.configureEach {
        resolutionStrategy {
            // Push plugin pulls androidx.core 1.19.x, which demands compileSdk 37.
            // The app compiles against 36, so keep core at the newest release
            // that still accepts it.
            force(
                "androidx.core:core:1.18.0",
                "androidx.core:core-ktx:1.18.0",
            )
        }
    }
}

tasks.register("clean").configure {
    delete("build")
}

