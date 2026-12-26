# UniFFI calls Rust through JNA, which looks classes up by name.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class space.aureka.graviton.probe.** { *; }
-dontwarn java.awt.**
