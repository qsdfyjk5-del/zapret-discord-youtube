#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$SCRIPT_DIR/app"
SRC_DIR="$APP_DIR/src/main"
BUILD_DIR="$SCRIPT_DIR/build/apk"

ANDROID_SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/android-sdk}}"
if [ ! -d "$ANDROID_SDK" ]; then
    echo "[ERROR] Android SDK not found at $ANDROID_SDK" >&2
    exit 1
fi

# Pick latest installed build-tools and platform >= 34
BUILD_TOOLS_VER="$(ls -1 "$ANDROID_SDK/build-tools" | sort -V | tail -n 1)"
PLATFORM_DIR="$(ls -1d "$ANDROID_SDK/platforms/android-"* | sort -V | tail -n 1)"

AAPT2="$ANDROID_SDK/build-tools/$BUILD_TOOLS_VER/aapt2"
D8="$ANDROID_SDK/build-tools/$BUILD_TOOLS_VER/d8"
ZIPALIGN="$ANDROID_SDK/build-tools/$BUILD_TOOLS_VER/zipalign"
APKSIGNER="$ANDROID_SDK/build-tools/$BUILD_TOOLS_VER/apksigner"
ANDROID_JAR="$PLATFORM_DIR/android.jar"

echo "[INFO] SDK: $ANDROID_SDK | build-tools: $BUILD_TOOLS_VER | platform: $(basename "$PLATFORM_DIR")"

# 1. Sync domain lists, targets.txt, and bin/*.bin blobs into assets
"$SCRIPT_DIR/sync_assets.sh"

# 2. Clean & prepare build workspace
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/res_flat" "$BUILD_DIR/gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex" "$BUILD_DIR/out"

# 3. Compile XML resources with aapt2
"$AAPT2" compile --dir "$SRC_DIR/res" -o "$BUILD_DIR/res_flat/resources.zip"

# 4. Link resources, manifest, and assets -> R.java + unsigned base APK
"$AAPT2" link \
    -I "$ANDROID_JAR" \
    --manifest "$SRC_DIR/AndroidManifest.xml" \
    -A "$SRC_DIR/assets" \
    --java "$BUILD_DIR/gen" \
    -o "$BUILD_DIR/unaligned.apk" \
    "$BUILD_DIR/res_flat/resources.zip"

# 5. Compile Java sources + generated R.java
mapfile -t JAVA_FILES < <(find "$SRC_DIR/java" "$BUILD_DIR/gen" -name '*.java' | sort)
javac \
    --release 11 \
    -encoding UTF-8 \
    -classpath "$ANDROID_JAR" \
    -d "$BUILD_DIR/classes" \
    "${JAVA_FILES[@]}"

# 6. Convert bytecode to Android DEX (min API 26)
mapfile -t CLASS_FILES < <(find "$BUILD_DIR/classes" -name '*.class' | sort)
"$D8" \
    --min-api 26 \
    --lib "$ANDROID_JAR" \
    --output "$BUILD_DIR/dex" \
    "${CLASS_FILES[@]}"

# 7. Inject classes.dex into APK archive
(cd "$BUILD_DIR/dex" && zip -q -u "$BUILD_DIR/unaligned.apk" classes*.dex)

# 8. Zipalign
"$ZIPALIGN" -f 4 "$BUILD_DIR/unaligned.apk" "$BUILD_DIR/aligned.apk"

# 9. Sign APK (ephemeral debug keystore unless KEYSTORE_PATH is provided)
KEYSTORE="${KEYSTORE_PATH:-$BUILD_DIR/debug.keystore}"
KS_PASS="${KEYSTORE_PASS:-android}"
KEY_ALIAS="${KEY_ALIAS:-zapretdebug}"

if [ ! -f "$KEYSTORE" ]; then
    keytool -genkeypair -noprompt \
        -keystore "$KEYSTORE" \
        -storepass "$KS_PASS" \
        -keypass "$KS_PASS" \
        -alias "$KEY_ALIAS" \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -dname "CN=Zapret Shuffle Mobile,O=Local,C=XX" >/dev/null 2>&1
fi

OUT_APK="$BUILD_DIR/out/zapret-shuffle-android.apk"
"$APKSIGNER" sign \
    --v1-signing-enabled true \
    --v2-signing-enabled true \
    --v3-signing-enabled true \
    --ks "$KEYSTORE" \
    --ks-pass "pass:$KS_PASS" \
    --key-pass "pass:$KS_PASS" \
    --ks-key-alias "$KEY_ALIAS" \
    --out "$OUT_APK" \
    "$BUILD_DIR/aligned.apk"

# 10. Verify APK signature
"$APKSIGNER" verify --verbose "$OUT_APK"

APK_SIZE="$(du -h "$OUT_APK" | awk '{print $1}')"
echo "[OK] Built and verified signed APK: $OUT_APK ($APK_SIZE)"
