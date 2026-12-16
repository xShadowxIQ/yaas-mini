#!/bin/bash
# Builds a signed release APK without gradle, using the Android build tools directly.
# Usage: ./build_apk.sh <android-jar> <build-tools-dir> [out.apk]
set -e
ANDROID_JAR="${1:?android.jar path}"
BT="${2:?build-tools dir}"
OUT="${3:-dist/yaas-mini-v1.0.0.apk}"
VER="${VER:-1.0.0}"
PROJ="$(cd "$(dirname "$0")/.." && pwd)"   # project root (script lives in tools/)
MAIN="$PROJ/app/src/main"
WORK="$PROJ/app/build/manual"
mkdir -p "$WORK/gen" "$WORK/classes" "$WORK/res-flat" "$PROJ/dist"

echo "[1/6] aapt2 compile resources"
"$BT/aapt2" compile --dir "$MAIN/res" -o "$WORK/res-flat"

echo "[2/6] aapt2 link"
# gradle-8 style manifest has no package attr (namespace lives in build.gradle);
# aapt2 needs it -> inject into a temp copy
mkdir -p "$WORK"
sed 's|<manifest xmlns:android="http://schemas.android.com/apk/res/android"|<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.yaasmini"|' \
    "$MAIN/AndroidManifest.xml" > "$WORK/AndroidManifest.xml"
"$BT/aapt2" link -I "$ANDROID_JAR" \
    --manifest "$WORK/AndroidManifest.xml" \
    --min-sdk-version 24 --target-sdk-version 34 \
    --version-code "$(grep -oP 'android:versionCode="\K[0-9]+' "$MAIN/AndroidManifest.xml")" \
    --version-name "$(grep -oP 'android:versionName="\K[^"]+' "$MAIN/AndroidManifest.xml")" \
    --java "$WORK/gen" \
    -o "$WORK/base.apk" \
    "$WORK/res-flat"/*.flat

echo "[3/6] javac"
javac -source 1.8 -target 1.8 -nowarn \
    -classpath "$ANDROID_JAR" \
    -d "$WORK/classes" \
    $(find "$MAIN/java" "$WORK/gen" -name '*.java')

echo "[4/6] d8"
"$BT/d8" --release --lib "$ANDROID_JAR" --min-api 24 \
    --output "$WORK" \
    $(find "$WORK/classes" -name '*.class')

echo "[5/6] pack dex"
python3 - "$WORK/base.apk" "$WORK/classes.dex" <<'PYEOF'
import sys, zipfile, os
apk, dex = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(apk, 'a', zipfile.ZIP_DEFLATED) as z:
    z.write(dex, 'classes.dex')
with zipfile.ZipFile(apk) as z:
    names = z.namelist()
    assert 'classes.dex' in names, 'classes.dex missing from APK'
    print('  APK entries:', ', '.join(names))
PYEOF

echo "[6/6] align + sign"
KS="$PROJ/release-keystore/yaas-mini.keystore"
if [ ! -f "$KS" ]; then
    echo "  generating release keystore"
    mkdir -p "$PROJ/release-keystore"
    keytool -genkeypair -keystore "$KS" -alias yaasmini -keyalg RSA -keysize 2048 \
        -validity 10000 -storepass "$(cat "$PROJ/release-keystore/pass.txt" 2>/dev/null || true)" \
        -keypass "$(cat "$PROJ/release-keystore/pass.txt")" \
        -dname "CN=YAAS Mini, OU=dev, O=shadow, C=US" 2>/dev/null
fi
"$BT/zipalign" -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
"$BT/apksigner" sign --ks "$KS" \
    --ks-pass "pass:$(cat "$PROJ/release-keystore/pass.txt")" \
    --ks-key-alias yaasmini \
    --out "$OUT" "$WORK/aligned.apk"
"$BT/apksigner" verify --print-certs "$OUT" | head -5
echo "DONE: $OUT"
