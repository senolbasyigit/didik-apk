#!/bin/sh
# Builds ../harbor.apk and ../harbor.apk.idsig.
#
# usage: ANDROID_JAR=.../android.jar BUILD_TOOLS=.../build-tools/37.0.0 sh build.sh OUT
#
# OUT is an empty folder for everything in between. The key is made on the spot
# and thrown away with that folder, so the certificate differs between builds.
set -e
out=$1
mkdir -p "$out/cls" "$out/dex" "$out/lib/arm64-v8a"
aapt2 compile --dir res -o "$out/res.zip"
aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml -o "$out/app.apk" "$out/res.zip"
javac --release 11 -classpath "$ANDROID_JAR" -d "$out/cls" java/org/example/harbor/App.java
jar cf "$out/app.jar" -C "$out/cls" org
java -cp "$BUILD_TOOLS/lib/d8.jar" com.android.tools.r8.D8 --debug --min-api 23 \
    --lib "$ANDROID_JAR" --output "$out/dex" "$out/app.jar"
printf 'not a real library' > "$out/lib/arm64-v8a/libtide.so"
(cd "$out" && jar uf0M app.apk lib && cd dex && jar ufM ../app.apk classes.dex)
zipalign -f 4 "$out/app.apk" "$out/aligned.apk"
keytool -genkeypair -keystore "$out/key.p12" -storepass harbor -alias harbor -keyalg EC \
    -groupname secp256r1 -validity 10000 -dname "CN=Harbor, O=Example Shipping, C=TR"
java -jar "$BUILD_TOOLS/lib/apksigner.jar" sign --ks "$out/key.p12" --ks-pass pass:harbor \
    --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true \
    --v4-signing-enabled true --out ../harbor.apk "$out/aligned.apk"
