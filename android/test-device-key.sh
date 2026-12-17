#!/bin/bash
# P03 Android 设备身份回归：JVM 内存替身 + 合成数据；真实适配层只做编译检查。
# 产物只写 .local/android-key/，不触碰真实 Keystore、设备、网络或 UI。
set -euo pipefail
cd "$(dirname "$0")/.."

out=.local/android-key
platform=${ANDROID_JAR:-.local/direct/android-35/android.jar}
test_classes="$out/test-classes"
adapter_classes="$out/adapter-classes"

rm -rf "$test_classes" "$adapter_classes"
mkdir -p "$test_classes" "$adapter_classes"

# 1. 纯逻辑与合成测试：只用 JDK，不依赖 android.jar。
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -d "$test_classes" \
  android/src/DeviceKey.java android/test/DeviceKeyCheck.java
java -cp "$test_classes" com.lortzing.videocall.DeviceKeyCheck

# 2. 真实 Android Keystore 适配层：只编译，不运行。
javac --release 8 -Xlint:all,-options,-auxiliaryclass -Werror -classpath "$platform" -d "$adapter_classes" \
  android/src/DeviceKey.java android/src/AndroidKeyStoreBackend.java
test -f "$adapter_classes/com/lortzing/videocall/AndroidKeyStoreBackend.class"
test -f "$adapter_classes/com/lortzing/videocall/AndroidKeyStoreBackend\$Store.class"

echo "device-key: synthetic checks passed; AndroidKeyStoreBackend compile check passed"
