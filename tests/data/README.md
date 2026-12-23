# Test data

Everything here was generated for this repository. The app *Harbor* does not
exist.

`samples-0*.dex` come from `harbor/java/org/example/harbor/Samples.java`:

```sh
javac -g --release 11 -classpath android-36/android.jar -d cls Samples.java
jar cf s.jar -C cls org
d8 --min-api 21 --lib android.jar --output 035 s.jar
d8 --min-api 24 --lib android.jar --output 037 s.jar
d8 --min-api 26 --no-desugaring --lib android.jar --output 038 s.jar
d8 --min-api 28 --no-desugaring --lib android.jar --output 039 s.jar
java -Dcom.android.tools.r8.dexContainerExperiment -cp d8.jar \
  com.android.tools.r8.D8 --min-api 36 --no-desugaring --lib android.jar --output 041 s.jar
```

`harbor.apk` and `harbor.apk.idsig` are the whole app, built and signed by
`harbor/build.sh`. The key was made for this one build and not kept. The native
library in it is a line of text.

`table-*.arsc` are the resource table of the app with 40 more strings
(`berth_00` to `berth_39`, two of them translated) and minimum API level 34:
from `aapt2 link` without further options, with `--enable-sparse-encoding` and
with `--enable-compact-entries`.

Tools: JDK 17.0.21, Android build tools 37.0.0, platform 36.
