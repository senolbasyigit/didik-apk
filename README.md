# didik-apk

**See what an Android app asks for and exposes, without installing or
decompiling it.** It reads the manifest, resources, code and signatures of an
APK and says for every fact which bytes it comes from.

*Harbor* is a made-up app from the test data. This is what `didik-apk` says
about it, with some rows left out:

```console
$ didik-apk harbor.apk
AndroidManifest.xml                      WHERE
Package              org.example.harbor  0xbe8+20
Version              1.4.2               0xbac+20
Target API level     30                  0xc5c+20
Debuggable           yes                 0xf2c+20
In backups           yes                 not set

Permissions: 5
  NAME                    GRANTED        ALLOWS                                          WHERE
  INTERNET                at install     Open network connections                        0xc88+56
  ACCESS_FINE_LOCATION    asks the user  Precise location, for example from GPS          0xcd8+56

Open to other apps: 5 of 6 components
  KIND      NAME                              PERMISSION NEEDED  WHY                                                 WHERE
  activity  org.example.harbor.LinkActivity   -                  not set, on by default because of an intent filter  0x10a8+76

Links from a browser: 3
  LINK                                    VERIFIED    OPENS                            WHERE
  https://harbor.example.org/berth/*      autoVerify  org.example.harbor.LinkActivity  0x10f4+56
  harbor://open                           -           org.example.harbor.LinkActivity  0x1338+36

Signatures (found, not validated): v1, v2, v3, v4

Findings: 10
  cleartext-domain: Unencrypted traffic is allowed to buoys.example.org and below, localhost
      res/xml/network.xml:0x210+20
  exported-varies: receiver org.example.harbor.BootReceiver is not exported on devices matching v31
      AndroidManifest.xml:0x1590+20
```

And which code uses a string:

```console
$ didik-apk harbor.apk --find "sync http"
classes.dex:0xb59+42  string "sync http://buoys.example.org/tides.json"
    classes.dex:0x648+4  Lorg/example/harbor/SyncService;->onStartCommand(Landroid/content/Intent;II)I  at 0002, const-string
1 match
```

`classes.dex:0x648+4` means 4 bytes at offset 0x648 of the unpacked file
`classes.dex`. A place without a file name counts from the start of the APK.

## Install

```console
cargo install --git https://github.com/senolbasyigit/didik-apk
```

## Use

| Option | |
|---|---|
| (none) | Permissions, reachable components, links, network rules, code, native libraries, signatures, findings. |
| `--all` | Also list the components other apps cannot reach. |
| `--manifest`, `--xml PATH` | Print compiled XML as text. `--offsets` adds where each element is. |
| `--classes` | List all classes. |
| `--class NAME` | Members and code of a class in smali style. |
| `--find TEXT` | Strings that contain the text, and the instructions that load them. |
| `--refs TEXT` | Types, fields and methods by name, and the instructions that use them. |
| `--json` | Everything as JSON. |
| `--fail-on LIST` | Exit with 1 on the named findings, or on `any`. |

It also takes a DEX file or a compiled XML file on its own.

Findings are facts, not verdicts: many apps have good reasons for an exported
activity. Components without `android:exported` get the default that Android
applies for the target API level. When a value differs between device
configurations, the other values are listed too.

As a library it gives access to all DEX tables, decoded instructions, debug
information, compiled XML and resource tables:

```rust,no_run
let data = std::fs::read("classes.dex").unwrap();
let dex = didik_apk::dex::Dex::parse(&data)?;
for body in &mut dex.bodies() {
    println!("{}", dex.method_name(body.method.id));
}
# Ok::<(), didik_core::Error>(())
```

## Compared with the Android build tools

Version 37.0.0 of the tools, on four real APKs with 16 DEX files: three debug
builds and one release build shrunk by R8.

| | Compared | Differences |
|---|---|---|
| `dexdump -d` | all 16 DEX files: 10,018,853 lines, 3,698,164 instructions | 0 |
| `aapt2 dump xmltree` | 3 manifests, 537 lines | 0 |
| `aapt2 dump resources` | 3 APKs: 2,729 resources, 15,204 values | 22 values |
| `aapt2 dump badging` | 4 APKs: package, versions, API levels, label, debuggable, 55 permissions, ABIs | 0 |
| `apksigner verify --print-certs` | 4 APKs and the test app: schemes and certificate SHA-256 | 0 |

- The 22 values are negative sizes and percentages: `aapt2` prints -3dp as
  16777213dp, and 65% as 0.65%. It also indents the lines of multi-line strings.
- The comparison with `dexdump` leaves out the `#float` and `#double` readings
  it adds to constants. On the small DEX files in the test data, which contain
  half of a surrogate pair on purpose, two lines each differ in how that is
  shown.
- From maps such as styles, only the size and the parent were compared, and
  attribute definitions were not.
- All four APKs carry only a version 2 signature. Versions 1 and 3 were compared
  on the test app alone, version 4 is only tested against its known certificate.

The programs that print in the format of these tools are in `examples`.

Where the others are better:

- `apksigner` validates signatures. `didik-apk` only says which are there and
  whose certificates they carry. An APK with a broken signature looks the same.
- `apktool` and `smali` can put an app back together, and `jadx` shows Java
  code. This is only for reading.
- `aapt2 dump badging` also lists required features and supported screens.
- `bundletool` handles app bundles (`.aab`). They are refused here.

## What is tested

- DEX 035, 037, 038, 039 and 041 as written by D8. Version 040 only by changing
  the number in a file of version 039, several DEX files in one version 041
  container only with a file put together by hand.
- The rules for `exported` with target API levels 16, 17, 30 and 31, resource
  tables in plain, sparse and compact encoding, and version 1 to 4 signatures.
- 33,000 damaged files per test run, and files built to make reading slow or the
  output large.

Not tested: malware, apps hardened against analysis, apps from a store, split APKs, version
3.1 and 3.2 signatures, signatures with several signers or rotated keys,
coverage-guided fuzzing. Code loaded at run time, assets and the contents of
native libraries are not looked at. Checks that an
exported component makes in its own code are not visible in the manifest.

## License

MIT or Apache-2.0, at your option.
