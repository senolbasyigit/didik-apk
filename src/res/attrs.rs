//! Names for the numbers in a manifest.

/// Attributes that appear in manifests, by resource identifier. The numbers
/// are part of the public Android API (`android.R.attr`) and never change.
const ATTRIBUTES: &[(u32, &str)] = &[
    (0x01010000, "theme"),
    (0x01010001, "label"),
    (0x01010002, "icon"),
    (0x01010003, "name"),
    (0x01010004, "manageSpaceActivity"),
    (0x01010005, "allowClearUserData"),
    (0x01010006, "permission"),
    (0x01010007, "readPermission"),
    (0x01010008, "writePermission"),
    (0x01010009, "protectionLevel"),
    (0x0101000a, "permissionGroup"),
    (0x0101000b, "sharedUserId"),
    (0x0101000c, "hasCode"),
    (0x0101000d, "persistent"),
    (0x0101000e, "enabled"),
    (0x0101000f, "debuggable"),
    (0x01010010, "exported"),
    (0x01010011, "process"),
    (0x01010012, "taskAffinity"),
    (0x01010013, "multiprocess"),
    (0x01010014, "finishOnTaskLaunch"),
    (0x01010015, "clearTaskOnLaunch"),
    (0x01010016, "stateNotNeeded"),
    (0x01010017, "excludeFromRecents"),
    (0x01010018, "authorities"),
    (0x01010019, "syncable"),
    (0x0101001a, "initOrder"),
    (0x0101001b, "grantUriPermissions"),
    (0x0101001c, "priority"),
    (0x0101001d, "launchMode"),
    (0x0101001e, "screenOrientation"),
    (0x0101001f, "configChanges"),
    (0x01010020, "description"),
    (0x01010021, "targetPackage"),
    (0x01010022, "handleProfiling"),
    (0x01010023, "functionalTest"),
    (0x01010024, "value"),
    (0x01010025, "resource"),
    (0x01010026, "mimeType"),
    (0x01010027, "scheme"),
    (0x01010028, "host"),
    (0x01010029, "port"),
    (0x0101002a, "path"),
    (0x0101002b, "pathPrefix"),
    (0x0101002c, "pathPattern"),
    (0x010101ea, "order"),
    (0x01010202, "targetActivity"),
    (0x01010203, "alwaysRetainTaskState"),
    (0x01010204, "allowTaskReparenting"),
    (0x0101020c, "minSdkVersion"),
    (0x0101021b, "versionCode"),
    (0x0101021c, "versionName"),
    (0x01010227, "reqTouchScreen"),
    (0x01010228, "reqKeyboardType"),
    (0x01010229, "reqHardKeyboard"),
    (0x0101022a, "reqNavigation"),
    (0x0101022b, "windowSoftInputMode"),
    (0x0101022d, "noHistory"),
    (0x01010232, "reqFiveWayNav"),
    (0x01010261, "sharedUserLabel"),
    (0x0101026c, "anyDensity"),
    (0x01010270, "targetSdkVersion"),
    (0x01010271, "maxSdkVersion"),
    (0x01010272, "testOnly"),
    (0x0101027f, "backupAgent"),
    (0x01010280, "allowBackup"),
    (0x01010281, "glEsVersion"),
    (0x01010284, "smallScreens"),
    (0x01010285, "normalScreens"),
    (0x01010286, "largeScreens"),
    (0x0101028d, "resizeable"),
    (0x0101028e, "required"),
    (0x0101029c, "killAfterRestore"),
    (0x0101029d, "restoreNeedsApplication"),
    (0x010102b7, "installLocation"),
    (0x010102b8, "vmSafeMode"),
    (0x010102ba, "restoreAnyVersion"),
    (0x010102be, "logo"),
    (0x010102bf, "xlargeScreens"),
    (0x010102c0, "immersive"),
    (0x010102ca, "screenSize"),
    (0x010102cb, "screenDensity"),
    (0x010102d3, "hardwareAccelerated"),
    (0x010102e3, "fragment"),
    (0x0101035a, "largeHeap"),
    (0x01010364, "requiresSmallestWidthDp"),
    (0x01010365, "compatibleWidthLimitDp"),
    (0x01010366, "largestWidthLimitDp"),
    (0x0101036a, "stopWithTask"),
    (0x01010398, "uiOptions"),
    (0x010103a7, "parentActivityName"),
    (0x010103a9, "isolatedProcess"),
    (0x010103af, "supportsRtl"),
    (0x010103bf, "singleUser"),
    (0x010103c5, "permissionGroupFlags"),
    (0x010103c7, "permissionFlags"),
    (0x010103d5, "restrictedAccountType"),
    (0x010103d6, "requiredAccountType"),
    (0x010103e3, "ssp"),
    (0x010103e4, "sspPrefix"),
    (0x010103e5, "sspPattern"),
    (0x010103f2, "banner"),
    (0x010103f4, "isGame"),
    (0x0101042d, "persistableMode"),
    (0x01010445, "documentLaunchMode"),
    (0x01010446, "maxRecents"),
    (0x01010447, "autoRemoveFromRecents"),
    (0x01010473, "fullBackupOnly"),
    (0x01010476, "relinquishTaskIdentity"),
    (0x010104b2, "resumeWhilePausing"),
    (0x010104d5, "revisionCode"),
    (0x010104ea, "extractNativeLibs"),
    (0x010104eb, "fullBackupContent"),
    (0x010104ec, "usesCleartextTraffic"),
    (0x010104ed, "lockTaskMode"),
    (0x010104ee, "autoVerify"),
    (0x010104ef, "showForAllUsers"),
    (0x010104f6, "resizeableActivity"),
    (0x010104f7, "supportsPictureInPicture"),
    (0x01010504, "defaultToDeviceProtectedStorage"),
    (0x01010505, "directBootAware"),
    (0x0101050e, "externalService"),
    (0x01010519, "version"),
    (0x01010525, "enableVrMode"),
    (0x01010527, "networkSecurityConfig"),
    (0x0101052c, "roundIcon"),
    (0x01010531, "visibleToInstantApps"),
    (0x0101053a, "rotationAnimation"),
    (0x01010541, "targetProcesses"),
    (0x01010545, "appCategory"),
    (0x01010547, "recreateOnConfigChanges"),
    (0x01010548, "certDigest"),
    (0x01010549, "splitName"),
    (0x0101054a, "colorMode"),
    (0x0101054b, "isolatedSplits"),
    (0x0101054c, "targetSandboxVersion"),
    (0x0101055b, "isFeatureSplit"),
    (0x01010560, "maxAspectRatio"),
    (0x01010569, "showWhenLocked"),
    (0x0101056a, "turnScreenOn"),
    (0x01010572, "compileSdkVersion"),
    (0x01010573, "compileSdkVersionCodename"),
    (0x01010576, "versionCodeMajor"),
    (0x01010577, "versionMajor"),
    (0x0101057a, "appComponentFactory"),
    (0x01010594, "shell"),
    (0x01010597, "useAppZygote"),
    (0x01010599, "foregroundServiceType"),
    (0x0101059a, "hasFragileUserData"),
    (0x0101059b, "minAspectRatio"),
    (0x0101059c, "inheritShowWhenLocked"),
    (0x0101059d, "zygotePreloadName"),
    (0x0101059e, "useEmbeddedDex"),
    (0x0101059f, "forceUriPermissions"),
    (0x01010601, "allowAudioPlaybackCapture"),
    (0x01010603, "requestLegacyExternalStorage"),
    (0x0101060e, "crossProfile"),
    (0x01010612, "allowNativeHeapPointerTagging"),
    (0x01010613, "autoRevokePermissions"),
    (0x01010614, "preserveLegacyExternalStorage"),
    (0x01010615, "mimeGroup"),
    (0x01010616, "gwpAsanMode"),
    (0x0101061e, "pathSuffix"),
    (0x01010620, "pathAdvancedPattern"),
    (0x01010624, "memtagMode"),
    (0x01010625, "nativeHeapZeroInitialized"),
    (0x0101062a, "knownCerts"),
    (0x0101062c, "windowSplashScreenBackground"),
    (0x0101063e, "dataExtractionRules"),
    (0x01010642, "attributionTags"),
    (0x01010644, "usesPermissionFlags"),
    (0x01010645, "requestRawExternalStorageAccess"),
    (0x0101064d, "sharedUserMaxSdkVersion"),
    (0x0101064e, "requiredSplitTypes"),
    (0x0101064f, "splitTypes"),
    (0x01010650, "canDisplayOnRemoteDevices"),
    (0x01010656, "supportsBatteryGameMode"),
    (0x01010657, "supportsPerformanceGameMode"),
    (0x01010658, "allowGameAngleDriver"),
    (0x01010659, "allowGameDownscaling"),
    (0x0101065a, "allowGameFpsOverride"),
    (0x0101065b, "localeConfig"),
    (0x01010669, "allowUntrustedActivityEmbedding"),
    (0x0101066a, "knownActivityEmbeddingCerts"),
    (0x0101066c, "enableOnBackInvokedCallback"),
    (0x0101067d, "allowSharedIsolatedProcess"),
    (0x0101068d, "systemUserOnly"),
    (0x0101068e, "allow"),
    (0x0101068f, "query"),
    (0x01010690, "queryPrefix"),
    (0x01010691, "queryPattern"),
    (0x01010692, "queryAdvancedPattern"),
    (0x01010693, "querySuffix"),
    (0x01010694, "fragmentPrefix"),
    (0x01010695, "fragmentPattern"),
    (0x01010696, "fragmentAdvancedPattern"),
    (0x01010697, "fragmentSuffix"),
    (0x010106a1, "allowCrossUidActivitySwitchFromBelow"),
    (0x010106a9, "intentMatchingFlags"),
    (0x010106ab, "pageSizeCompat"),
];

/// The name of a platform attribute, when it is one that manifests use.
pub fn attribute_name(id: u32) -> Option<&'static str> {
    let i = ATTRIBUTES.binary_search_by_key(&id, |a| a.0).ok()?;
    Some(ATTRIBUTES[i].1)
}

const PROTECTION_LEVEL: u32 = 0x0101_0009;
const LAUNCH_MODE: u32 = 0x0101_001d;
const SCREEN_ORIENTATION: u32 = 0x0101_001e;
const CONFIG_CHANGES: u32 = 0x0101_001f;
const SOFT_INPUT: u32 = 0x0101_022b;
const INSTALL_LOCATION: u32 = 0x0101_02b7;
const FOREGROUND_SERVICE: u32 = 0x0101_0599;
const PERMISSION_FLAGS: u32 = 0x0101_0644;

/// The words used in source for an attribute that is stored as a number, for
/// example `portrait`. `None` when the attribute has no words or the number
/// has a part without a known one.
pub fn flag_names(id: u32, value: i64) -> Option<String> {
    let choice = |names: &[&str]| {
        let i = usize::try_from(value).ok()?;
        names.get(i).map(|n| (*n).to_owned())
    };
    let bits = u32::try_from(value).ok().unwrap_or(value as u32);
    match id {
        PROTECTION_LEVEL => {
            const BASE: [&str; 5] = [
                "normal",
                "dangerous",
                "signature",
                "signatureOrSystem",
                "internal",
            ];
            let mut out = (*BASE.get((bits & 0xf) as usize)?).to_owned();
            if bits & !0xf != 0 {
                out.push('|');
                out.push_str(&words(bits & !0xf, PROTECTION_FLAGS)?);
            }
            Some(out)
        }
        LAUNCH_MODE => choice(&[
            "standard",
            "singleTop",
            "singleTask",
            "singleInstance",
            "singleInstancePerTask",
        ]),
        SCREEN_ORIENTATION if value == -1 => Some("unspecified".to_owned()),
        SCREEN_ORIENTATION => choice(&[
            "landscape",
            "portrait",
            "user",
            "behind",
            "sensor",
            "nosensor",
            "sensorLandscape",
            "sensorPortrait",
            "reverseLandscape",
            "reversePortrait",
            "fullSensor",
            "userLandscape",
            "userPortrait",
            "fullUser",
            "locked",
        ]),
        INSTALL_LOCATION => choice(&["auto", "internalOnly", "preferExternal"]),
        CONFIG_CHANGES => words(bits, CHANGES),
        FOREGROUND_SERVICE => words(bits, SERVICES),
        PERMISSION_FLAGS => words(bits, &[(0x1_0000, "neverForLocation")]),
        SOFT_INPUT => {
            const STATE: [&str; 6] = [
                "stateUnspecified",
                "stateUnchanged",
                "stateHidden",
                "stateAlwaysHidden",
                "stateVisible",
                "stateAlwaysVisible",
            ];
            const ADJUST: [&str; 4] = [
                "adjustUnspecified",
                "adjustResize",
                "adjustPan",
                "adjustNothing",
            ];
            let state = STATE.get((bits & 0xf) as usize)?;
            let adjust = ADJUST.get((bits >> 4) as usize)?;
            Some(match bits {
                0 => (*state).to_owned(),
                b if b & 0xf0 == 0 => (*state).to_owned(),
                b if b & 0xf == 0 => (*adjust).to_owned(),
                _ => format!("{state}|{adjust}"),
            })
        }
        _ => None,
    }
}

fn words(bits: u32, names: &[(u32, &str)]) -> Option<String> {
    let known = names.iter().fold(0, |all, n| all | n.0);
    if bits == 0 || bits & !known != 0 {
        return None;
    }
    let set = names.iter().filter(|n| bits & n.0 != 0);
    Some(set.map(|n| n.1).collect::<Vec<_>>().join("|"))
}

const PROTECTION_FLAGS: &[(u32, &str)] = &[
    (0x10, "privileged"),
    (0x20, "development"),
    (0x40, "appop"),
    (0x80, "pre23"),
    (0x100, "installer"),
    (0x200, "verifier"),
    (0x400, "preinstalled"),
    (0x800, "setup"),
    (0x1000, "instant"),
    (0x2000, "runtime"),
    (0x4000, "oem"),
    (0x8000, "vendorPrivileged"),
    (0x400_0000, "role"),
    (0x800_0000, "knownSigner"),
];

const CHANGES: &[(u32, &str)] = &[
    (0x1, "mcc"),
    (0x2, "mnc"),
    (0x4, "locale"),
    (0x8, "touchscreen"),
    (0x10, "keyboard"),
    (0x20, "keyboardHidden"),
    (0x40, "navigation"),
    (0x80, "orientation"),
    (0x100, "screenLayout"),
    (0x200, "uiMode"),
    (0x400, "screenSize"),
    (0x800, "smallestScreenSize"),
    (0x1000, "density"),
    (0x2000, "layoutDirection"),
    (0x4000, "colorMode"),
    (0x8000, "grammaticalGender"),
    (0x1000_0000, "fontWeightAdjustment"),
    (0x4000_0000, "fontScale"),
];

const SERVICES: &[(u32, &str)] = &[
    (0x1, "dataSync"),
    (0x2, "mediaPlayback"),
    (0x4, "phoneCall"),
    (0x8, "location"),
    (0x10, "connectedDevice"),
    (0x20, "mediaProjection"),
    (0x40, "camera"),
    (0x80, "microphone"),
    (0x100, "health"),
    (0x200, "remoteMessaging"),
    (0x400, "systemExempted"),
    (0x800, "shortService"),
    (0x1000, "fileManagement"),
    (0x2000, "mediaProcessing"),
    (0x4000_0000, "specialUse"),
];
