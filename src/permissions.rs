//! What well-known permissions allow, in one plain sentence each.
//!
//! How a permission is granted follows the protection levels in the manifest
//! of Android 16 (API level 36).

/// How an app gets a permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Grant {
    /// Given at install time without a question.
    Install,
    /// The user is asked while the app runs.
    Ask,
    /// The user has to switch it on in the system settings.
    Settings,
    /// Only for system apps, or for apps signed with the same key as the one
    /// that defines the permission.
    System,
}

impl Grant {
    /// A short label.
    pub fn label(self) -> &'static str {
        match self {
            Grant::Install => "at install",
            Grant::Ask => "asks the user",
            Grant::Settings => "in settings",
            Grant::System => "system only",
        }
    }
}

/// A permission this crate can explain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    /// How it is granted.
    pub grant: Grant,
    /// What it allows.
    pub meaning: &'static str,
}

/// Looks up a permission by its full name.
pub fn explain(name: &str) -> Option<Known> {
    let short = name.strip_prefix("android.permission.").unwrap_or(name);
    let found = KNOWN.iter().find(|k| k.0 == short);
    if let Some(&(_, grant, meaning)) = found {
        return Some(Known { grant, meaning });
    }
    // Services that only the system may bind to are protected by these.
    if name.starts_with("android.permission.BIND_") {
        return Some(Known {
            grant: Grant::System,
            meaning: "Lets only the system connect to the service that requires it",
        });
    }
    None
}

use Grant::{Ask, Install, Settings, System};

const KNOWN: &[(&str, Grant, &str)] = &[
    // Location
    (
        "ACCESS_FINE_LOCATION",
        Ask,
        "Precise location, for example from GPS",
    ),
    ("ACCESS_COARSE_LOCATION", Ask, "Approximate location"),
    (
        "ACCESS_BACKGROUND_LOCATION",
        Ask,
        "Location while the app is not in use",
    ),
    (
        "ACCESS_MEDIA_LOCATION",
        Ask,
        "Where photos in the library were taken",
    ),
    // Camera, microphone, sensors
    ("CAMERA", Ask, "Take photos and record video"),
    ("RECORD_AUDIO", Ask, "Record sound with the microphone"),
    (
        "BODY_SENSORS",
        Ask,
        "Sensors such as the heart rate monitor",
    ),
    (
        "BODY_SENSORS_BACKGROUND",
        Ask,
        "Body sensors while the app is not in use",
    ),
    (
        "ACTIVITY_RECOGNITION",
        Ask,
        "Detect walking, cycling and other movement",
    ),
    (
        "HIGH_SAMPLING_RATE_SENSORS",
        Install,
        "Motion sensors more than 200 times a second",
    ),
    // Personal data
    ("READ_CONTACTS", Ask, "Read the contacts"),
    ("WRITE_CONTACTS", Ask, "Change the contacts"),
    ("GET_ACCOUNTS", Ask, "List the accounts on the device"),
    ("READ_CALENDAR", Ask, "Read calendar events"),
    ("WRITE_CALENDAR", Ask, "Add and change calendar events"),
    ("READ_CALL_LOG", Ask, "Read the call history"),
    ("WRITE_CALL_LOG", Ask, "Change the call history"),
    ("READ_SMS", Ask, "Read text messages"),
    ("RECEIVE_SMS", Ask, "See text messages as they arrive"),
    ("RECEIVE_MMS", Ask, "See multimedia messages as they arrive"),
    (
        "RECEIVE_WAP_PUSH",
        Ask,
        "See WAP push messages as they arrive",
    ),
    ("SEND_SMS", Ask, "Send text messages, which can cost money"),
    // Phone
    (
        "READ_PHONE_STATE",
        Ask,
        "Phone and call state, and on old versions device numbers",
    ),
    (
        "READ_PHONE_NUMBERS",
        Ask,
        "Read the phone numbers of the device",
    ),
    (
        "READ_BASIC_PHONE_STATE",
        Install,
        "Network type and similar phone state",
    ),
    ("CALL_PHONE", Ask, "Call numbers without the dialer"),
    ("ANSWER_PHONE_CALLS", Ask, "Answer incoming calls"),
    ("ACCEPT_HANDOVER", Ask, "Take over a call from another app"),
    (
        "PROCESS_OUTGOING_CALLS",
        Ask,
        "See and redirect outgoing calls",
    ),
    ("USE_SIP", Ask, "Make internet calls"),
    (
        "MANAGE_OWN_CALLS",
        Install,
        "Handle its own calls through the system",
    ),
    // Storage
    (
        "READ_EXTERNAL_STORAGE",
        Ask,
        "Read shared files; since Android 13 replaced by the media permissions",
    ),
    (
        "WRITE_EXTERNAL_STORAGE",
        Ask,
        "Change shared files; without effect since Android 11 for current apps",
    ),
    (
        "MANAGE_EXTERNAL_STORAGE",
        Settings,
        "Read and change nearly all files in shared storage",
    ),
    ("READ_MEDIA_IMAGES", Ask, "Read all photos"),
    ("READ_MEDIA_VIDEO", Ask, "Read all videos"),
    (
        "READ_MEDIA_AUDIO",
        Ask,
        "Read all music and other audio files",
    ),
    (
        "READ_MEDIA_VISUAL_USER_SELECTED",
        Ask,
        "Read only the photos and videos the user picks",
    ),
    (
        "MANAGE_MEDIA",
        Settings,
        "Change media files without asking each time",
    ),
    // Notifications
    ("POST_NOTIFICATIONS", Ask, "Show notifications"),
    (
        "ACCESS_NOTIFICATION_POLICY",
        Install,
        "Ask to control Do Not Disturb",
    ),
    (
        "USE_FULL_SCREEN_INTENT",
        Install,
        "Cover the screen with a notification, for example for calls",
    ),
    // Network and radios
    ("INTERNET", Install, "Open network connections"),
    (
        "ACCESS_NETWORK_STATE",
        Install,
        "See whether and how the device is online",
    ),
    (
        "CHANGE_NETWORK_STATE",
        Install,
        "Change network connectivity",
    ),
    ("ACCESS_WIFI_STATE", Install, "See the Wi-Fi state"),
    ("CHANGE_WIFI_STATE", Install, "Connect and disconnect Wi-Fi"),
    (
        "CHANGE_WIFI_MULTICAST_STATE",
        Install,
        "Receive packets sent to all devices on the network",
    ),
    (
        "NEARBY_WIFI_DEVICES",
        Ask,
        "Find and connect to devices over Wi-Fi",
    ),
    (
        "BLUETOOTH",
        Install,
        "Bluetooth connections, up to Android 11",
    ),
    (
        "BLUETOOTH_ADMIN",
        Install,
        "Bluetooth discovery and pairing, up to Android 11",
    ),
    ("BLUETOOTH_SCAN", Ask, "Find Bluetooth devices nearby"),
    (
        "BLUETOOTH_CONNECT",
        Ask,
        "Connect to paired Bluetooth devices",
    ),
    (
        "BLUETOOTH_ADVERTISE",
        Ask,
        "Be visible to Bluetooth devices nearby",
    ),
    ("UWB_RANGING", Ask, "Measure the distance to nearby devices"),
    ("NFC", Install, "Exchange data over NFC"),
    ("TRANSMIT_IR", Install, "Use the infrared transmitter"),
    // Reaching other apps and the system
    ("QUERY_ALL_PACKAGES", Install, "See every installed app"),
    ("SYSTEM_ALERT_WINDOW", Settings, "Draw over other apps"),
    (
        "PACKAGE_USAGE_STATS",
        Settings,
        "See which apps are used and for how long",
    ),
    ("WRITE_SETTINGS", Settings, "Change system settings"),
    (
        "REQUEST_INSTALL_PACKAGES",
        Settings,
        "Ask to install other apps",
    ),
    (
        "REQUEST_DELETE_PACKAGES",
        Install,
        "Ask to remove other apps",
    ),
    (
        "UPDATE_PACKAGES_WITHOUT_USER_ACTION",
        Install,
        "Update apps it installed without asking",
    ),
    (
        "KILL_BACKGROUND_PROCESSES",
        Install,
        "Close other apps that run in the background",
    ),
    (
        "GET_TASKS",
        Install,
        "See running apps; limited to its own since Android 5",
    ),
    ("REORDER_TASKS", Install, "Bring apps to the front"),
    (
        "HIDE_OVERLAY_WINDOWS",
        Install,
        "Hide windows that other apps draw over it",
    ),
    (
        "DISABLE_KEYGUARD",
        Install,
        "Turn off the lock screen when it is not secure",
    ),
    (
        "EXPAND_STATUS_BAR",
        Install,
        "Open and close the notification panel",
    ),
    ("SET_WALLPAPER", Install, "Change the wallpaper"),
    (
        "MODIFY_AUDIO_SETTINGS",
        Install,
        "Change volume and audio routing",
    ),
    (
        "DETECT_SCREEN_CAPTURE",
        Install,
        "Notice when a screenshot of the app is taken",
    ),
    (
        "DETECT_SCREEN_RECORDING",
        Install,
        "Notice when the app is being recorded",
    ),
    // Running in the background
    (
        "RECEIVE_BOOT_COMPLETED",
        Install,
        "Start when the device has started",
    ),
    ("WAKE_LOCK", Install, "Keep the device from sleeping"),
    ("VIBRATE", Install, "Vibrate"),
    ("SCHEDULE_EXACT_ALARM", Settings, "Wake up at an exact time"),
    (
        "USE_EXACT_ALARM",
        Install,
        "Wake up at an exact time, for alarm and calendar apps",
    ),
    (
        "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
        Install,
        "Ask to be exempt from battery saving",
    ),
    (
        "RUN_USER_INITIATED_JOBS",
        Install,
        "Run long transfers the user started",
    ),
    (
        "FOREGROUND_SERVICE",
        Install,
        "Keep running with a visible notification",
    ),
    (
        "FOREGROUND_SERVICE_CAMERA",
        Install,
        "Use the camera from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_CONNECTED_DEVICE",
        Install,
        "Talk to connected devices from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_DATA_SYNC",
        Install,
        "Transfer data from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_HEALTH",
        Install,
        "Track fitness from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_LOCATION",
        Install,
        "Use the location from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_MEDIA_PLAYBACK",
        Install,
        "Play media from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_MEDIA_PROJECTION",
        Install,
        "Record the screen from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_MICROPHONE",
        Install,
        "Use the microphone from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_PHONE_CALL",
        Install,
        "Continue calls from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_REMOTE_MESSAGING",
        Install,
        "Pass on messages from a foreground service",
    ),
    (
        "FOREGROUND_SERVICE_SPECIAL_USE",
        Install,
        "Run a foreground service of no predefined kind",
    ),
    // Sign-in and accounts
    ("USE_BIOMETRIC", Install, "Ask for a fingerprint or face"),
    (
        "USE_FINGERPRINT",
        Install,
        "Ask for a fingerprint, replaced by USE_BIOMETRIC",
    ),
    (
        "USE_CREDENTIALS",
        Install,
        "Request account tokens, up to Android 5.1",
    ),
    (
        "MANAGE_ACCOUNTS",
        Install,
        "Add and remove accounts, up to Android 5.1",
    ),
    (
        "AUTHENTICATE_ACCOUNTS",
        Install,
        "Act as an account authenticator, up to Android 5.1",
    ),
    (
        "READ_SYNC_SETTINGS",
        Install,
        "See which accounts synchronize",
    ),
    (
        "WRITE_SYNC_SETTINGS",
        Install,
        "Turn account synchronization on and off",
    ),
    // Reserved for the system
    ("INSTALL_PACKAGES", System, "Install apps without asking"),
    ("DELETE_PACKAGES", System, "Remove apps without asking"),
    ("READ_LOGS", System, "Read the logs of all apps"),
    (
        "WRITE_SECURE_SETTINGS",
        System,
        "Change protected system settings",
    ),
    ("DUMP", System, "Read the internal state of system services"),
    ("REBOOT", System, "Restart the device"),
    ("MODIFY_PHONE_STATE", System, "Control the phone"),
    (
        "READ_PRIVILEGED_PHONE_STATE",
        System,
        "Read serial numbers of the device and SIM",
    ),
    (
        "CAPTURE_AUDIO_OUTPUT",
        System,
        "Record the sound of other apps",
    ),
    (
        "INTERACT_ACROSS_USERS",
        System,
        "Reach other users of the device",
    ),
    (
        "MANAGE_DEVICE_ADMINS",
        System,
        "Manage device administrators",
    ),
    (
        "INJECT_EVENTS",
        System,
        "Send touches and keys to other apps",
    ),
    // Defined by Google apps
    (
        "com.google.android.c2dm.permission.RECEIVE",
        Install,
        "Receive push messages through Firebase",
    ),
    (
        "com.google.android.gms.permission.AD_ID",
        Install,
        "Read the advertising identifier",
    ),
    (
        "com.google.android.finsky.permission.BIND_GET_INSTALL_REFERRER_SERVICE",
        Install,
        "Learn from Google Play what led to the installation",
    ),
    (
        "com.android.vending.BILLING",
        Install,
        "Sell through Google Play",
    ),
    (
        "com.android.launcher.permission.INSTALL_SHORTCUT",
        Install,
        "Put shortcuts on the home screen",
    ),
    (
        "com.android.alarm.permission.SET_ALARM",
        Install,
        "Set an alarm in the clock app",
    ),
];
