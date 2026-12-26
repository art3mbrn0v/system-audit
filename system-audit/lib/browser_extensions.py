"""Read browser extensions and enterprise policies for system-audit (python3 -I, stdlib only).

  browser_extensions.py extensions HOME USER
      one tab-separated line per extension a user installed (built-in components skipped):
      browser, user, profile, id, name, version, source, enabled, all_sites, powerful, update_host
        source:   store | outside-store | unpacked | policy | external | command-line |
                  sideloaded | unsigned (Firefox, signature missing or broken)
        all_sites: yes when it may read and change every web page
        powerful: comma list of permissions that reach beyond web pages
        update_host: host the extension updates itself from, when it is not the store
  browser_extensions.py policies FILE...
      one line per policy file: path, risky keys (comma list), all keys (comma list)

Only metadata is read: names, versions, permissions. No history, cookies or page data.
"""

import glob
import json
import os
import sys
from urllib.parse import urlparse

# Chromium-family browsers: name and profile root relative to HOME
CHROMIUM_ROOTS = [
    ("chrome", ".config/google-chrome"),
    ("chrome-beta", ".config/google-chrome-beta"),
    ("chromium", ".config/chromium"),
    ("brave", ".config/BraveSoftware/Brave-Browser"),
    ("edge", ".config/microsoft-edge"),
    ("vivaldi", ".config/vivaldi"),
    ("chromium-flatpak", ".var/app/org.chromium.Chromium/config/chromium"),
    ("chrome-flatpak", ".var/app/com.google.Chrome/config/google-chrome"),
    ("brave-flatpak", ".var/app/com.brave.Browser/config/BraveSoftware/Brave-Browser"),
    ("chromium-snap", "snap/chromium/common/chromium"),
]
FIREFOX_ROOTS = [
    ("firefox", ".mozilla/firefox"),
    ("firefox-flatpak", ".var/app/org.mozilla.firefox/.mozilla/firefox"),
    ("firefox-snap", "snap/firefox/common/.mozilla/firefox"),
    ("librewolf", ".librewolf"),
]

# Chromium ManifestLocation values
CHROMIUM_SOURCE = {1: "store", 2: "external", 3: "external", 4: "unpacked", 6: "external",
                   7: "policy", 8: "command-line", 9: "policy"}
CHROMIUM_COMPONENT = {5, 10}
STORE_UPDATE_HOSTS = {"clients2.google.com", "edge.microsoft.com", "extension-updates.opera.com",
                      "go.brave.com"}
# Permissions that reach beyond the content of web pages
POWERFUL = ["debugger", "nativeMessaging", "proxy", "management", "privacy", "webRequestBlocking",
            "cookies", "history", "clipboardRead", "desktopCapture", "tabCapture", "downloads",
            "browsingData", "declarativeNetRequestWithHostAccess", "<all_urls>"]
ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/"}

RISKY_POLICIES = {
    # Chromium
    "ExtensionInstallForcelist", "ExtensionSettings", "ProxySettings", "ProxyMode", "ProxyServer",
    "ProxyPacUrl", "HomepageLocation", "RestoreOnStartupURLs", "NewTabPageLocation",
    "DefaultSearchProviderSearchURL", "DefaultSearchProviderEnabled", "ExtensionInstallSources",
    "DeveloperToolsAvailability", "CACertificates", "CAPlatformIntegrationEnabled",
    # Firefox
    "Extensions", "Proxy", "Homepage", "SearchEngines", "Certificates", "InstallAddonsPermission",
}


def load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def clean(text):
    return " ".join(str(text or "").replace("\t", " ").split())[:80]


def localized(name, ext_dir, default_locale):
    """Resolve "__MSG_key__" names from the extension's _locales folder."""
    if not (name.startswith("__MSG_") and name.endswith("__") and ext_dir):
        return name
    key = name[6:-2].lower()
    for loc in [default_locale, "en", "en_US", "en_GB"]:
        if not loc:
            continue
        msgs = load_json(os.path.join(ext_dir, "_locales", loc, "messages.json")) or {}
        for k, v in msgs.items():
            if k.lower() == key and isinstance(v, dict) and v.get("message"):
                return v["message"]
    return name


def chromium_extensions(browser, user, root):
    out = []
    for prefs_path in sorted(glob.glob(os.path.join(root, "*", "Preferences"))):
        profile_dir = os.path.dirname(prefs_path)
        settings = {}
        for name in ("Preferences", "Secure Preferences"):
            data = load_json(os.path.join(profile_dir, name)) or {}
            settings.update(((data.get("extensions") or {}).get("settings")) or {})
        for ext_id, s in sorted(settings.items()):
            if not isinstance(s, dict):
                continue
            location = s.get("location")
            if location in CHROMIUM_COMPONENT:
                continue
            path = s.get("path") or ""
            ext_dir = path if os.path.isabs(path) else os.path.join(profile_dir, "Extensions", path)
            manifest = s.get("manifest") or load_json(os.path.join(ext_dir, "manifest.json")) or {}
            if not manifest and not path:
                continue
            name = localized(str(manifest.get("name") or ext_id), ext_dir, manifest.get("default_locale"))
            if manifest.get("theme") and not manifest.get("permissions"):
                continue
            source = CHROMIUM_SOURCE.get(location, "external")
            if source == "store" and not s.get("from_webstore"):
                source = "outside-store"
            if source == "external" and s.get("from_webstore"):
                source = "store"
            reasons = s.get("disable_reasons")
            if "state" in s and reasons is None:
                enabled = s.get("state") == 1
            else:
                enabled = not reasons
            granted = s.get("granted_permissions") or s.get("active_permissions") or {}
            perms = list(manifest.get("permissions") or []) + list(granted.get("api") or [])
            hosts = (list(manifest.get("host_permissions") or []) + list(granted.get("explicit_host") or [])
                     + list(granted.get("scriptable_host") or []))
            for cs in manifest.get("content_scripts") or []:
                hosts += list(cs.get("matches") or [])
            hosts += [p for p in perms if isinstance(p, str) and ("://" in p or p == "<all_urls>")]
            all_sites = any(h in ALL_SITES for h in hosts if isinstance(h, str))
            powerful = [p for p in POWERFUL if p in perms and p != "<all_urls>"]
            update = manifest.get("update_url") or ""
            update_host = urlparse(update).hostname or ""
            if update_host in STORE_UPDATE_HOSTS:
                update_host = ""
            out.append([browser, user, os.path.basename(profile_dir), ext_id, clean(name),
                        clean(manifest.get("version")), source, "yes" if enabled else "no",
                        "yes" if all_sites else "no", ",".join(powerful), update_host])
    return out


def firefox_extensions(browser, user, root):
    out = []
    for ext_json in sorted(glob.glob(os.path.join(root, "*", "extensions.json"))):
        profile = os.path.basename(os.path.dirname(ext_json))
        data = load_json(ext_json) or {}
        for a in data.get("addons") or []:
            if not isinstance(a, dict) or a.get("type") != "extension":
                continue
            location = a.get("location") or ""
            if location.startswith("app-builtin") or location == "app-system-defaults" \
                    or a.get("isBuiltin") or a.get("isSystem"):
                continue
            signed = a.get("signedState")
            telemetry = (a.get("installTelemetryInfo") or {}).get("source") or ""
            if location in ("app-global", "app-system-share", "app-system-user", "app-system-local"):
                source = "sideloaded"
            elif isinstance(signed, int) and signed <= 0:
                source = "unsigned"
            elif location == "app-system-addons" or telemetry == "enterprise-policy":
                source = "policy"
            elif telemetry in ("amo", "about:addons", "disco", ""):
                source = "store"
            else:
                source = "outside-store"
            perms = (a.get("userPermissions") or {})
            origins = list(perms.get("origins") or [])
            api = list(perms.get("permissions") or [])
            name = (a.get("defaultLocale") or {}).get("name") or a.get("id")
            enabled = bool(a.get("active")) and not a.get("userDisabled")
            out.append([browser, user, profile, clean(a.get("id")), clean(name), clean(a.get("version")),
                        source, "yes" if enabled else "no",
                        "yes" if any(o in ALL_SITES for o in origins) else "no",
                        ",".join(p for p in POWERFUL if p in api), ""])
    return out


def cmd_extensions(home, user):
    rows = []
    for browser, rel in CHROMIUM_ROOTS:
        root = os.path.join(home, rel)
        if os.path.isdir(root):
            rows += chromium_extensions(browser, user, root)
    for browser, rel in FIREFOX_ROOTS:
        root = os.path.join(home, rel)
        if os.path.isdir(root):
            rows += firefox_extensions(browser, user, root)
    for r in rows:
        print("\t".join(r))


def cmd_policies(paths):
    for path in paths:
        data = load_json(path)
        if not isinstance(data, dict):
            print("\t".join([path, "unreadable", ""]))
            continue
        # Firefox wraps everything in {"policies": {...}}
        keys = data.get("policies") if isinstance(data.get("policies"), dict) else data
        names = sorted(str(k) for k in keys)
        print("\t".join([path, ",".join(k for k in names if k in RISKY_POLICIES), ",".join(names)]))


def main(argv):
    if len(argv) >= 3 and argv[0] == "extensions":
        cmd_extensions(argv[1], argv[2])
    elif argv and argv[0] == "policies":
        cmd_policies(argv[1:])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
