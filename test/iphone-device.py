"""Synthetic signing metadata and a local unsigned iPhone build. No Apple account."""
from copy import deepcopy
from datetime import datetime, timedelta
from pathlib import Path
from shutil import copyfile
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rtc"))
import iphone_device as device

TEAM = "A123456789"
NOW = datetime(2026, 1, 1)
SIGNED = {"application-identifier": TEAM + "." + device.DEFAULT_ID,
          "com.apple.developer.team-identifier": TEAM, "get-task-allow": True}
PROFILE = {"TeamIdentifier": [TEAM], "ExpirationDate": NOW + timedelta(hours=1),
           "ProvisionedDevices": ["synthetic"], "Platform": ["iOS"],
           "Entitlements": SIGNED.copy(), "ApplicationIdentifierPrefix": [TEAM]}


class SigningTests(unittest.TestCase):
    def test_valid(self):
        for rule in (SIGNED["application-identifier"], TEAM + ".*", TEAM + ".com.lortzing.*"):
            profile = deepcopy(PROFILE)
            profile["Entitlements"]["application-identifier"] = rule
            device.profile_check(profile, SIGNED, device.DEFAULT_ID, TEAM, NOW)

    def test_bad_profile(self):
        for change in ({"TeamIdentifier": ["different"]}, {"ExpirationDate": NOW},
                       {"ProvisionedDevices": []}, {"Platform": ["macOS"]},
                       {"ApplicationIdentifierPrefix": ["different"]},
                       {"Entitlements": {"get-task-allow": False}},
                       {"Entitlements": dict(SIGNED, **{"application-identifier": TEAM + ".unrelated.*"})}):
            with self.assertRaises(SystemExit):
                device.profile_check({**PROFILE, **change}, SIGNED, device.DEFAULT_ID, TEAM, NOW)

    def test_bad_signature_metadata(self):
        for key, value in (("get-task-allow", False), ("application-identifier", TEAM + ".other"),
                           ("com.apple.developer.team-identifier", "different")):
            with self.assertRaises(SystemExit):
                device.profile_check(PROFILE, {**SIGNED, key: value}, device.DEFAULT_ID, TEAM, NOW)
        with self.assertRaises(SystemExit):
            device.profile_check(PROFILE, SIGNED, device.DEFAULT_ID, "wrong", NOW)

    def test_offline_baseline_is_not_installable(self):
        device.verify(device.BASELINE, device.DEFAULT_ID, None, False)
        with self.assertRaisesRegex(SystemExit, "code signature"):
            device.verify(device.BASELINE, device.DEFAULT_ID, None, True)

    def test_rtc_binary_without_embedded_framework(self):
        rtc = device.ROOT / "apps-rtc/Release-iphoneos" / device.BASELINE.name
        with TemporaryDirectory(dir=device.ROOT) as directory:
            root = Path(directory)
            copyfile(device.BASELINE / "Info.plist", root / "Info.plist")
            copyfile(rtc / device.APP, root / device.APP)
            with self.assertRaisesRegex(SystemExit, "unexpected WebRTC dependency"):
                device.verify(root, device.DEFAULT_ID, None, False)


if __name__ == "__main__":
    unittest.main()
