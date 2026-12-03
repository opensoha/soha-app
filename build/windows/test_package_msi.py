"""Targeted contract tests for the Windows MSI authoring and staging inputs."""

import unittest
import uuid
import xml.etree.ElementTree as xml

from package_nsis import BUILD, PAYLOAD_PATHS, msi_identity


class TestMSIPackage(unittest.TestCase):
    def test_product_codes_upgrade_by_channel_and_architecture(self):
        version, code, family = msi_identity("0.2.0", "amd64")
        self.assertEqual(version, "0.2.0")
        self.assertEqual(code, "{" + str(uuid.UUID(code)).upper() + "}")
        self.assertEqual(msi_identity("0.2.0", "amd64"), (version, code, family))
        _, next_code, next_family = msi_identity("0.3.0", "amd64")
        self.assertNotEqual(code, next_code)
        self.assertEqual(family, next_family)
        self.assertNotEqual(family, msi_identity("0.2.0", "arm64")[2])
        self.assertNotEqual(family, msi_identity("0.2.0-test.1", "amd64")[2])

    def test_rejects_versions_windows_installer_cannot_order(self):
        for value in ("0.02.0", "256.0.0", "0.256.0", "0.0.65536", "0.0.1-rc.2", "0.0.1+meta", "0.0.1-test.01"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                msi_identity(value, "amd64")

    def test_msi_consumes_exactly_the_shared_verified_payload(self):
        package = xml.parse(BUILD / "msi/Product.wxs").find("{*}Package")
        self.assertIsNotNone(package)
        self.assertEqual(package.get("Scope"), "perMachine")
        self.assertEqual(package.get("ProductCode"), "$(var.ProductCode)")
        paths = {
            node.get("Source").removeprefix("$(var.PayloadDir)\\").replace("\\", "/")
            for node in package.findall(".//{*}File")
        }
        self.assertEqual(paths, {*PAYLOAD_PATHS, "payload.json"})
        self.assertEqual(package.find("{*}MajorUpgrade").get("Schedule"), "afterInstallInitialize")

    def test_privileged_actions_use_the_package_stream_and_rollback(self):
        package = xml.parse(BUILD / "msi/Product.wxs").find("{*}Package")
        actions = {action.get("Id"): action for action in package.findall("{*}CustomAction")}
        sequence = {entry.get("Action"): entry for entry in package.findall("{*}InstallExecuteSequence/{*}Custom")}
        for key, action in actions.items():
            self.assertEqual(action.get("BinaryRef"), "EmbeddedSohaHelper")
            self.assertEqual(action.get("Impersonate"), "no")
            self.assertEqual(action.get("Return"), "check")
            self.assertNotIn("FileRef", action.attrib)
            self.assertIn(key, sequence)
        self.assertEqual(actions["SohaApply"].get("Execute"), "deferred")
        self.assertEqual(actions["SohaRollback"].get("Execute"), "rollback")
        self.assertEqual(actions["SohaCommit"].get("Execute"), "commit")
        self.assertEqual(actions["SohaRemove"].get("Execute"), "commit")
        self.assertEqual(sequence["SohaApply"].get("After"), "SohaRollback")
        self.assertIn("NOT UPGRADINGPRODUCTCODE", sequence["SohaRemove"].get("Condition"))
        self.assertEqual(package.find('.//{*}Shortcut').get("Arguments"), "launch")


if __name__ == "__main__":
    unittest.main()
