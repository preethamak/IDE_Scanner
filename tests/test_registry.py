import json
import gzip
import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from types import SimpleNamespace

from ide_scanner.registry import MarketplaceDownloadError, _check_osv_many, _degzip_if_needed, _download_to_file, _fetch_openvsx_metadata, _normalize_marketplace_extension, download_marketplace_vsix, search_marketplace_extensions


OPENVSX_EXTENSION = {
    "name": "vscode-vyper",
    "namespace": "tintinweb",
    "namespaceDisplayName": "tintinweb",
    "version": "0.1.0",
    "displayName": "Vyper",
    "description": "Ethereum Vyper language support for Visual Studio Code",
    "verified": True,
    "downloadCount": 1009,
    "timestamp": "2024-12-09T08:48:12Z",
    "files": {"download": "https://open-vsx.org/vscode-vyper.vsix", "icon": "https://open-vsx.org/icon.png"},
}


class RegistryTests(unittest.TestCase):
    @patch("ide_scanner.registry._http_post_json")
    def test_osv_false_positive_exclusion_is_exact(self, post_json) -> None:
        post_json.return_value = {
            "results": [
                {"vulns": [{"id": "MAL-2025-21003"}]},
                {"vulns": [{"id": "MAL-2026-99999"}]},
            ]
        }
        extensions = [
            SimpleNamespace(
                extension_id="redhat.fabric8-analytics",
                dependencies={"fs": "^0.0.1-security"},
            ),
            SimpleNamespace(
                extension_id="example.extension",
                dependencies={"fs": "0.0.2"},
            ),
        ]

        findings, errors = _check_osv_many(extensions)

        self.assertEqual(errors, [])
        self.assertNotIn("redhat.fabric8-analytics", findings)
        self.assertEqual(findings["example.extension"][0]["rule_id"], "malicious-npm-dependency")

    def test_exact_registry_acquisition_selects_only_requested_provider(self) -> None:
        exact = {
            "found": True, "publisher": "publisher", "extension_name": "name",
            "version": "1.2.3", "registry": "vs-marketplace",
            "download_url": "https://open-vsx.org/wrong.vsix", "vsix_sha256": "a"*64,
        }
        observed = {}
        def download(url, handle, **kwargs):
            handle.write(bytes([80, 75, 3, 4]) + b"synthetic")
        with tempfile.TemporaryDirectory() as temp, patch(
            "ide_scanner.registry._fetch_marketplace_metadata", return_value=(exact, None)
        ) as marketplace, patch("ide_scanner.registry._fetch_openvsx_metadata") as openvsx, patch(
            "ide_scanner.registry._download_to_file", side_effect=download
        ) as fetch:
            path = download_marketplace_vsix("publisher.name", "1.2.3", "linux-x64", temp,
                                             registry_out=observed, exact_registry="vs-marketplace")
            self.assertEqual(path.read_bytes(), bytes([80, 75, 3, 4]) + b"synthetic")
            self.assertEqual(observed["registry"], "vs-marketplace")
            self.assertEqual(observed["target_platform"], "linux-x64")
            self.assertEqual(observed["integrity_metadata_matches_artifact"], "false")
            self.assertNotIn("sha256_verified", observed)
            self.assertEqual(fetch.call_args.args[0], "https://marketplace.visualstudio.com/_apis/public/gallery/publishers/publisher/vsextensions/name/1.2.3/vspackage?targetPlatform=linux-x64")
            marketplace.assert_called_once_with("publisher.name")
            openvsx.assert_not_called()

    def test_exact_openvsx_uses_reported_identity_and_never_marketplace_fallback(self) -> None:
        observed = {}
        raw = {**OPENVSX_EXTENSION}
        def download(url, handle, **kwargs):
            handle.write(bytes([80, 75, 3, 4]) + b"synthetic")
        with tempfile.TemporaryDirectory() as temp, patch(
            "ide_scanner.registry._http_get_text", return_value=json.dumps(raw)
        ), patch("ide_scanner.registry._fetch_marketplace_metadata") as marketplace, patch(
            "ide_scanner.registry._download_to_file", side_effect=download
        ) as fetch:
            path = download_marketplace_vsix("tintinweb.vscode-vyper", "0.1.0", destination_dir=temp,
                                             registry_out=observed, exact_registry="openvsx")
            self.assertEqual(path.read_bytes(), bytes([80, 75, 3, 4]) + b"synthetic")
            self.assertEqual(observed["registry"], "openvsx")
            self.assertEqual(observed["integrity_metadata_matches_artifact"], "false")
            self.assertNotIn("sha256_verified", observed)
            self.assertEqual(fetch.call_args.args[0], raw["files"]["download"])
            marketplace.assert_not_called()

    def test_exact_registry_invalid_identity_and_failure_do_not_fallback(self) -> None:
        good = {"found": True, "publisher": "publisher", "extension_name": "name",
                "version": "1.2.3", "registry": "vs-marketplace"}
        for metadata in ({**good, "version": "1.2.4"}, {**good, "publisher": "other"},
                         {**good, "registry": "openvsx"}, {"found": False}):
            with self.subTest(metadata=metadata), patch(
                "ide_scanner.registry._fetch_marketplace_metadata", return_value=(metadata, None)
            ), patch("ide_scanner.registry._fetch_openvsx_metadata") as fallback, patch(
                "ide_scanner.registry._download_to_file"
            ) as fetch:
                with self.assertRaises(MarketplaceDownloadError):
                    download_marketplace_vsix("publisher.name", "1.2.3", exact_registry="vs-marketplace")
                fallback.assert_not_called()
                fetch.assert_not_called()
        with tempfile.TemporaryDirectory() as temp, patch(
            "ide_scanner.registry._fetch_marketplace_metadata", return_value=(good, None)
        ), patch("ide_scanner.registry._fetch_openvsx_metadata") as fallback, patch(
            "ide_scanner.registry._download_to_file", side_effect=MarketplaceDownloadError("fixture failure")
        ) as fetch:
            with self.assertRaises(MarketplaceDownloadError):
                download_marketplace_vsix("publisher.name", "1.2.3", destination_dir=temp, exact_registry="vs-marketplace")
            fallback.assert_not_called()
            fetch.assert_called_once()
            self.assertEqual(list(Path(temp).iterdir()), [])

    def test_exact_openvsx_rejects_missing_identity_and_wrong_origin(self) -> None:
        for raw in ({**OPENVSX_EXTENSION, "namespace": ""}, {**OPENVSX_EXTENSION, "version": "0.1.1"},
                    {**OPENVSX_EXTENSION, "files": {"download": "https://open-vsx.org.evil.example/file"}},
                    {**OPENVSX_EXTENSION, "files": {"download": "https://other.example/open-vsx.org/file"}}):
            with self.subTest(raw=raw), patch("ide_scanner.registry._http_get_text", return_value=json.dumps(raw)), patch(
                "ide_scanner.registry._fetch_marketplace_metadata"
            ) as fallback, patch("ide_scanner.registry._download_to_file") as fetch:
                with self.assertRaises(MarketplaceDownloadError):
                    download_marketplace_vsix("tintinweb.vscode-vyper", "0.1.0", exact_registry="openvsx")
                fallback.assert_not_called()
                fetch.assert_not_called()
        for registry, version, platform in (("marketplace", "1.2.3", None), ("openvsx", None, None),
                                            ("openvsx", "1.2.3", "linux-x64")):
            with self.subTest(registry=registry), patch("ide_scanner.registry._fetch_marketplace_metadata") as marketplace, patch(
                "ide_scanner.registry._fetch_openvsx_metadata"
            ) as openvsx:
                with self.assertRaises(MarketplaceDownloadError):
                    download_marketplace_vsix("publisher.name", version, platform, exact_registry=registry)
                marketplace.assert_not_called()
                openvsx.assert_not_called()

    def test_exact_registry_rejects_noncanonical_id_or_stale_observation(self) -> None:
        for extension_id, platform, observation in (
            ("Publisher.name", "linux-x64", {}),
            ("publisher.name\n", "linux-x64", {}),
            ("publisher.name", " Linux-x64 ", {}),
            ("publisher.name", "", {}),
            ("publisher.name", "linux-x64", {"sha256_verified": "true"}),
        ):
            with self.subTest(extension_id=extension_id, platform=platform), patch(
                "ide_scanner.registry._fetch_marketplace_metadata"
            ) as fetch:
                with self.assertRaises(MarketplaceDownloadError):
                    download_marketplace_vsix(extension_id, "1.2.3", platform,
                                             registry_out=observation, exact_registry="vs-marketplace")
                fetch.assert_not_called()

    def test_marketplace_downloader_rejects_private_or_non_https_urls(self) -> None:
        with self.assertRaisesRegex(MarketplaceDownloadError, "public HTTPS"):
            _download_to_file("http://127.0.0.1/extension.vsix", tempfile.TemporaryFile(), 1024, 5)

    def test_marketplace_downloader_uses_redirect_handler_for_public_destination_checks(self) -> None:
        with patch("ide_scanner.registry._require_public_download_url"), patch("ide_scanner.registry._PublicRedirectHandler") as handler:
            handler.return_value = object()
            with patch("ide_scanner.registry.urllib.request.build_opener") as build:
                build.return_value.open.side_effect = OSError("test failure")
                with self.assertRaisesRegex(MarketplaceDownloadError, "download failed"):
                    _download_to_file("https://example.com/extension.vsix", tempfile.TemporaryFile(), 1024, 5)
                build.assert_called_once_with(handler.return_value)

    def test_gzip_unwrapping_runs_in_bounded_worker(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            artifact = Path(temp) / "wrapped.vsix"
            artifact.write_bytes(gzip.compress(b"PK\x03\x04payload"))

            def worker(command, **kwargs):
                output = Path(command[command.index("--output") + 1])
                output.write_bytes(b"PK\x03\x04payload")
                return subprocess.CompletedProcess(
                    command,
                    0,
                    '{"schema_version":"1","status":"complete","gzip":{"expanded_bytes":11}}',
                    "",
                )

            with patch("ide_scanner.registry.run_bounded_process", side_effect=worker) as bounded:
                _degzip_if_needed(artifact)

        self.assertEqual(bounded.call_args.kwargs["timeout"], 180)
        self.assertEqual(bounded.call_args.kwargs["memory_limit_mb"], 512)
        self.assertEqual(bounded.call_args.kwargs["file_size_limit_mb"], 2048)
        self.assertIn("unwrap-gzip", bounded.call_args.args[0])

    def test_gzip_worker_failure_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            artifact = Path(temp) / "wrapped.vsix"
            original = gzip.compress(b"PK\x03\x04payload")
            artifact.write_bytes(original)
            failed = subprocess.CompletedProcess(
                [], 1, '{"schema_version":"1","status":"failed","error":"ratio exceeded"}', ""
            )
            with patch("ide_scanner.registry.run_bounded_process", return_value=failed):
                with self.assertRaisesRegex(MarketplaceDownloadError, "ratio exceeded"):
                    _degzip_if_needed(artifact)
            self.assertEqual(artifact.read_bytes(), original)

    def test_marketplace_domain_verified_publisher_is_preserved(self) -> None:
        metadata = _normalize_marketplace_extension("dbaeumer.vscode-eslint", {
            "displayName": "ESLint",
            "extensionName": "vscode-eslint",
            "publisher": {
                "publisherName": "dbaeumer",
                "displayName": "Microsoft",
                "flags": "verified",
                "isDomainVerified": True,
            },
            "versions": [{"version": "3.0.33"}],
            "statistics": [],
        })

        self.assertTrue(metadata["publisher_verified"])

    def test_marketplace_integrity_assets_are_preserved(self) -> None:
        digest = "a" * 64
        metadata = _normalize_marketplace_extension("publisher.extension", {
            "extensionName": "extension",
            "publisher": {"publisherName": "publisher"},
            "versions": [{
                "version": "1.2.3",
                "files": [{
                    "assetType": "Microsoft.VisualStudio.Services.VSIXPackage",
                    "source": "https://cdn.example/package",
                }, {
                    "assetType": "Microsoft.VisualStudio.Services.VsixSignature",
                    "source": "https://cdn.example/signature",
                }],
                "properties": [{
                    "key": "Microsoft.VisualStudio.Services.VsixSha256",
                    "value": digest.upper(),
                }],
            }],
            "statistics": [],
        })

        self.assertEqual(metadata["vsix_sha256"], digest)
        self.assertEqual(metadata["download_url"], "https://cdn.example/package")
        self.assertTrue(metadata["signature_asset_declared"])
        self.assertEqual(metadata["signature_asset_url"], "https://cdn.example/signature")

    @patch("ide_scanner.registry._http_get_text", return_value=json.dumps(OPENVSX_EXTENSION))
    def test_openvsx_metadata_provides_exact_download(self, _get) -> None:
        metadata, error = _fetch_openvsx_metadata("tintinweb.vscode-vyper")

        self.assertIsNone(error)
        self.assertTrue(metadata["found"])
        self.assertEqual(metadata["registry"], "openvsx")
        self.assertEqual(metadata["version"], "0.1.0")
        self.assertEqual(metadata["download_url"], "https://open-vsx.org/vscode-vyper.vsix")

    @patch("ide_scanner.registry._http_get_text")
    @patch("ide_scanner.registry._http_post_json", return_value={"results": [{"extensions": []}]})
    def test_search_includes_openvsx_only_extension(self, _post, get) -> None:
        get.return_value = json.dumps({"extensions": [OPENVSX_EXTENSION]})

        results = search_marketplace_extensions("vyper")

        self.assertEqual(results[0]["extension_id"], "tintinweb.vscode-vyper")
        self.assertEqual(results[0]["registry"], "openvsx")

    @patch("ide_scanner.registry._fetch_openvsx_metadata")
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_download_falls_back_to_openvsx_artifact(self, marketplace, openvsx) -> None:
        marketplace.return_value = ({
            "found": True, "publisher": "tintinweb", "extension_name": "vscode-vyper",
            "version": "0.1.0", "registry": "vs-marketplace", "vsix_sha256": "0" * 64,
            "signature_asset_declared": True,
        }, None)
        openvsx.return_value = ({"found": True, "download_url": "https://open-vsx.org/vscode-vyper.vsix", "registry": "openvsx"}, None)

        def download(url, handle, **_):
            if "marketplace.visualstudio.com" in url:
                raise MarketplaceDownloadError("VS Marketplace package endpoint failed")
            handle.write(b"PK\x03\x04openvsx")

        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file", side_effect=download):
            source = {}
            result = download_marketplace_vsix("tintinweb.vscode-vyper", destination_dir=Path(temp), registry_out=source)

            self.assertTrue(result.read_bytes().startswith(b"PK"))
            self.assertEqual(source["registry"], "openvsx")

    @patch("ide_scanner.registry._fetch_openvsx_metadata")
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_pinned_marketplace_download_never_falls_back_to_different_openvsx_version(self, marketplace, openvsx) -> None:
        marketplace.return_value = ({"found": True, "publisher": "dbaeumer", "extension_name": "vscode-eslint", "version": "3.0.34", "registry": "vs-marketplace"}, None)
        openvsx.return_value = ({"found": True, "version": "3.0.34", "download_url": "https://open-vsx.org/latest.vsix", "registry": "openvsx"}, None)

        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file", side_effect=MarketplaceDownloadError("marketplace unavailable")) as download:
            with self.assertRaises(MarketplaceDownloadError):
                download_marketplace_vsix("dbaeumer.vscode-eslint", version="3.0.33", destination_dir=Path(temp))

        self.assertEqual(download.call_count, 1)
        self.assertNotIn("open-vsx.org", str(download.call_args.args[0]))

    @patch("ide_scanner.registry._fetch_openvsx_metadata")
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_target_platform_qualifies_marketplace_artifact_url(self, marketplace, openvsx) -> None:
        marketplace.return_value = ({"found": True, "publisher": "ms-python", "extension_name": "python", "version": "1.0.0", "registry": "vs-marketplace"}, None)
        openvsx.return_value = ({"found": False}, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download:
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04platform")
            source = {}
            download_marketplace_vsix(
                "ms-python.python",
                version="1.0.0",
                target_platform="darwin-x64",
                destination_dir=Path(temp),
                registry_out=source,
            )

        self.assertTrue(download.call_args.args[0].endswith("/vspackage?targetPlatform=darwin-x64"))
        self.assertEqual(download.call_count, 1)
        self.assertEqual(source, {
            "extension_id": "ms-python.python",
            "version": "1.0.0",
            "registry": "vs-marketplace",
            "target_platform": "darwin-x64",
            "download_url": download.call_args.args[0],
            "signature_asset_declared": "false",
            "signature_asset_url": "",
            "integrity_metadata_matches_artifact": "false",
        })

    @patch("ide_scanner.registry._fetch_openvsx_metadata", return_value=({"found": False}, None))
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_download_verifies_registry_sha256(self, marketplace, _openvsx) -> None:
        payload = b"PK\x03\x04signed-package"
        digest = hashlib.sha256(payload).hexdigest()
        marketplace.return_value = ({
            "found": True,
            "publisher": "publisher",
            "extension_name": "extension",
            "version": "1.2.3",
            "registry": "vs-marketplace",
            "vsix_sha256": digest,
            "download_url": "https://cdn.example/package",
            "signature_asset_declared": True,
            "signature_asset_url": "https://cdn.example/signature",
        }, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download:
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(payload)
            source = {}
            result = download_marketplace_vsix("publisher.extension", destination_dir=Path(temp), registry_out=source)
            downloaded = result.read_bytes()

        self.assertEqual(downloaded, payload)
        self.assertEqual(download.call_args.args[0], "https://cdn.example/package")
        self.assertEqual(source["expected_sha256"], digest)
        self.assertEqual(source["sha256_verified"], "true")
        self.assertEqual(source["signature_asset_declared"], "true")
        self.assertEqual(source["integrity_metadata_matches_artifact"], "true")

    @patch("ide_scanner.registry._fetch_openvsx_metadata", return_value=({"found": False}, None))
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_download_records_registry_sha256_mismatch_when_explicitly_allowed(self, marketplace, _openvsx) -> None:
        marketplace.return_value = ({
            "found": True,
            "publisher": "publisher",
            "extension_name": "extension",
            "version": "1.2.3",
            "registry": "vs-marketplace",
            "vsix_sha256": "0" * 64,
        }, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download, patch.dict(
            "os.environ", {"IDE_SCANNER_ALLOW_REGISTRY_SHA_MISMATCH": "1"}, clear=False
        ):
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04tampered")
            source = {}
            result = download_marketplace_vsix("publisher.extension", destination_dir=Path(temp), registry_out=source)

            self.assertTrue(result.exists())
            self.assertEqual(source["sha256_verified"], "false")
            self.assertEqual(source["integrity_mismatch"], "true")
            self.assertEqual(source["actual_sha256"], hashlib.sha256(b"PK\x03\x04tampered").hexdigest())

    @patch("ide_scanner.registry._fetch_openvsx_metadata", return_value=({"found": False}, None))
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_download_still_rejects_registry_sha256_mismatch_by_default(self, marketplace, _openvsx) -> None:
        marketplace.return_value = ({
            "found": True,
            "publisher": "publisher",
            "extension_name": "extension",
            "version": "1.2.3",
            "registry": "vs-marketplace",
            "vsix_sha256": "0" * 64,
        }, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download, patch.dict(
            "os.environ", {"IDE_SCANNER_ALLOW_REGISTRY_SHA_MISMATCH": ""}, clear=False
        ):
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04tampered")
            with self.assertRaisesRegex(MarketplaceDownloadError, "SHA-256 check"):
                download_marketplace_vsix("publisher.extension", destination_dir=Path(temp))

            self.assertEqual(list(Path(temp).glob("*.vsix")), [])

    @patch("ide_scanner.registry._fetch_openvsx_metadata", return_value=({"found": False}, None))
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_pinned_older_version_does_not_use_latest_version_digest(self, marketplace, _openvsx) -> None:
        marketplace.return_value = ({
            "found": True,
            "publisher": "publisher",
            "extension_name": "extension",
            "version": "2.0.0",
            "registry": "vs-marketplace",
            "download_url": "https://publisher.gallery.vsassets.io/latest/2.0.0/package.vsix",
            "vsix_sha256": "0" * 64,
            "signature_asset_declared": True,
        }, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download:
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04older")
            source = {}
            result = download_marketplace_vsix(
                "publisher.extension", version="1.0.0", destination_dir=Path(temp), registry_out=source
            )
            self.assertTrue(result.exists())

        self.assertEqual(source["integrity_metadata_matches_artifact"], "false")
        self.assertIn("/extension/1.0.0/vspackage", download.call_args.args[0])
        self.assertNotIn("2.0.0", download.call_args.args[0])
        self.assertNotIn("expected_sha256", source)
        self.assertEqual(source["signature_asset_declared"], "false")

    @patch("ide_scanner.registry._http_get_text")
    def test_openvsx_metadata_requests_the_exact_version(self, get_text) -> None:
        get_text.return_value = json.dumps(OPENVSX_EXTENSION)
        metadata, error = _fetch_openvsx_metadata("tintinweb.vscode-vyper", "0.1.0")
        self.assertIsNone(error)
        self.assertEqual(metadata["version"], "0.1.0")
        self.assertEqual(get_text.call_args.args[0], "https://open-vsx.org/api/tintinweb/vscode-vyper/0.1.0")

    @patch("ide_scanner.registry._fetch_openvsx_metadata")
    @patch("ide_scanner.registry._fetch_marketplace_metadata", return_value=({"found": False}, None))
    def test_openvsx_only_pinned_download_rejects_wrong_version(self, _marketplace, openvsx) -> None:
        openvsx.return_value = ({"found": True, "version": "2.0.0", "registry": "openvsx", "download_url": "https://open-vsx.org/latest.vsix"}, None)
        with patch("ide_scanner.registry._download_to_file") as download:
            with self.assertRaisesRegex(MarketplaceDownloadError, "requested release"):
                download_marketplace_vsix("publisher.extension", version="1.0.0")
        openvsx.assert_called_once_with("publisher.extension", "1.0.0")
        download.assert_not_called()

    @patch("ide_scanner.registry._fetch_openvsx_metadata", return_value=({"found": False}, None))
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_matching_version_keeps_the_gallery_selected_variant(self, marketplace, _openvsx) -> None:
        asset = "https://publisher.gallery.vsassets.io/version/1.0.0/package.vsix"
        marketplace.return_value = ({"found": True, "version": "1.0.0", "registry": "vs-marketplace", "download_url": asset}, None)
        with tempfile.TemporaryDirectory() as temp, patch("ide_scanner.registry._download_to_file") as download:
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04selected")
            download_marketplace_vsix("publisher.extension", version="1.0.0", destination_dir=Path(temp))
        self.assertEqual(download.call_args.args[0], asset)

    def test_target_platform_rejects_untrusted_url_input(self) -> None:
        with self.assertRaisesRegex(MarketplaceDownloadError, "target platform"):
            download_marketplace_vsix("ms-python.python", target_platform="darwin-x64&redirect=1")

    @patch("ide_scanner.registry._fetch_openvsx_metadata")
    @patch("ide_scanner.registry._fetch_marketplace_metadata")
    def test_cloud_worker_can_raise_bounded_download_limit(self, marketplace, openvsx) -> None:
        marketplace.return_value = ({"found": True, "publisher": "publisher", "extension_name": "large", "version": "1.0.0", "registry": "vs-marketplace"}, None)
        openvsx.return_value = ({"found": False}, None)
        environment = {"IDE_SCANNER_MAX_VSIX_BYTES": "268435456", "IDE_SCANNER_VSIX_DOWNLOAD_TIMEOUT": "180"}
        with tempfile.TemporaryDirectory() as temp, patch.dict("os.environ", environment, clear=False), patch("ide_scanner.registry._download_to_file") as download:
            download.side_effect = lambda _url, handle, **_kwargs: handle.write(b"PK\x03\x04large")
            download_marketplace_vsix("publisher.large", destination_dir=Path(temp))

        self.assertEqual(download.call_args.kwargs["max_bytes"], 268435456)
        self.assertEqual(download.call_args.kwargs["timeout"], 180)
