from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).parents[1]


@unittest.skipUnless(shutil.which("node"), "Node runtime required for opt-in prepared contract")
class PreparedReportContractTests(unittest.TestCase):
    def test_cross_repo_compaction_vectors(self) -> None:
        # Exactly the same fixture and raw hashes asserted by the web receiver.
        result = subprocess.run(
            ["node", "--input-type=module", "-e", """
                import { preparedContractFixture } from './scripts/prepared-report-fixture-v1.mjs';
                import { prepareReportObjects } from './scripts/prepared-report-protocol-v1.mjs';
                const bundle = preparedContractFixture();
                const pub = prepareReportObjects(bundle, 'public_intelligence');
                const priv = prepareReportObjects(bundle, 'user_request');
                console.log(JSON.stringify({ public: pub.report, private: priv.report, previews: pub.previews }));
            """],
            cwd=ROOT, check=True, capture_output=True, timeout=60,
        )
        value = json.loads(result.stdout)
        self.assertEqual(value["public"]["raw_bytes"], 246345)
        self.assertEqual(value["public"]["raw_sha256"], "2b6817b11643f3810d588f3898945f1733abf17fa9d0d862685c899ce82b4577")
        self.assertEqual(value["private"]["raw_bytes"], 246410)
        self.assertEqual(value["private"]["raw_sha256"], "dc8a39df584ece2534c2873841b68e51ab675b7e002609fb3dd685e01da10a8b")
        self.assertEqual([(p["path"], p["raw_bytes"], p["raw_sha256"]) for p in value["previews"]], [
            ("src/a.js", 27, "db3c84574fc0c1bece7c0df9b8e56c9d5aa0fe9a135fc361b923a60fcb861faa"),
            ("src/b.js", 8199, "eef7f3b40fc5fed2ea159ad6768bc04bbe28a434a8e2b4e91b77a5f9b63465c1"),
            ("src/c.js", 11, "3fc83e090caeaed4d6513616095c557d1977f7a6a94e3a360a6c3e1313024039"),
            ("src/d.js", 11, "fa1073432a97ba853339aaf2ea22bbcbd45d2677c11db007f06c6c11e0673eea"),
        ])

if __name__ == "__main__":
    unittest.main()
