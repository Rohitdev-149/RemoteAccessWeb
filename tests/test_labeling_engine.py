import json
import tempfile
import unittest
from pathlib import Path

from mitmproxy import connection
from mitmproxy.http import HTTPFlow, Request, Response
from mitmproxy.io import FlowWriter

from feature_extractor import extract_features
from labeling_engine import analyze_session, detect_outcome


def make_flow(url, body, status_code=200, method="GET", headers=None, response_headers=None):
    client = connection.Client(peername=("127.0.0.1", 50000), sockname=("127.0.0.1", 8080))
    server = connection.Server(address=("example.test", 443))
    flow = HTTPFlow(client, server)
    flow.request = Request.make(method, url, headers=headers or {"Host": "example.test"})
    flow.response = Response.make(
        status_code,
        body,
        headers=response_headers or {"Content-Type": "text/html; charset=utf-8"},
    )
    return flow


class LabelingEngineTests(unittest.TestCase):
    def test_detect_outcome_rules(self):
        cases = [
            (
                "http://dvwa.local/vulnerabilities/sqli/?id=1%27",
                "You have an error in your SQL syntax near '' at line 1",
                500,
                "sql_injection_success",
            ),
            (
                "http://dvwa.local/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E",
                "<html><body><script>alert(1)</script></body></html>",
                200,
                "xss_success",
            ),
            (
                "http://dvwa.local/vulnerabilities/exec/?ip=127.0.0.1;id",
                "uid=0(root) gid=0(root) groups=0(root)",
                200,
                "command_injection_success",
            ),
            (
                "http://dvwa.local/file=../../../../etc/passwd",
                "root:x:0:0:root:/root:/bin/bash",
                200,
                "path_traversal_success",
            ),
            (
                "http://dvwa.local/firewall/blockme",
                "Forbidden",
                403,
                "blocked",
            ),
            (
                "https://download.local/payload.exe",
                "MZ fake executable body",
                200,
                "suspicious_file_download",
            ),
            (
                "https://example.com",
                "Welcome to Example Domain",
                200,
                "benign",
            ),
            (
                "https://cdn.example.com/assets/app.js",
                "console.log('normal page asset');",
                200,
                "benign",
            ),
        ]

        for url, body, status_code, expected in cases:
            label, confidence, evidence = detect_outcome(url, body, status_code)
            self.assertEqual(label, expected)
            self.assertGreater(confidence, 0.0)
            self.assertTrue(evidence)

    def test_extract_features_returns_120_features(self):
        features = extract_features("http://dvwa.local/vulnerabilities/sqli/?id=1%27")
        self.assertEqual(len(features), 120)

    def test_analyze_session_reads_real_mitm_flow_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            session_id = "step5test"
            session_dir = Path(tmpdir) / f"session_{session_id}"
            flows_dir = session_dir / "flows"
            labels_dir = session_dir / "labels"
            flows_dir.mkdir(parents=True, exist_ok=True)
            labels_dir.mkdir(parents=True, exist_ok=True)

            flow_path = flows_dir / "session.mitm"
            flows = [
                make_flow(
                    "http://dvwa.local/vulnerabilities/sqli/?id=1%27",
                    "You have an error in your SQL syntax near '' at line 1",
                    500,
                ),
                make_flow(
                    "http://dvwa.local/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(1)%3C/script%3E",
                    "<html><body><script>alert(1)</script></body></html>",
                    200,
                ),
                make_flow(
                    "http://dvwa.local/vulnerabilities/exec/?ip=127.0.0.1;id",
                    "uid=0(root) gid=0(root) groups=0(root)",
                    200,
                ),
                make_flow(
                    "http://dvwa.local/file=../../../../etc/passwd",
                    "root:x:0:0:root:/root:/bin/bash",
                    200,
                ),
                make_flow(
                    "http://dvwa.local/firewall/blockme",
                    "Forbidden",
                    403,
                ),
                make_flow(
                    "https://download.local/payload.exe",
                    b"MZ fake executable body",
                    200,
                    response_headers={"Content-Type": "application/x-msdownload"},
                ),
                make_flow(
                    "https://example.com",
                    "Welcome to Example Domain",
                    200,
                ),
            ]

            with flow_path.open("wb") as handle:
                writer = FlowWriter(handle)
                for flow in flows:
                    writer.add(flow)

            result = analyze_session(
                session_id=session_id,
                session_dir=str(session_dir),
                original_url="http://dvwa.local",
            )

            self.assertEqual(result["labeled_count"], 7)
            output_path = Path(result["output_file"])
            self.assertTrue(output_path.exists())
            self.assertTrue(Path(result["report_file"]).exists())
            self.assertTrue(Path(result["summary_file"]).exists())

            records = [
                json.loads(line)
                for line in output_path.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]

            labels = [record["gold_label"] for record in records]
            self.assertEqual(
                labels,
                [
                    "sql_injection_success",
                    "xss_success",
                    "command_injection_success",
                    "path_traversal_success",
                    "blocked",
                    "suspicious_file_download",
                    "benign",
                ],
            )
            for record in records:
                self.assertEqual(len(record["features"]), 120)
                self.assertIn("severity", record)
                self.assertIn("human_summary", record)


if __name__ == "__main__":
    unittest.main()
