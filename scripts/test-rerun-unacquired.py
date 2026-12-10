#!/usr/bin/env python3
"""Exercise the actual privileged workflow shell block without network or writes."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/rerun-unacquired.yml"
REPO = "example/talon"
RUN = f"repos/{REPO}/actions/runs/42"
MARKER = "The job was not acquired by Runner of type hosted even after multiple attempts"
FIRST = {"run_attempt": 1, "status": "completed", "conclusion": "failure"}

# Exact expected API calls. Unexpected requests fail the test, not the network.
MOCK = r'''#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys

fixture = json.loads(os.environ["FIXTURE"])
args = sys.argv[1:]
run = "repos/example/talon/actions/runs/42"
if args == ["api", run + "/attempts/1/jobs?per_page=100"]:
    print(json.dumps(fixture["jobs"]))
elif args == ["api", run]:
    if fixture.get("run_error"):
        sys.exit(22)
    print(json.dumps(fixture["current"]))
elif len(args) == 5 and args[:2] == ["api", "--paginate"] and args[3:] == ["--jq", ".[].message"]:
    prefix = "repos/example/talon/check-runs/"
    suffix = "/annotations?per_page=100"
    if not args[2].startswith(prefix) or not args[2].endswith(suffix):
        sys.exit(99)
    job = args[2][len(prefix):-len(suffix)]
    if job in fixture.get("annotation_errors", []):
        sys.exit(22)
    print("\n".join(fixture["annotations"].get(job, [])))
elif len(args) == 4 and args[:3] == ["api", "-X", "POST"]:
    with Path(os.environ["POST_LOG"]).open("a") as log:
        log.write(args[3] + "\n")
    if fixture.get("post_error"):
        sys.exit(22)
else:
    print("Unexpected gh invocation:", args, file=sys.stderr)
    sys.exit(99)
'''


def job(job_id, conclusion="cancelled", runner="", steps=None):
    return {"id": job_id, "conclusion": conclusion, "runner_name": runner,
            "steps": [] if steps is None else steps}


def single(job_id):
    return f"repos/{REPO}/actions/jobs/{job_id}/rerun"


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = WORKFLOW.read_text()
        marker = "        run: |\n"
        assert source.count(marker) == 1, "expected exactly one inline recovery script"
        cls.script = textwrap.dedent(source.split(marker, 1)[1])
        subprocess.run(["bash", "-n"], input=cls.script, text=True, check=True)

    def exercise(self, jobs, expected=(), *, annotations=None, current=None,
                 error=False, total=None, annotation_errors=(), run_error=False,
                 post_error=False):
        fixture = {
            "jobs": {"total_count": len(jobs) if total is None else total, "jobs": jobs},
            "annotations": {"1": [MARKER], "2": [MARKER]} if annotations is None else annotations,
            "current": FIRST if current is None else current,
            "annotation_errors": list(annotation_errors),
            "run_error": run_error,
            "post_error": post_error,
        }
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            gh = tmp / "gh"
            gh.write_text(MOCK)
            gh.chmod(0o755)
            log = tmp / "posts"
            summary = tmp / "summary"
            env = dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}",
                       REPO=REPO, RUN_ID="42", FIXTURE=json.dumps(fixture),
                       POST_LOG=str(log), GITHUB_STEP_SUMMARY=str(summary))
            result = subprocess.run(["bash"], input=self.script, text=True,
                                    capture_output=True, env=env, timeout=15)
            self.assertEqual(result.returncode != 0, error, result.stdout + result.stderr)
            posts = log.read_text().splitlines() if log.exists() else []
            self.assertEqual(posts, list(expected), result.stdout + result.stderr)
            return result.stdout

    def test_selective_recovery(self):
        cases = [
            ("single", [job(1), job(3, "success")], [single(1)]),
            ("real failure", [job(1, "failure", "runner", [{"status": "completed"}])], []),
            ("assigned cancellation", [job(1, runner="runner")], []),
            ("started cancellation", [job(1, steps=[{"status": "completed"}])], []),
            ("one mixed failure", [job(1), job(3, "failure", "runner")], [single(1)]),
            ("multiple", [job(1), job(2), job(3, "skipped")], [RUN + "/rerun-failed-jobs"]),
            ("multiple mixed", [job(1), job(2), job(3, "failure", "runner")], []),
            ("all successful", [job(1, "success")], []),
        ]
        for name, jobs, expected in cases:
            with self.subTest(name=name):
                self.exercise(jobs, expected)

    def test_annotation_must_match(self):
        for annotations in ({}, {"1": ["was not acquired by Runner"]},
                            {"1": ["manually cancelled"]}):
            with self.subTest(annotations=annotations):
                self.exercise([job(1)], annotations=annotations)

    def test_changed_run(self):
        for current in ({**FIRST, "run_attempt": 2},
                        {**FIRST, "status": "in_progress", "conclusion": None},
                        {**FIRST, "conclusion": "success"}):
            with self.subTest(current=current):
                output = self.exercise([job(1)], current=current)
                self.assertIn("run changed", output)

    def test_api_errors_and_incomplete_data(self):
        self.exercise([job(1)], annotation_errors=["1"], error=True)
        self.exercise([job(1)], total=101, error=True)
        self.exercise([job(1)], run_error=True, error=True)
        self.exercise([job(1)], current={}, error=True)
        self.exercise([job(1)], [single(1)], post_error=True, error=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
