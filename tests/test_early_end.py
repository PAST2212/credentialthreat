"""A scan that ends early reports what it has found so far."""

import contextlib
import io
import multiprocessing as mp
from multiprocessing.pool import ThreadPool
import os
from pathlib import Path
import runpy
import signal
import threading
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from credentialthreat.core import findings
from credentialthreat.core.discovery import QueryResult
from credentialthreat.core.credentialsearch import ScanerCredentials
from credentialthreat.core.fetch import Page
from credentialthreat.core.interrupt_handler import create_pool
from credentialthreat.core.internallinksearch import ScanerInternalLinks
from credentialthreat.core.networksearch import ScanerNetworkResources, ScrapNetworkUrls
from http_doubles import response, session_returning


ROOT = Path(__file__).resolve().parents[1]
CLI = runpy.run_path(str(ROOT / "credentialthreat.py"))
HOST = "www.example.com"
SITE = f"https://{HOST}"


def finding(label, origin=SITE):
    return origin, origin, [(label, "[REDACTED]")]


STARTED = "CREDENTIALTHREAT_TEST_STARTED_FILE"
VALUE = "PRIVATEFIXTUREONLY"
PAGE = Page(f"{SITE}/private/{VALUE}", 200, f'client_secret = "{VALUE}";', "text/html")


def find_and_hold(_):
    """A chunk that found something in a page and is still at work."""
    ScanerNetworkResources().page_candidates(PAGE)
    Path(os.environ[STARTED]).touch()
    time.sleep(60)


def find_and_die(_):
    ScanerNetworkResources().page_candidates(PAGE)
    os._exit(137)


def find_and_return(_):
    return [f"{SITE}/a"], [], set(), ScanerNetworkResources().page_candidates(PAGE), {}


def failing(*_):
    raise RuntimeError("PRIVATEFIXTUREONLY")


class EarlyEndTests(unittest.TestCase):
    def run_scan(self, **stages):
        """Exit code, the findings written (None when no report was written) and the log of a scan with stub stages."""
        main = CLI["main"]
        written = Mock()
        with contextlib.ExitStack() as stack:
            for signum in (signal.SIGINT, signal.SIGTERM):
                stack.callback(signal.signal, signum, signal.getsignal(signum))
            reports = Mock()
            reports.return_value.get_domains.return_value = ["example.com"]
            reports.write_csv_result_file = written
            stack.enter_context(patch.dict(main.__globals__, {
                "time": Mock(perf_counter=time.perf_counter, sleep=lambda seconds: None),
                "parse_arguments": lambda: Mock(limit=100, command=None),
                "ManageFiles": reports, "create_pool": ThreadPool,
                "scan_subdomain_report": lambda domains: [QueryResult("crt.sh", "example.com", 0)],
                "process_chunks_for_internallinks":
                    lambda _: ([f"{SITE}/a"], [], set(), [finding("api_key")], {}),
                "process_chunks_for_networksearch":
                    lambda _: ([ScrapNetworkUrls(f"{SITE}/a", f"{SITE}/a.js")], set(), [finding("db_password")], {}),
                "process_chunks_for_credentialsearch": lambda _: ([finding("auth_token")], {}, []),
                **stages,
            }))
            stack.enter_context(patch.object(CLI["utils"], "get_workers", return_value=1))
            stack.enter_context(patch.object(CLI["utils"], "configure_platform_settings"))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertLogs(level="INFO") as logs:
                code = main()
        rows = [found for call in written.call_args_list for found in call.kwargs["iterables"]]
        return code, rows if written.call_args_list else None, "\n".join(logs.output)

    @staticmethod
    def pool_for(stage):
        """Real processes for the stage under test; the stub stages before it are no module-level functions."""
        stages = iter(("process_chunks_for_internallinks", "process_chunks_for_networksearch"))
        return lambda processes: (create_pool if next(stages) == stage else ThreadPool)(processes)

    def labels(self, rows):
        return sorted(label for _, _, matches in rows for label, _ in matches)

    def test_a_complete_scan_reports_every_stage_once(self):
        code, rows, log = self.run_scan()
        self.assertEqual((code, self.labels(rows)), (0, ["api_key", "auth_token", "db_password"]))
        self.assertNotIn("ended early", log)

    def test_a_failed_stage_keeps_the_findings_of_the_stages_before_it(self):
        for stage, expected in (("process_chunks_for_networksearch", ["api_key"]),
                                ("process_chunks_for_credentialsearch", ["api_key", "db_password"])):
            with self.subTest(stage=stage):
                code, rows, log = self.run_scan(**{stage: failing})
                self.assertEqual(code, 1)
                self.assertEqual(self.labels(rows or []), expected)
                self.assertIn("ended early", log)
                self.assertNotIn("PRIVATEFIXTUREONLY", log)

    def test_a_signal_or_an_error_between_two_stages_keeps_the_findings(self):
        def interrupt(*_, **__):
            signal.raise_signal(signal.SIGINT)

        for cause in (interrupt, failing):
            prioritizer = Mock()
            prioritizer.return_value.prioritize_urls.side_effect = lambda urls, limit, scope=(): (
                urls if urls and isinstance(urls[0], str) else cause())
            with self.subTest(cause=cause.__name__):
                code, rows, log = self.run_scan(UrlPrioritizer=prioritizer)
                self.assertEqual(code, 1)
                self.assertEqual(self.labels(rows or []), ["api_key", "db_password"])
                self.assertIn("ended early", log)
                self.assertNotIn("PRIVATEFIXTUREONLY", log)

    def test_a_cancelled_scan_keeps_the_findings_of_chunks_in_progress(self):
        # A stage hands each worker one chunk, so before the end of the stage no chunk has returned its findings.
        for stage, expected in (("process_chunks_for_internallinks", ["client_secret"]),
                                ("process_chunks_for_networksearch", ["api_key", "client_secret"])):
            with self.subTest(stage=stage), TemporaryDirectory() as folder:
                started = Path(folder) / "started"

                def interrupt():
                    deadline = time.monotonic() + 30
                    while not started.exists() and time.monotonic() < deadline:
                        time.sleep(0.01)
                    signal.raise_signal(signal.SIGINT)

                sender = threading.Thread(target=interrupt)
                with patch.dict(os.environ, {STARTED: str(started)}):
                    sender.start()
                    began = time.monotonic()
                    code, rows, log = self.run_scan(**{stage: find_and_hold}, create_pool=self.pool_for(stage))
                sender.join(5)
                self.assertTrue(started.exists())
                self.assertLess(time.monotonic() - began, 30, "The scan waited for the chunk")
                self.assertEqual(code, 1)
                self.assertEqual(self.labels(rows or []), expected)
                self.assertNotIn(VALUE, log + repr(rows))

    def test_a_killed_worker_keeps_its_findings(self):
        code, rows, log = self.run_scan(process_chunks_for_internallinks=find_and_die, create_pool=create_pool)
        self.assertEqual((code, self.labels(rows or [])), (1, ["client_secret"]))
        self.assertNotIn(VALUE, log + repr(rows))

    def test_a_finding_that_a_chunk_returned_is_not_reported_again(self):
        code, rows, _ = self.run_scan(process_chunks_for_internallinks=find_and_return,
                                      process_chunks_for_networksearch=failing)
        self.assertEqual((code, self.labels(rows or [])), (1, ["client_secret"]))
        code, rows, _ = self.run_scan(process_chunks_for_internallinks=find_and_return)
        self.assertEqual((code, self.labels(rows)), (0, ["auth_token", "client_secret", "db_password"]))

    def test_a_scan_that_found_nothing_writes_no_rows(self):
        code, rows, log = self.run_scan(process_chunks_for_internallinks=failing)
        self.assertEqual((code, rows), (1, None))

    def test_a_second_signal_does_not_cut_the_early_report_short(self):
        rows = []

        def write(iterables):
            for row in iterables:
                signal.raise_signal(signal.SIGINT)
                rows.append(row)

        reports = Mock(write_csv_result_file=write)
        reports.return_value.get_domains.return_value = ["example.com"]
        many = [finding("api_key", f"https://h{number}.example.com") for number in range(5)]

        def interrupt(*_, **__):
            signal.raise_signal(signal.SIGTERM)

        prioritizer = Mock()
        prioritizer.return_value.prioritize_urls.side_effect = interrupt
        code, _, _ = self.run_scan(ManageFiles=reports, UrlPrioritizer=prioritizer,
                                   process_chunks_for_internallinks=lambda _: ([f"{SITE}/a"], [], set(), many, {}))
        self.assertEqual((code, rows), (1, many))

    def test_a_signal_does_not_cut_the_final_report_short(self):
        rows = []

        def write(iterables):
            for row in iterables:
                if not rows:
                    signal.raise_signal(signal.SIGINT)
                rows.append(row)

        reports = Mock(write_csv_result_file=write)
        reports.return_value.get_domains.return_value = ["example.com"]
        self.run_scan(ManageFiles=reports)
        self.assertEqual(self.labels(rows), ["api_key", "auth_token", "db_password"])


class SavedFindingTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_stage_saves_its_findings_at_once_and_redacted(self):
        body = f'api_key = "{VALUE}";'
        page = SITE + f"/private/{VALUE}"
        stages = {
            "links": lambda session: ScanerInternalLinks(scope=["example.com"])._fetch_internal_links(HOST, None, {}, session),
            "pages": lambda session: ScanerNetworkResources(scope=["example.com"])._fetch_network_sources(page, ["example.com"], None, {}, session),
            "resources": lambda session: ScanerCredentials(scope=["example.com"])._get_request((SITE, page), {}, session),
        }
        for name, stage in stages.items():
            with self.subTest(stage=name), findings.kept() as folder:
                await stage(session_returning(response(200, body)))
                self.assertEqual(findings.saved(), [finding("api_key")])
                for file in folder.iterdir():
                    self.assertNotIn(VALUE, file.read_text(encoding="utf-8"))

    def test_the_folder_is_gone_after_the_scan(self):
        with findings.kept() as folder:
            findings.save(finding("api_key"))
            self.assertEqual(len(list(folder.iterdir())), 1)
        self.assertFalse(folder.exists())
        findings.save(finding("api_key"))  # outside a scan: no folder, no error
        self.assertEqual(findings.saved(), [])

    def test_a_line_that_was_cut_off_is_skipped(self):
        with findings.kept() as folder:
            findings.save(finding("api_key"))
            file, = folder.iterdir()
            with file.open("a", encoding="utf-8") as stream:
                stream.write('["https://www.exam')
            self.assertEqual(findings.saved(), [finding("api_key")])

    def test_a_finding_that_cannot_be_saved_does_not_stop_the_worker(self):
        with findings.kept(), patch.object(Path, "open", side_effect=OSError(28, VALUE)), self.assertLogs(level="ERROR") as logs:
            findings.save(finding("api_key"))
        self.assertNotIn(VALUE, str(logs.output))
        self.assertIn("OSError", str(logs.output))


if __name__ == "__main__":
    unittest.main()
