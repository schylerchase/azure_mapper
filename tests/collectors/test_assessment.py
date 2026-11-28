import importlib.util
import pathlib
import unittest

root = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("collector", root / "collect-assessment.py")
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


class CoverageTest(unittest.TestCase):
    def test_partial_page_retains_policy_state(self):
        endpoint = "https://management.azure.com"
        def request(method, url, body):
            if url.endswith("page=2"):
                raise RuntimeError("403 Forbidden")
            return {"value": [{"resourceId": "/subscriptions/test"}], "@odata.nextLink": endpoint + "/states?page=2"}
        result = collector.read_pages(request, endpoint, "/subscriptions/test", "policy", "/states", "POST")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(len(result["records"]), 1)

    def test_foreign_next_link_is_not_requested(self):
        calls = []
        def request(method, url, body):
            calls.append(url)
            return {"value": [], "nextLink": "https://unrelated.invalid/next"}
        result = collector.read_pages(request, "https://management.azure.com", "/subscriptions/test", "defender", "/states")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(len(calls), 1)
