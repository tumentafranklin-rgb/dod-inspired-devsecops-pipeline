import unittest

from app import route


class RouteTests(unittest.TestCase):
    def test_health(self):
        self.assertEqual(route("/healthz", "test-build"), (200, {"status": "ok"}))

    def test_version(self):
        self.assertEqual(
            route("/version", "test-build"),
            (200, {"version": "test-build"}),
        )

    def test_unknown_route(self):
        self.assertEqual(route("/missing", "test-build"), (404, {"error": "not found"}))
