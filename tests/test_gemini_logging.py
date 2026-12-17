import unittest
from unittest.mock import Mock, patch

import requests

import vulnscanner


class AskGeminiTests(unittest.TestCase):
    API_KEY = "gemini-sentinel-secret"

    def setUp(self):
        key_patch = patch.object(vulnscanner, "GEMINI_API_KEY", self.API_KEY)
        key_patch.start()
        self.addCleanup(key_patch.stop)

    def test_success_uses_header_and_returns_content(self):
        response = Mock()
        response.json.return_value = {
            "candidates": [
                {"content": {"parts": [{"text": "analysis result"}]}}
            ]
        }

        with patch.object(vulnscanner.HTTP_SESSION, "post", return_value=response) as post:
            result = vulnscanner.ask_gemini("scan summary")

        self.assertEqual(result, "analysis result")
        response.raise_for_status.assert_called_once_with()
        request_kwargs = post.call_args.kwargs
        self.assertEqual(request_kwargs["headers"]["x-goog-api-key"], self.API_KEY)
        self.assertNotIn(self.API_KEY, post.call_args.args[0])
        self.assertNotIn("params", request_kwargs)

    def test_http_error_does_not_log_key(self):
        error_response = requests.Response()
        error_response.status_code = 403
        error_response.url = (
            "https://generativelanguage.googleapis.com/v1beta/models/model:generateContent"
            f"?key={self.API_KEY}"
        )
        response = Mock()
        response.raise_for_status.side_effect = requests.HTTPError(
            f"403 Client Error for url: {error_response.url}",
            response=error_response,
        )

        with patch.object(vulnscanner.HTTP_SESSION, "post", return_value=response) as post:
            with self.assertLogs(level="ERROR") as captured:
                result = vulnscanner.ask_gemini("scan summary")

        self.assertEqual(result, "<b>Gemini API error.</b>")
        logged_output = "\n".join(captured.output)
        self.assertNotIn(self.API_KEY, logged_output)
        self.assertNotIn(error_response.url, logged_output)
        self.assertNotIn("params", post.call_args.kwargs)

    def test_retry_error_does_not_log_key(self):
        retry_error = requests.exceptions.RetryError(
            f"retry exhausted for /generateContent?key={self.API_KEY}"
        )

        with patch.object(
            vulnscanner.HTTP_SESSION,
            "post",
            side_effect=retry_error,
        ) as post:
            with self.assertLogs(level="ERROR") as captured:
                result = vulnscanner.ask_gemini("scan summary")

        self.assertEqual(result, "<b>Gemini API error.</b>")
        logged_output = "\n".join(captured.output)
        self.assertNotIn(self.API_KEY, logged_output)
        self.assertNotIn(str(retry_error), logged_output)
        self.assertNotIn("params", post.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
