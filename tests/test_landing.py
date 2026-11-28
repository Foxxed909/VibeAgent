from __future__ import annotations

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class LandingPageTests(unittest.TestCase):
    def test_clean_urls_are_used_for_scan_links(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn('href="/scan.html"', html)
        self.assertIn('href="/scan"', html)

    def test_scan_page_exposes_both_agent_modes(self):
        html = (ROOT / "scan.html").read_text(encoding="utf-8")
        self.assertIn('data-agent="vibe"', html)
        self.assertIn('data-agent="break"', html)
        self.assertIn('id="openai_api_key"', html)
        self.assertIn('id="google_api_key"', html)
        self.assertIn('type="password" required', html)
        self.assertIn('provider_keys:', html)
        self.assertIn("agent_mode: agentMode", html)
        self.assertIn("execution_backend: executionBackend", html)
        self.assertIn('value="worker-tools"', html)
        self.assertIn('location.href = "/thread?live=1"', html)
        self.assertIn("/api/verify_target", html)
        self.assertNotIn("9954FA", html)

    def test_thread_page_renders_dynamic_agent_identity(self):
        html = (ROOT / "thread.html").read_text(encoding="utf-8")
        self.assertIn("BreakAgent", html)
        self.assertIn("currentAgent", html)
        self.assertNotIn("/thread.html?job=", html)

    def test_landing_does_not_call_removed_waitlist_endpoint(self):
        # /api/waitlist returns 410 Gone; the landing page must not offer a
        # form that can only fail, nor claim an unsaved local success.
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("/api/waitlist", html)
        self.assertNotIn("Saved locally", html)

    def test_landing_copy_matches_current_agent_surface(self):
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        self.assertIn("Two agents. Local or worker-backed tools. One evidence model.", html)
        self.assertIn('href="/app"', html)
        self.assertNotIn("Full VibeHacking tool surface", html)
        self.assertNotIn("<strong>*.vercel.app</strong> allowed", html)
        self.assertIn("Exact Vercel app hostnames allowed", html)


if __name__ == "__main__":
    unittest.main()
