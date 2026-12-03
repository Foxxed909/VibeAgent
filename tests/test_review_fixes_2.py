"""Regressions for the December 2026 review (sign-in host, token compare, NAT64)."""
from __future__ import annotations

import os
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agent import accounts, net_safety
from api import _security


class SignInLinkHostTests(unittest.TestCase):
    def test_public_host_header_is_never_trusted(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(accounts.NotConfigured):
                accounts.public_base_url("evil.example")

    def test_vercel_production_domain_is_used(self):
        env = {"VERCEL_PROJECT_PRODUCTION_URL": "va.example"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(accounts.public_base_url("evil.example"), "https://va.example")

    def test_configured_url_wins_and_localhost_still_works(self):
        with patch.dict(os.environ, {"VIBE_AGENT_PUBLIC_URL": "https://app.example/"}, clear=True):
            self.assertEqual(accounts.public_base_url("evil.example"), "https://app.example")
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(accounts.public_base_url("localhost:3000"), "http://localhost:3000")


class TokenCompareTests(unittest.TestCase):
    def _handler(self, token):
        h = SimpleNamespace(headers={"X-VibeAgent-Token": token, "X-VibeAgent-Workspace-Token": token})
        h.sent = []
        h.send_response = lambda code: setattr(h, "status", code)
        h.send_header = lambda k, v: h.sent.append((k, v))
        h.end_headers = lambda: None
        h.wfile = SimpleNamespace(write=lambda b: None)
        return h

    def test_non_ascii_token_is_a_401_not_a_crash(self):
        env = {"VIBE_AGENT_API_TOKEN": "x" * 40, "VIBE_AGENT_WORKSPACE_TOKEN": "y" * 40}
        with patch.dict(os.environ, env, clear=True):
            for check in (
                _security.require_operator_scan_access,
                lambda h: _security.require_scan_access(h, None),
                _security.require_workspace_access,
            ):
                h = self._handler("ÿ" * 40)
                self.assertFalse(check(h))
                self.assertEqual(h.status, 401)


class Nat64Tests(unittest.TestCase):
    def test_nat64_to_metadata_is_blocked(self):
        with patch.object(net_safety, "_resolved_addresses", return_value=("64:ff9b::a9fe:a9fe",)):
            with self.assertRaises(net_safety.NetworkSafetyError):
                net_safety.validate_outbound_url("https://sneaky.example/")

    def test_nat64_to_public_address_is_allowed(self):
        with patch.object(net_safety, "_resolved_addresses", return_value=("64:ff9b::808:808",)):
            net_safety.validate_outbound_url("https://public.example/")


if __name__ == "__main__":
    unittest.main()
