import base64
import hashlib
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

import httpx
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.asymmetric import padding as crypto_padding, rsa as crypto_rsa

import main


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _make_rsa_jwk_and_signer():
    private_key = crypto_rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()
    n_bytes = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e_bytes = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    jwk = {
        "kty": "RSA",
        "kid": "test-key-1",
        "use": "sig",
        "alg": "RS256",
        "n": _b64u(n_bytes),
        "e": _b64u(e_bytes),
    }

    def sign_jwt(claims: dict) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": "test-key-1"}
        signing_input = f"{_b64u(json.dumps(header).encode())}.{_b64u(json.dumps(claims).encode())}"
        sig = private_key.sign(signing_input.encode("ascii"), crypto_padding.PKCS1v15(), crypto_hashes.SHA256())
        return f"{signing_input}.{_b64u(sig)}"

    return jwk, sign_jwt


class AuthSystemTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        main._SESSION_SECRET_CACHE.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db_path = str(Path(self.tmp.name) / "alerts.db")
        self.db = main.Database(self.db_path)
        self.db.open()
        self.addCleanup(self.db.close)

        self.state = main.AppState()
        self.state.db = self.db
        self.state.enricher = mock.Mock()
        self.state.enricher.geoip = mock.Mock(enabled=False)
        self.state.ollama = mock.Mock()
        self.state.ollama.health = mock.AsyncMock(return_value={"connected": False, "model_available": False})
        self.state.notifier = mock.Mock(enabled=False, min_severity="Critical")
        self.state.pipeline = mock.Mock()
        self.state.pipeline.stats = mock.Mock(insert_errors=0, dropped_overflow=0)
        self.state.triage = mock.Mock(auto_scan_enabled=False)

        self.patch_state = mock.patch.object(main, "STATE", self.state)
        self.patch_state.start()
        self.addCleanup(self.patch_state.stop)

        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=main.app),
            base_url="http://test",
            follow_redirects=False,
        )
        self.addAsyncCleanup(self.client.aclose)

    def _clean_auth_env(self, extra: dict[str, str] | None = None):
        cleared = {
            "AUTH_MODE": "",
            "SESSION_SECRET": "",
            "ADMIN_USERNAME": "",
            "ADMIN_PASSWORD": "",
            "APP_API_TOKEN": "",
            "OKTA_ISSUER": "",
            "OKTA_CLIENT_ID": "",
            "OKTA_CLIENT_SECRET": "",
            "OKTA_REDIRECT_URI": "",
            "OKTA_ALLOWED_GROUPS": "",
        }
        if extra:
            cleared.update(extra)
        return mock.patch.dict(os.environ, cleared, clear=False)

    async def test_auth_disabled_allows_unauthenticated_access_without_outbound_calls(self):
        with self._clean_auth_env():
            self.state.auth.on_startup()
            status_resp = await self.client.get("/api/auth/status")
            self.assertEqual(status_resp.status_code, 200)
            data = status_resp.json()
            self.assertFalse(data["auth_enabled"])
            self.assertEqual(data["auth_mode"], "none")
            self.assertFalse(data["needs_setup"])

            settings_resp = await self.client.get("/api/settings")
            self.assertEqual(settings_resp.status_code, 200)

    async def test_local_auth_setup_login_rate_limit_api_token_and_logout(self):
        with self._clean_auth_env({"AUTH_MODE": "local", "APP_API_TOKEN": "script-secret-token"}):
            self.state.auth.on_startup()
            secret_file = Path(self.tmp.name) / ".session_secret"
            self.assertTrue(secret_file.is_file(), "Expected persistent .session_secret file")

            # Unauthenticated API returns 401; browser HTML redirects to /setup when 0 local users exist
            unauth_api = await self.client.get("/api/settings")
            self.assertEqual(unauth_api.status_code, 401)
            unauth_html = await self.client.get("/", headers={"Accept": "text/html"})
            self.assertEqual(unauth_html.status_code, 302)
            self.assertEqual(unauth_html.headers["location"], "/setup")

            # /health and /healthz remain exempt from auth
            health_resp = await self.client.get("/health")
            self.assertIn(health_resp.status_code, (200, 503))

            # Create initial admin via /setup
            setup_resp = await self.client.post(
                "/setup",
                json={"username": "admin", "password": "SuperSecretPassword123", "email": "admin@example.com"},
            )
            self.assertEqual(setup_resp.status_code, 201)
            self.assertIn(main.SESSION_COOKIE_NAME, setup_resp.cookies)

            # Password must be hashed in SQLite, never stored plaintext
            stored = self.db.get_user_with_hash("admin", "local")
            self.assertIsNotNone(stored)
            self.assertNotEqual(stored["password_hash"], "SuperSecretPassword123")
            self.assertTrue(main.verify_password("SuperSecretPassword123", stored["password_hash"]))

            # Subsequent /setup calls are rejected once an admin exists
            second_setup = await self.client.post(
                "/setup", json={"username": "attacker", "password": "Password1234"}
            )
            self.assertEqual(second_setup.status_code, 403)

            # Authenticated API access works with session cookie
            authed_settings = await self.client.get("/api/settings", cookies=setup_resp.cookies)
            self.assertEqual(authed_settings.status_code, 200)

            # Logout clears cookie and redirects to /login
            logout_resp = await self.client.post("/auth/logout", cookies=setup_resp.cookies)
            self.assertEqual(logout_resp.status_code, 302)
            self.assertEqual(logout_resp.headers["location"], "/login")

            # Static APP_API_TOKEN works via both Authorization: Bearer and X-API-Token
            bearer_resp = await self.client.get(
                "/api/settings", headers={"Authorization": "Bearer script-secret-token"}
            )
            self.assertEqual(bearer_resp.status_code, 200)
            xtok_resp = await self.client.get(
                "/api/settings", headers={"X-API-Token": "script-secret-token"}
            )
            self.assertEqual(xtok_resp.status_code, 200)

            # Local login rate limiting after repeated bad passwords
            for _ in range(5):
                bad = await self.client.post(
                    "/auth/local/login", json={"username": "admin", "password": "wrong-password"}
                )
                self.assertEqual(bad.status_code, 401)
            limited = await self.client.post(
                "/auth/local/login", json={"username": "admin", "password": "SuperSecretPassword123"}
            )
            self.assertEqual(limited.status_code, 429)

            # Reset limiter & verify successful login + user management CRUD
            self.state.auth.rate_limiter.reset("127.0.0.1")
            self.state.auth.rate_limiter.reset("unknown")
            login_ok = await self.client.post(
                "/auth/local/login", json={"username": "admin", "password": "SuperSecretPassword123"}
            )
            self.assertEqual(login_ok.status_code, 200)
            created_user = await self.client.post(
                "/api/users",
                json={"username": "analyst1", "password": "AnalystPassword123", "role": "viewer"},
                cookies=login_ok.cookies,
            )
            self.assertEqual(created_user.status_code, 201)
            uid = created_user.json()["user"]["id"]
            listed = await self.client.get("/api/users", cookies=login_ok.cookies)
            self.assertEqual(len(listed.json()["users"]), 2)
            deleted = await self.client.delete(f"/api/users/{uid}", cookies=login_ok.cookies)
            self.assertEqual(deleted.status_code, 200)

    async def test_bootstrap_admin_env_autodetects_local_mode(self):
        with self._clean_auth_env({"ADMIN_USERNAME": "bootadmin", "ADMIN_PASSWORD": "BootPassword!99"}):
            status_resp = await self.client.get("/api/auth/status")
            self.assertEqual(status_resp.status_code, 200)
            data = status_resp.json()
            self.assertTrue(data["auth_enabled"])
            self.assertEqual(data["auth_mode"], "local")
            self.assertFalse(data["needs_setup"])

            login_resp = await self.client.post(
                "/auth/local/login", json={"username": "bootadmin", "password": "BootPassword!99"}
            )
            self.assertEqual(login_resp.status_code, 200)
            self.assertEqual(login_resp.json()["user"]["role"], "admin")

    async def test_okta_oidc_pkce_state_validation_and_group_enforcement(self):
        jwk, sign_jwt = _make_rsa_jwk_and_signer()
        issuer = "https://dev-example.okta.com/oauth2/default"
        client_id = "okta-client-123"
        env = {
            "AUTH_MODE": "okta",
            "OKTA_ISSUER": issuer,
            "OKTA_CLIENT_ID": client_id,
            "OKTA_CLIENT_SECRET": "okta-secret",
            "OKTA_ALLOWED_GROUPS": "SOC-Admins,SecOps",
        }
        with self._clean_auth_env(env):
            discovery_doc = {
                "issuer": issuer,
                "authorization_endpoint": f"{issuer}/v1/authorize",
                "token_endpoint": f"{issuer}/v1/token",
                "jwks_uri": f"{issuer}/v1/keys",
            }
            captured_nonce = {"value": ""}
            active_groups = ["Everyone"]

            async def fake_get_json(url: str):
                if url.endswith("/.well-known/openid-configuration"):
                    return discovery_doc
                if url.endswith("/v1/keys"):
                    return {"keys": [jwk]}
                raise AssertionError(f"Unexpected GET {url}")

            async def fake_post_form(url: str, data: dict):
                self.assertEqual(url, f"{issuer}/v1/token")
                self.assertEqual(data["grant_type"], "authorization_code")
                self.assertEqual(data["client_id"], client_id)
                id_token = sign_jwt({
                    "iss": issuer,
                    "aud": client_id,
                    "sub": "00u123",
                    "preferred_username": "alice@example.com",
                    "email": "alice@example.com",
                    "nonce": captured_nonce["value"],
                    "exp": int(time.time()) + 300,
                    "groups": active_groups,
                })
                return {"id_token": id_token, "access_token": "mock-access-token"}

            with mock.patch.object(self.state.auth, "_oidc_get_json", side_effect=fake_get_json), \
                 mock.patch.object(self.state.auth, "_oidc_post_form", side_effect=fake_post_form):
                login_redirect = await self.client.get("/auth/okta/login")
                self.assertEqual(login_redirect.status_code, 302)
                loc = httpx.URL(login_redirect.headers["location"])
                self.assertEqual(str(loc).split("?", 1)[0], f"{issuer}/v1/authorize")
                state_param = loc.params["state"]
                captured_nonce["value"] = loc.params["nonce"]
                self.assertEqual(loc.params["code_challenge_method"], "S256")
                self.assertTrue(loc.params["code_challenge"])
                oidc_cookies = login_redirect.cookies

                # State mismatch must be rejected with 400
                bad_state = await self.client.get(
                    "/auth/okta/callback",
                    params={"code": "auth-code-1", "state": "tampered-state"},
                    cookies=oidc_cookies,
                )
                self.assertEqual(bad_state.status_code, 400)

                # User without an allowed Okta group must be denied with 403
                bad_group = await self.client.get(
                    "/auth/okta/callback",
                    params={"code": "auth-code-1", "state": state_param},
                    cookies=oidc_cookies,
                )
                self.assertEqual(bad_group.status_code, 403)

                # User in an allowed Okta group succeeds, provisions SQLite okta user, and sets session cookie
                active_groups = ["SOC-Admins"]
                ok_cb = await self.client.get(
                    "/auth/okta/callback",
                    params={"code": "auth-code-2", "state": state_param},
                    cookies=oidc_cookies,
                )
                self.assertEqual(ok_cb.status_code, 302)
                self.assertEqual(ok_cb.headers["location"], "/")
                self.assertIn(main.SESSION_COOKIE_NAME, ok_cb.cookies)

                # Verify session cookie accesses protected API and shows okta user in status
                status_resp = await self.client.get("/api/auth/status", cookies=ok_cb.cookies)
                self.assertEqual(status_resp.status_code, 200)
                self.assertEqual(status_resp.json()["user"]["username"], "alice@example.com")
                self.assertEqual(status_resp.json()["user"]["auth_provider"], "okta")
                api_resp = await self.client.get("/api/settings", cookies=ok_cb.cookies)
                self.assertEqual(api_resp.status_code, 200)


if __name__ == "__main__":
    unittest.main()
