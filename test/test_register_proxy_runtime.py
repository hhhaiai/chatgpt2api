import unittest
from unittest.mock import patch

from services.proxy_service import ClearanceBundle
from services.register import openai_register


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url="https://auth.openai.com/test"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return {}


class FakeCookieJar:
    def __init__(self):
        self.items = []

    def set(self, name, value, domain=None):
        self.items.append({"name": name, "value": value, "domain": domain})


class FakeSession:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.headers = {}
        self.cookies = FakeCookieJar()
        self.closed = False

    def close(self):
        self.closed = True


class FakeProxySettings:
    def __init__(self, bundle=None):
        self.bundle = bundle
        self.refreshed = False
        self.session_kwargs_calls = []
        self.build_headers_calls = []
        self.refresh_calls = []

    def build_session_kwargs(self, **kwargs):
        self.session_kwargs_calls.append(kwargs)
        return dict(kwargs, proxy="http://runtime.example:8118")

    def build_headers(self, headers=None, target_url="", proxy="", upstream=True, **kwargs):
        self.build_headers_calls.append({"target_url": target_url, "proxy": proxy, "upstream": upstream})
        merged = dict(headers or {})
        if self.refreshed and self.bundle and self.bundle.cookies:
            merged["Cookie"] = "; ".join(f"{key}={value}" for key, value in self.bundle.cookies.items())
        return merged

    def get_profile(self, **kwargs):
        class Profile:
            clearance_enabled = True

        return Profile()

    def refresh_clearance(self, target_url="", proxy="", force=False, upstream=True, **kwargs):
        self.refresh_calls.append({"target_url": target_url, "proxy": proxy, "force": force, "upstream": upstream})
        self.refreshed = self.bundle is not None
        return self.bundle


class RegisterProxyRuntimeTests(unittest.TestCase):
    def test_create_session_uses_proxy_settings_without_breaking_existing_proxy_argument(self):
        fake_proxy = FakeProxySettings()
        created = []

        def fake_session_factory(**kwargs):
            session = FakeSession(**kwargs)
            created.append(session)
            return session

        with patch.object(openai_register, "proxy_settings", fake_proxy), patch.object(
            openai_register.requests,
            "Session",
            side_effect=fake_session_factory,
        ):
            session = openai_register.create_session("http://legacy-register.example:8080")

        self.assertIs(session, created[0])
        self.assertEqual(fake_proxy.session_kwargs_calls[0]["proxy"], "http://legacy-register.example:8080")
        self.assertTrue(fake_proxy.session_kwargs_calls[0]["upstream"])
        self.assertEqual(fake_proxy.session_kwargs_calls[0]["impersonate"], "chrome")
        self.assertFalse(fake_proxy.session_kwargs_calls[0]["verify"])
        self.assertEqual(session.kwargs["proxy"], "http://runtime.example:8118")

    def test_cloudflare_without_clearance_keeps_clear_register_error(self):
        fake_proxy = FakeProxySettings(bundle=None)
        cf_response = FakeResponse(
            status_code=403,
            text="<html><title>Just a moment...</title></html>",
            headers={"server": "cloudflare", "content-type": "text/html"},
            url="https://auth.openai.com/api/accounts/authorize",
        )

        with patch.object(openai_register, "proxy_settings", fake_proxy), patch.object(
            openai_register,
            "create_session",
            return_value=FakeSession(),
        ), patch.object(openai_register, "request_with_local_retry", return_value=(cf_response, "")):
            registrar = openai_register.PlatformRegistrar(proxy="http://legacy-register.example:8080")
            with self.assertRaisesRegex(RuntimeError, "Cloudflare") as ctx:
                registrar._platform_authorize("user@example.com", 1)

        self.assertEqual(len(fake_proxy.refresh_calls), 1)
        self.assertIn("status=403", str(ctx.exception))
        self.assertIn("Just a moment", str(ctx.exception))

    def test_openai_html_behind_cloudflare_is_not_treated_as_challenge(self):
        response = FakeResponse(
            status_code=200,
            text="""
            <!DOCTYPE html><html lang=\"en-US\"><head>
            <title>Create a password - OpenAI</title>
            </head><body>OpenAI account page</body></html>
            """,
            headers={"server": "cloudflare", "content-type": "text/html; charset=utf-8"},
            url="https://auth.openai.com/create-account/password",
        )

        self.assertFalse(openai_register._is_cloudflare_challenge(response))

    def test_cloudflare_challenge_refreshes_clearance_and_retries_once_with_matching_headers(self):
        bundle = ClearanceBundle(
            target_host="auth.openai.com",
            proxy_url="http://runtime.example:8118",
            cookies={"cf_clearance": "flare-token"},
            user_agent="Flare UA",
        )
        fake_proxy = FakeProxySettings(bundle=bundle)
        responses = [
            FakeResponse(
                status_code=403,
                text="<html><title>Just a moment...</title></html>",
                headers={"server": "cloudflare", "content-type": "text/html"},
                url="https://auth.openai.com/api/accounts/authorize",
            ),
            FakeResponse(status_code=200, text="{}", headers={"content-type": "application/json"}),
        ]
        request_calls = []

        def fake_request(session, method, url, retry_attempts=3, **kwargs):
            request_calls.append({"method": method, "url": url, "headers": dict(kwargs.get("headers") or {})})
            return responses.pop(0), ""

        with patch.object(openai_register, "proxy_settings", fake_proxy), patch.object(
            openai_register,
            "create_session",
            return_value=FakeSession(),
        ), patch.object(openai_register, "request_with_local_retry", side_effect=fake_request):
            registrar = openai_register.PlatformRegistrar(proxy="http://legacy-register.example:8080")
            registrar._platform_authorize("user@example.com", 1)

        self.assertEqual(len(request_calls), 2)
        self.assertEqual(len(fake_proxy.refresh_calls), 1)
        retry_headers = {key.lower(): value for key, value in request_calls[1]["headers"].items()}
        self.assertEqual(retry_headers["user-agent"], "Flare UA")
        self.assertEqual(retry_headers["cookie"], "cf_clearance=flare-token")
        self.assertEqual(fake_proxy.refresh_calls[0]["target_url"], openai_register.auth_base)
        self.assertEqual(fake_proxy.refresh_calls[0]["proxy"], "http://legacy-register.example:8080")
        self.assertTrue(fake_proxy.refresh_calls[0]["force"])

    def test_refresh_failure_reports_cloudflare_detail_without_infinite_retry(self):
        fake_proxy = FakeProxySettings(bundle=None)
        cf_response = FakeResponse(
            status_code=403,
            text="<html><title>Just a moment...</title><body>challenge body</body></html>",
            headers={"server": "cloudflare", "content-type": "text/html"},
            url="https://auth.openai.com/api/accounts/authorize",
        )
        request_calls = []

        def fake_request(session, method, url, retry_attempts=3, **kwargs):
            request_calls.append({"method": method, "url": url})
            return cf_response, ""

        with patch.object(openai_register, "proxy_settings", fake_proxy), patch.object(
            openai_register,
            "create_session",
            return_value=FakeSession(),
        ), patch.object(openai_register, "request_with_local_retry", side_effect=fake_request):
            registrar = openai_register.PlatformRegistrar(proxy="")
            with self.assertRaisesRegex(RuntimeError, "Cloudflare") as ctx:
                registrar._platform_authorize("user@example.com", 1)

        self.assertEqual(len(request_calls), 1)
        self.assertEqual(len(fake_proxy.refresh_calls), 1)
        message = str(ctx.exception)
        self.assertIn("status=403", message)
        self.assertIn("challenge body", message)

    def test_register_navigates_create_account_page_after_otp_before_create_account(self):
        calls = []

        with patch.object(openai_register, "create_session", return_value=FakeSession()):
            registrar = openai_register.PlatformRegistrar(proxy="")

        registrar._platform_authorize = lambda email, index: calls.append("authorize")
        registrar._authorize_continue = lambda email, index: calls.append("authorize_continue")
        registrar._register_user = lambda email, password, index: calls.append("register_user")
        registrar._send_otp = lambda index: calls.append("send_otp")
        registrar._validate_otp = lambda code, index: calls.append("validate_otp")
        registrar._navigate_create_account_page = lambda index: calls.append("navigate_create_account")
        registrar._create_account = lambda name, birthdate, index: calls.append("create_account")
        registrar._exchange_registered_tokens = lambda index: calls.append("exchange_tokens") or {
            "access_token": "access",
            "refresh_token": "refresh",
            "id_token": "id",
        }

        with patch.object(
            openai_register,
            "create_mailbox",
            return_value={"address": "user@example.com", "label": "fake"},
        ), patch.object(openai_register, "wait_for_code", return_value="123456"), patch.object(
            openai_register.mail_provider,
            "mark_mailbox_result",
        ):
            result = registrar.register(1)

        self.assertEqual(result["email"], "user@example.com")
        self.assertEqual(
            calls,
            [
                "authorize",
                "authorize_continue",
                "register_user",
                "send_otp",
                "validate_otp",
                "navigate_create_account",
                "create_account",
                "exchange_tokens",
            ],
        )

    def test_register_retries_new_mailbox_on_domain_risk_failure(self):
        mailboxes = [
            {"address": "bad@blocked.example", "label": "bad"},
            {"address": "good@ok.example", "label": "good"},
        ]
        create_calls = []
        register_calls = []

        with patch.object(openai_register, "create_session", return_value=FakeSession()):
            registrar = openai_register.PlatformRegistrar(proxy="")

        registrar._platform_authorize = lambda email, index: None
        registrar._authorize_continue = lambda email, index: None

        def fake_register_user(email, password, index):
            register_calls.append(email)
            if email.startswith("bad@"):
                raise RuntimeError(
                    'user_register_http_400, detail={"error":{"code":"account_creation_failed"}}'
                )

        registrar._register_user = fake_register_user
        registrar._send_otp = lambda index: None
        registrar._validate_otp = lambda code, index: None
        registrar._navigate_create_account_page = lambda index: None
        registrar._create_account = lambda name, birthdate, index: None
        registrar._exchange_registered_tokens = lambda index: {
            "access_token": "access",
            "refresh_token": "refresh",
            "id_token": "id",
        }

        def fake_create_mailbox(register_proxy=""):
            create_calls.append(register_proxy)
            return mailboxes.pop(0)

        with patch.object(openai_register, "create_mailbox", side_effect=fake_create_mailbox), patch.object(
            openai_register,
            "wait_for_code",
            return_value="123456",
        ), patch.object(openai_register.mail_provider, "mark_mailbox_result"), patch.object(
            openai_register,
            "_record_mailbox_registration_result",
        ), patch.object(openai_register, "_domain_disabled", return_value=False):
            result = registrar.register(1)

        self.assertEqual(result["email"], "good@ok.example")
        self.assertEqual(register_calls, ["bad@blocked.example", "good@ok.example"])
        self.assertEqual(len(create_calls), 2)

    def test_authorize_continue_uses_current_username_object_payload_without_state(self):
        request_calls = []

        def fake_request(session, method, url, retry_attempts=3, **kwargs):
            request_calls.append({"method": method, "url": url, "json": kwargs.get("json")})
            return FakeResponse(status_code=200, text='{"ok":true}'), ""

        with patch.object(openai_register, "create_session", return_value=FakeSession()), patch.object(
            openai_register,
            "build_sentinel_token",
            return_value="sentinel",
        ), patch.object(openai_register, "request_with_local_retry", side_effect=fake_request):
            registrar = openai_register.PlatformRegistrar(proxy="")
            registrar._auth_state = "state-that-must-not-be-posted"
            registrar._authorize_continue("user@example.com", 1)

        self.assertEqual(request_calls[0]["method"], "post")
        self.assertEqual(
            request_calls[0]["json"],
            {"username": {"kind": "email", "value": "user@example.com"}},
        )
        self.assertNotIn("state", request_calls[0]["json"])

    def test_authorize_continue_skips_when_authorize_already_landed_on_password_page(self):
        with patch.object(openai_register, "create_session", return_value=FakeSession()), patch.object(
            openai_register,
            "request_with_local_retry",
        ) as request_mock:
            registrar = openai_register.PlatformRegistrar(proxy="")
            registrar._authorize_final_url = "https://auth.openai.com/create-account/password"
            registrar._authorize_continue("user@example.com", 1)

        request_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
