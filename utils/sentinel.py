"""OpenAI Sentinel Token (PoW) 生成与请求工具函数。

用于密码登录、注册等需要 sentinel token 的流程。
"""
from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import random
import threading
import time
import uuid
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from curl_cffi.requests import Session


class SentinelTokenGenerator:
    """Sentinel Token 生成器（PoW - Proof of Work）。"""
    MAX_ATTEMPTS = 500_000
    ERROR_PREFIX = "wQ8Lk5FbGpA2NcR9dShT6gYjU7VxZ4D"

    def __init__(self, device_id: str, ua: str):
        self.device_id = device_id
        self.user_agent = ua
        self.sid = str(uuid.uuid4())

    @staticmethod
    def _fnv1a_32(text: str) -> str:
        h = 2166136261
        for ch in text:
            h ^= ord(ch)
            h = (h * 16777619) & 0xFFFFFFFF
        h ^= h >> 16
        h = (h * 2246822507) & 0xFFFFFFFF
        h ^= h >> 13
        h = (h * 3266489909) & 0xFFFFFFFF
        h ^= h >> 16
        return format(h & 0xFFFFFFFF, "08x")

    def _get_config(self) -> list:
        perf_now = random.uniform(1000, 50000)
        return [
            "1920x1080",
            time.strftime("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)", time.gmtime()),
            4294705152,
            random.random(),
            self.user_agent,
            "https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js",
            None,
            None,
            "en-US",
            random.random(),
            random.choice(["vendorSub-undefined", "plugins-undefined", "mimeTypes-undefined", "hardwareConcurrency-undefined"]),
            random.choice(["location", "implementation", "URL", "documentURI", "compatMode"]),
            random.choice(["Object", "Function", "Array", "Number", "parseFloat", "undefined"]),
            perf_now,
            self.sid,
            "",
            random.choice([4, 8, 12, 16]),
            time.time() * 1000 - perf_now,
        ]

    @staticmethod
    def _b64(data) -> str:
        return base64.b64encode(json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).decode("ascii")

    def generate_requirements_token(self) -> str:
        data = self._get_config()
        data[3] = 1
        data[9] = round(random.uniform(5, 50))
        return "gAAAAAC" + self._b64(data)

    def generate_token(self, seed: str, difficulty: str) -> str:
        start = time.time()
        data = self._get_config()
        difficulty = str(difficulty or "0")
        for i in range(self.MAX_ATTEMPTS):
            data[3] = i
            data[9] = round((time.time() - start) * 1000)
            payload = self._b64(data)
            if self._fnv1a_32(seed + payload)[: len(difficulty)] <= difficulty:
                return "gAAAAAB" + payload + "~S"
        return "gAAAAAB" + self.ERROR_PREFIX + self._b64(str(None))


# ── 默认 User-Agent 和 sec-ch-ua ──────────────────────────────
DEFAULT_SENTINEL_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/145.0.0.0 Safari/537.36"
)
DEFAULT_SENTINEL_SEC_CH_UA = '"Chromium";v="145", "Google Chrome";v="145", "Not/A)Brand";v="99"'
_SENTINEL_SDK_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sentinel_sdk_browser.mjs"
_OFFICIAL_SDK_LOCK = threading.Lock()


def _oai_sc_from_sentinel_header(sentinel_header_value: str) -> str:
    try:
        token = str(json.loads(sentinel_header_value).get("c") or "").strip()
    except Exception:
        token = ""
    return f"0{token}" if token else ""


def _apply_sentinel_cookie(session: "Session", oai_sc_value: str) -> None:
    if not oai_sc_value:
        return
    for domain in (".openai.com", "openai.com", ".auth.openai.com", "auth.openai.com"):
        try:
            session.cookies.set("oai-sc", oai_sc_value, domain=domain)
        except Exception:
            continue


def build_sentinel_with_official_sdk(
    session: "Session",
    device_id: str,
    flow: str,
    *,
    user_agent: str = "",
    proxy: str = "",
    observer_wait_ms: int = 5000,
    timeout_ms: int = 90000,
) -> tuple[str, str, str, dict[str, object]]:
    """用当前官方 Sentinel SDK 生成 Sentinel token 和 SO token。

    这个路径用于 create_account：加载官方 SDK，调用 SDK 内部
    init/token/sessionObserverToken，observer 等待默认 5000ms。返回：
    (OpenAI-Sentinel-Token, oai-sc cookie value, OpenAI-Sentinel-SO-Token, meta)。
    """
    if not _SENTINEL_SDK_SCRIPT.is_file():
        raise RuntimeError(f"sentinel_sdk_script_missing:{_SENTINEL_SDK_SCRIPT}")

    payload: dict[str, object] = {
        "device_id": device_id,
        "flow": flow,
        "observer_wait_ms": observer_wait_ms,
        "timeout_ms": timeout_ms,
        "user_agent": user_agent or DEFAULT_SENTINEL_USER_AGENT,
    }
    if proxy:
        payload["proxy"] = proxy

    env = os.environ.copy()
    env.setdefault("NO_COLOR", "1")
    command = ["node", str(_SENTINEL_SDK_SCRIPT)]
    input_text = json.dumps(payload, separators=(",", ":"))
    timeout_sec = max(30, timeout_ms // 1000 + 20)
    try:
        with _OFFICIAL_SDK_LOCK:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
                start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(input=input_text, timeout=timeout_sec)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except Exception:
                    process.kill()
                try:
                    stdout, stderr = process.communicate(timeout=5)
                except Exception:
                    stdout = stderr = ""
                raise RuntimeError("sentinel_official_sdk_timeout") from exc
            result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
    except FileNotFoundError as exc:
        raise RuntimeError("sentinel_official_sdk_node_missing") from exc

    try:
        data = json.loads((result.stdout or "").strip() or "{}")
    except Exception as exc:
        stderr = (result.stderr or "").strip()[-300:]
        raise RuntimeError(f"sentinel_official_sdk_bad_output:{stderr}") from exc

    if result.returncode != 0 or not data.get("ok"):
        error = str(data.get("error") or (result.stderr or "")).strip()[-300:]
        raise RuntimeError(f"sentinel_official_sdk_failed:{error}")

    sentinel_token = str(data.get("sentinel_token") or "").strip()
    so_token = str(data.get("so_token") or "").strip()
    if not sentinel_token:
        raise RuntimeError("sentinel_official_sdk_empty_token")
    if not so_token:
        raise RuntimeError("sentinel_official_sdk_empty_so_token")

    oai_sc_value = _oai_sc_from_sentinel_header(sentinel_token)
    _apply_sentinel_cookie(session, oai_sc_value)
    meta = {
        "sdk_version": str(data.get("sdk_version") or "unknown"),
        "sentinel_len": len(sentinel_token),
        "so_len": len(so_token),
        "so_generated": bool(so_token),
        "sdk_user_agent": str(data.get("user_agent") or ""),
    }
    return sentinel_token, oai_sc_value, so_token, meta


def build_sentinel_token(
    session: "Session",
    device_id: str,
    flow: str,
    *,
    user_agent: str = "",
    sec_ch_ua: str = "",
) -> tuple[str, str, dict | None, dict | None]:
    """请求 sentinel token 并返回 (sentinel_header_value, oai_sc_cookie_value, so_data, pow_data)。

    Args:
        session: curl_cffi Session 实例
        device_id: 设备 ID
        flow: 流程标识（如 "password_verify", "username_password_create" 等）
        user_agent: 可选的 User-Agent 覆盖
        sec_ch_ua: 可选的 sec-ch-ua 覆盖

    Returns:
        (openai-sentinel-token header value, oai-sc cookie value, so_data) 元组
        so_data 是从响应中提取的 observer 配置，用于生成 SO token。

    Raises:
        RuntimeError: sentinel 请求失败
    """
    ua = user_agent or DEFAULT_SENTINEL_USER_AGENT
    ch_ua = sec_ch_ua or DEFAULT_SENTINEL_SEC_CH_UA
    generator = SentinelTokenGenerator(device_id, ua)
    resp = session.post(
        "https://sentinel.openai.com/backend-api/sentinel/req",
        data=json.dumps({"p": generator.generate_requirements_token(), "id": device_id, "flow": flow}),
        headers={
            "Content-Type": "text/plain;charset=UTF-8",
            "Referer": "https://sentinel.openai.com/backend-api/sentinel/frame.html",
            "Origin": "https://sentinel.openai.com",
            "User-Agent": ua,
            "sec-ch-ua": ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
        },
        timeout=20,
        verify=False,
    )

    try:
        data = resp.json() if resp.text else {}
    except Exception:
        fallback = json.dumps(
            {"p": generator.generate_requirements_token(), "t": "", "c": "", "id": device_id, "flow": flow},
            separators=(",", ":"),
        )
        return fallback, "", None, None

    token = str(data.get("token") or "").strip()
    if resp.status_code != 200 or not token:
        raise RuntimeError(f"sentinel_req_failed_{resp.status_code}")
    pow_data = data.get("proofofwork") or {}
    p_value = (
        generator.generate_token(str(pow_data.get("seed") or ""), str(pow_data.get("difficulty") or "0"))
        if pow_data.get("required") and pow_data.get("seed")
        else generator.generate_requirements_token()
    )
    sentinel_value = json.dumps({"p": p_value, "t": "", "c": token, "id": device_id, "flow": flow}, separators=(",", ":"))
    # oai-sc cookie = "0" + sentinel token "c" value (the challenge token from the server)
    oai_sc_value = "0" + token
    so_data = data.get("so") if isinstance(data.get("so"), dict) else None
    pow_data_copy = dict(pow_data) if pow_data else None
    return sentinel_value, oai_sc_value, so_data, pow_data_copy


# ═══════════════════════════════════════════════
# SO Token (Sentinel Observer) — 2026年7月新增
# ═══════════════════════════════════════════════

def _fnv1a_32_hash(text: str) -> str:
    """FNV-1a 32-bit hash（与 SDK 中的 j() 函数一致）。"""
    h = 2166136261
    for ch in text:
        h ^= ord(ch)
        h = (h * 16777619) & 0xFFFFFFFF
    h ^= h >> 16
    h = (h * 2246822507) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 3266489909) & 0xFFFFFFFF
    h ^= h >> 16
    return format(h & 0xFFFFFFFF, "08x")


def _build_observer_config(device_id: str, user_agent: str = "") -> list:
    """构建 observer config，与 Sentinel SDK 20260124ceb8 的 getConfig() 精确对齐。

    SDK getConfig() 返回的 18 元素数组：
      [0] screen.width + screen.height  (NUMBER)
      [1] ""+new Date                   (date string)
      [2] performance.memory.jsHeapSizeLimit  (number)
      [3] Math.random()                 (PoW counter, 替换为迭代数)
      [4] navigator.userAgent           (UA string)
      [5] j(script_srcs)                (FNV1A-32 HASH)
      [6] data-build attribute          (string)
      [7] navigator.language            (primary lang)
      [8] navigator.languages.join(",") (lang list)
      [9] Math.random()                 (elapsed, 替换为耗时)
      [10] T() 结果                     (FNV1A-32 HASH)
      [11] j(Object.keys(document))     (FNV1A-32 HASH)
      [12] j(Object.keys(window))       (FNV1A-32 HASH)
      [13] performance.now()            (ms)
      [14] this.sid                     (session id)
      [15] URLSearchParams keys         (query params)
      [16] navigator.hardwareConcurrency (cores)
      [17] performance.timeOrigin       (ms)
    """
    import random as _random
    screen_w = _random.choice([1920, 2560, 1440, 1366, 3840, 1680, 1512])
    screen_h = _random.choice([1080, 1440, 900, 768, 2160, 1050, 982])
    now_str = time.strftime("%a %b %d %Y %H:%M:%S GMT+0000 (Coordinated Universal Time)", time.gmtime())

    _ua = user_agent or DEFAULT_SENTINEL_USER_AGENT

    script_sources = [
        "https://sentinel.openai.com/sentinel/20260124ceb8/sdk.js",
        "https://chatgpt.com/backend-api/sentinel/sdk.js",
        f"https://chatgpt.com/_next/static/chunks/{uuid.uuid4().hex[:16]}.js",
    ]
    script_hash = _fnv1a_32_hash(",".join(sorted(script_sources)))
    data_build = f"c/{uuid.uuid4().hex[:12]}/_"

    proto_keys = ["constructor", "hasOwnProperty", "isPrototypeOf",
                  "propertyIsEnumerable", "toString", "valueOf",
                  "__defineGetter__", "__defineSetter__", "__lookupGetter__",
                  "__lookupSetter__", "__proto__"]
    proto_hash = _fnv1a_32_hash(",".join(sorted(proto_keys)))

    doc_keys = ["location", "documentURI", "compatMode", "characterSet", "readyState",
                "head", "body", "scripts", "documentElement", "createElement",
                "getElementsByTagName", "querySelector", "addEventListener",
                "baseURI", "cookie"]
    doc_hash = _fnv1a_32_hash(",".join(sorted(doc_keys)))

    win_keys = ["window", "self", "document", "location", "history", "navigator",
                "performance", "crypto", "screen", "innerWidth", "innerHeight",
                "localStorage", "sessionStorage", "indexedDB",
                "fetch", "atob", "btoa", "setTimeout", "setInterval",
                "chrome", "caches", "scheduler",
                "requestAnimationFrame", "cancelAnimationFrame",
                "__NEXT_DATA__", "__BUILD_MANIFEST__"]
    win_hash = _fnv1a_32_hash(",".join(sorted(win_keys)))

    perf_now = _random.uniform(1000, 50000)
    perf_origin = time.time() * 1000 - perf_now

    return [
        screen_w + screen_h,                              # [0] screen.width + screen.height
        now_str,                                           # [1] date string
        _random.randint(100000000, 4294705152),            # [2] jsHeapSizeLimit
        _random.random(),                                  # [3] PoW counter (replaced during solving)
        _ua,                                               # [4] navigator.userAgent ← 修复：之前错误地放了 hardwareConcurrency
        script_hash,                                       # [5] FNV1A-32 hashed script sources
        data_build,                                        # [6] data-build
        "en-US",                                           # [7] navigator.language
        "en-US,en",                                        # [8] navigator.languages
        _random.random(),                                  # [9] elapsed ms (replaced during solving)
        proto_hash,                                        # [10] T() / prototype keys FNV1A-32
        doc_hash,                                          # [11] document keys FNV1A-32
        win_hash,                                          # [12] window keys FNV1A-32
        perf_now,                                          # [13] performance.now()
        str(uuid.uuid4()),                                 # [14] sid
        "",                                                # [15] URL params
        _random.choice([4, 8, 12, 16, 24, 32]),            # [16] navigator.hardwareConcurrency ← 这才是正确位置
        perf_origin,                                       # [17] performance.timeOrigin
    ]


def _solve_observer_pow(seed: str, difficulty: str, config: list,
                        max_attempts: int = 500000) -> str | None:
    """对 observer config 执行 PoW 求解。"""
    start = time.time()
    difficulty = str(difficulty or "0")
    for i in range(max_attempts):
        config[3] = i
        config[9] = round((time.time() - start) * 1000)
        payload = base64.b64encode(
            json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode()
        ).decode()
        if _fnv1a_32_hash(seed + payload)[:len(difficulty)] <= difficulty:
            return payload
    return None


def build_so_token(so_data: dict | None, device_id: str, pow_data: dict | None = None,
                   wait_ms: int = 5000, user_agent: str = "") -> str:
    """从 Sentinel req 响应的 so 字段生成 SO (Sentinel Observer) token。

    SO token 模拟浏览器 observer 收集指纹数据的过程。
    observer 采集周期默认 5000ms，匹配官方前端逻辑。

    Args:
        so_data: sentinel/req 响应中的 so 字段
        device_id: 设备 ID
        pow_data: proofofwork 字段（备选 seed/difficulty 来源）
        wait_ms: observer 采集等待时间（默认 5000ms，匹配官方前端逻辑）
        user_agent: 可选的 User-Agent 覆盖

    Returns:
        SO token 字符串；如果 so 不需要且无 pow 备选则返回空字符串。
    """
    if not so_data or not so_data.get("required"):
        return ""

    time.sleep(wait_ms / 1000.0)

    config = _build_observer_config(device_id, user_agent=user_agent)

    # 尝试多种可能的 key 名
    pow_seed = ""
    pow_difficulty = ""

    for seed_key in ("seed", "token", "challenge"):
        s = str(so_data.get(seed_key) or "")
        d = str(so_data.get("difficulty") or "")
        if s and d:
            pow_seed, pow_difficulty = s, d
            break

    if not pow_seed:
        inner_pow = so_data.get("proofofwork")
        if isinstance(inner_pow, dict):
            for seed_key in ("seed", "token", "challenge"):
                s = str(inner_pow.get(seed_key) or "")
                d = str(inner_pow.get("difficulty") or "")
                if s and d:
                    pow_seed, pow_difficulty = s, d
                    break

    if not pow_seed and pow_data:
        for seed_key in ("seed", "token", "challenge"):
            s = str(pow_data.get(seed_key) or "")
            d = str(pow_data.get("difficulty") or "")
            if s and d:
                pow_seed, pow_difficulty = s, d
                break

    if pow_seed and pow_difficulty:
        encoded = _solve_observer_pow(pow_seed, pow_difficulty, config)
        if encoded:
            return "gAAAAAB" + encoded + "~S"

    encoded = base64.b64encode(
        json.dumps(config, separators=(",", ":"), ensure_ascii=False).encode()
    ).decode()
    return "gAAAAAC" + encoded
