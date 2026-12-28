"""Bounded HTTP protocol for an explicitly configured local Ollama instance."""

import asyncio
from dataclasses import dataclass
import json
import os
import re
from urllib.parse import urlsplit

import httpx

from ai_advice import SYSTEM

MODEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,95}")


class LocalError(Exception):
    def __init__(self, code, detail=None, status=None):
        super().__init__(code)
        self.detail = detail
        self.status = status


def failure_detail(status, message):
    # Keep the daemon's response private. Only retain a recognized category.
    lower = message.lower()
    if any(marker in lower for marker in ("requires more system memory", "out of memory", "not enough memory",
                                          "failed to allocate", "cannot allocate memory")):
        return "memory"
    if status == 404:
        return "model_missing"
    if status == 429 or "server busy" in lower or "server is busy" in lower:
        return "busy"
    if "runner" in lower or "load model" in lower or "loading model" in lower:
        return "runner"
    return "http"


def endpoint(value):
    url = urlsplit(value)
    address = {"localhost": "127.0.0.1", "127.0.0.1": "127.0.0.1", "::1": "[::1]"}.get(url.hostname)
    if (url.scheme != "http" or not address or url.username is not None or url.password is not None
            or url.path or "?" in value or "#" in value or any(ch.isspace() for ch in value)):
        raise ValueError("Use an HTTP loopback address")
    return f"http://{address}:{url.port if url.port is not None else 11434}"


def local_name(model):
    return (isinstance(model, str) and MODEL.fullmatch(model) and not model.lower().endswith((":cloud", "-cloud"))
            and ".." not in model)


def setting(env, field, default, low, high):
    value = int(env.get(field, str(default)))
    if not low <= value <= high:
        raise ValueError(field)
    return value


@dataclass(frozen=True)
class Settings:
    enabled: bool = False
    error: bool = False
    url: str = "http://127.0.0.1:11434"
    model: str = "qwen2.5:1.5b"
    timeout: int = 120
    context: int = 4096
    tokens: int = 450
    evidence: int = 8
    concurrency: int = 1
    queue: int = 2

    @classmethod
    def read(cls, env=None):
        env = os.environ if env is None else env
        if env.get("AI_ENABLED") != "1":
            return cls()
        try:
            model = env.get("AI_MODEL", cls.model)
            if not local_name(model):
                raise ValueError("Invalid model")
            if ":" not in model.rsplit("/", 1)[-1]:
                model += ":latest"
            context = setting(env, "AI_CONTEXT_TOKENS", cls.context, 2048, 8192)
            tokens = setting(env, "AI_RESPONSE_TOKENS", cls.tokens, 160, 768)
            return cls(
                enabled=True, url=endpoint(env.get("AI_OLLAMA_URL", cls.url)), model=model, context=context, tokens=tokens,
                timeout=setting(env, "AI_TIMEOUT_SECONDS", cls.timeout, 5, 300),
                evidence=setting(env, "AI_MAX_EVIDENCE", cls.evidence, 1, 12),
                concurrency=setting(env, "AI_CONCURRENCY", cls.concurrency, 1, 2),
                queue=setting(env, "AI_QUEUE_SIZE", cls.queue, 0, 8),
            )
        except ValueError:
            return cls(enabled=True, error=True)


class Ollama:
    def __init__(self, settings, transport=None):
        self.settings = settings
        self.transport = transport
        self.readiness_detail = None

    def client(self):
        return httpx.AsyncClient(base_url=self.settings.url, transport=self.transport, trust_env=False,
                                 follow_redirects=False, timeout=None)

    async def models(self, path):
        try:
            async with asyncio.timeout(5), self.client() as client:
                for attempt in range(2):
                    try:
                        async with client.stream("GET", path) as response:
                            response.raise_for_status()
                            body = bytearray()
                            async for part in response.aiter_bytes(chunk_size=8192):
                                body.extend(part)
                                if len(body) > 131072:
                                    return None
                            models = json.loads(body).get("models", [])
                            return [m for m in models if isinstance(m, dict)] if isinstance(models, list) else None
                    except httpx.ConnectError:
                        if attempt:
                            return None
                        await asyncio.sleep(.2)
        except (httpx.HTTPError, TimeoutError, ValueError, TypeError, AttributeError, RecursionError):
            return None

    async def available(self):
        models = await self.models("/api/tags")
        if models == []:
            await asyncio.sleep(.2)
            models = await self.models("/api/tags")
        ready = any(
            m.get("name") == self.settings.model and type(m.get("size")) is int and m["size"] > 0
            and not m.get("remote_model") and not m.get("remote_host")
            for m in models or ()
        )
        if ready:
            self.readiness_detail = None
        elif models is None:
            self.readiness_detail = "connect"
        else:
            self.readiness_detail = "inventory_empty" if not models else "model_missing"
        return ready

    async def resources(self):
        models = await self.models("/api/ps")
        if models is None:
            return None
        for model in models:
            if model.get("name") == self.settings.model:
                size, vram = model.get("size"), model.get("size_vram")
                if all(type(n) is int and 0 <= n < 2**53 for n in (size, vram)):
                    return dict(loaded=True, model_bytes=size, vram_bytes=vram)
        return dict(loaded=False)

    async def generate(self, prompt, schema, progress, telemetry=None):
        for attempt in range(2):
            try:
                return await self._generate_once(prompt, schema, progress, telemetry)
            except httpx.ConnectError as error:
                if attempt:
                    raise LocalError("unavailable", detail="connect") from error
                await asyncio.sleep(.2)

    async def _generate_once(self, prompt, schema, progress, telemetry):
        request = dict(
            model=self.settings.model, stream=True, think=False, keep_alive=0, format=schema,
            options=dict(temperature=0, num_ctx=self.settings.context, num_predict=self.settings.tokens),
            messages=[dict(role="system", content=SYSTEM), dict(role="user", content=prompt)],
        )
        try:
            async with self.client() as client, client.stream("POST", "/api/chat", json=request) as response:
                if not response.is_success:
                    error_body = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=1024):
                        error_body.extend(chunk)
                        if len(error_body) >= 4096:
                            break
                    raise LocalError("unavailable", failure_detail(response.status_code, error_body.decode(errors="replace")),
                                     response.status_code)
                pending = bytearray()
                parts = []
                total = 0
                output = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > 524288:
                        raise LocalError("invalid")
                    pending.extend(chunk)
                    while b"\n" in pending:
                        line, _, pending = pending.partition(b"\n")
                        if not line.strip():
                            continue
                        part = json.loads(line)
                        message = part.get("message", {})
                        if isinstance(part.get("error"), str):
                            detail = failure_detail(None, part["error"])
                            if detail in ("memory", "runner", "busy"):
                                raise LocalError("unavailable", detail)
                            raise LocalError("invalid")
                        if part.get("error") or message.get("tool_calls"):
                            raise LocalError("invalid")
                        content = message.get("content", "")
                        if not isinstance(content, str):
                            raise LocalError("invalid")
                        if content:
                            output += len(content.encode())
                            if output > 8192:
                                raise LocalError("invalid")
                            parts.append(content)
                            progress()
                        if part.get("done") is True:
                            if telemetry is not None:
                                telemetry({
                                    key: part[key] for key in (
                                        "load_duration", "total_duration", "prompt_eval_duration",
                                        "eval_duration", "prompt_eval_count", "eval_count",
                                    ) if type(part.get(key)) is int and 0 <= part[key] < 2**53
                                })
                            if part.get("done_reason") not in (None, "stop") or not parts:
                                raise LocalError("invalid")
                            return "".join(parts)
                    if len(pending) > 32768:
                        raise LocalError("invalid")
        except httpx.ConnectError:
            raise
        except httpx.HTTPError as error:
            raise LocalError("unavailable", detail="interrupted") from error
        except (ValueError, AttributeError, RecursionError) as error:
            raise LocalError("invalid") from error
        raise LocalError("invalid")
