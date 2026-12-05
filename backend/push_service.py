"""SSE fan-out and asynchronous delivery for public alert profiles."""

import asyncio
import hashlib
import hmac
import json
import logging
import re
from dataclasses import dataclass, field
from ipaddress import ip_address

import aiohttp
import pywebpush
from aiohttp.helpers import is_ip_address
from yarl import URL


SEVERITY_RANK = {"INFO": 0, "WATCH": 1, "HIGH": 2, "CODE_BLACK": 3}
LOGGER = logging.getLogger(__name__)


def _public_ip(address):
    if "%" in address:
        return False
    ip = ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_global and not ip.is_multicast


def notification_url(value):
    if value is None:
        return None
    if any(character.isspace() or ord(character) < 32 for character in value) or "\\" in value:
        raise ValueError("Expected a public HTTP or HTTPS URL")
    parts = URL(value)
    if (parts.scheme not in {"http", "https"} or not parts.raw_host
            or parts.raw_user is not None or parts.raw_password is not None
            or parts.fragment or parts.port == 0):
        raise ValueError("Expected a public HTTP or HTTPS URL without credentials or a fragment")
    host = parts.raw_host.rstrip(".")
    try:
        public = _public_ip(host)
    except ValueError:
        public = "." in host and not is_ip_address(host) and not host.endswith(".localhost")
    if not public:
        raise ValueError("Notification destinations must be public")
    return value


def sanitize_topic(value):
    if value is None:
        return None
    topic = value.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", topic):
        raise ValueError("Use 1 to 64 letters, digits, underscores, or hyphens for the ntfy topic")
    return topic


class PublicResolver(aiohttp.resolver.ThreadedResolver):
    async def resolve(self, *args, **kwargs):
        addresses = await super().resolve(*args, **kwargs)
        public = [address for address in addresses if _public_ip(address["host"])]
        if not public:
            raise OSError("Notification destinations must be public")
        return public


async def _reject_redirect(session, context, params):
    raise ValueError("Notification redirects are disabled")


@dataclass(eq=False)
class StreamClient:
    queue: asyncio.Queue = field(default_factory=lambda: asyncio.Queue(maxsize=64))


class SSEHub:
    def __init__(self):
        self.clients = set()

    def connect(self):
        client = StreamClient()
        self.clients.add(client)
        return client

    def disconnect(self, client):
        self.clients.discard(client)

    def publish(self, name, event):
        for client in self.clients:
            if client.queue.full():
                client.queue.get_nowait()
            client.queue.put_nowait((name, event))

    @staticmethod
    def frame(name, data):
        payload = json.dumps(data, separators=(",", ":"))
        return f"event: {name}\ndata: {payload}\n\n"


class PushService:
    def __init__(self, db, keys, vapid_subject):
        self.db = db
        self.vapid_key = pywebpush.Vapid.from_pem(keys["vapid_private_pem"].encode())
        self.vapid_subject = vapid_subject
        self.slots = asyncio.Semaphore(16)
        self.tasks = set()
        trace = aiohttp.TraceConfig()
        trace.on_request_redirect.append(_reject_redirect)
        self.resolver = PublicResolver()
        self.session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(resolver=self.resolver),
            cookie_jar=aiohttp.DummyCookieJar(),
            timeout=aiohttp.ClientTimeout(total=3),
            skip_auto_headers={"User-Agent"},
            trace_configs=[trace],
        )

    def dispatch(self, event):
        if event.get("is_simulated"):
            return
        task = asyncio.create_task(self._dispatch(event))
        self.tasks.add(task)
        task.add_done_callback(self._done)

    def _done(self, task):
        self.tasks.discard(task)
        if not task.cancelled() and task.exception():
            LOGGER.error("Notification dispatch failed: %s", type(task.exception()).__name__)

    async def close(self):
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await self.session.close()
        await self.resolver.close()

    async def _dispatch(self, event):
        rank = SEVERITY_RANK.get(event.get("severity"), 0)
        profiles = self.db.destinations(tuple(SEVERITY_RANK)[:rank + 1])
        await asyncio.gather(*(self.send_notifications(profile, event) for profile in profiles))

    async def send_notifications(self, profile, event):
        if profile is None:
            return []
        deliveries = [
            self._send_push(profile, device, event) for device in self.db.devices(profile["id"])
        ]
        if profile["ntfy_topic"]:
            deliveries.append(self._send_http(profile, event, "ntfy"))
        if profile["webhook_url"]:
            deliveries.append(self._send_http(profile, event, "webhook"))
        return [result for result in await asyncio.gather(*deliveries) if result is not None]

    def _current(self, profile, event):
        current = self.db.profile(profile["cookie_id"])
        if current and (event.get("type") == "push_test"
                        or SEVERITY_RANK.get(event.get("severity"), 0) >= SEVERITY_RANK[current["min_severity"]]):
            return current
        return None

    async def _send_push(self, profile, device, event):
        subscription = {
            "endpoint": device["endpoint"],
            "keys": {"p256dh": device["p256dh"], "auth": device["auth"]},
        }
        payload = {
            "id": event["id"],
            "title": event.get("title", "Crypto Canary"),
            "body": event.get("body", event.get("reason_short", "Movement detected")),
            "url": "/",
            "severity": event.get("severity", "INFO"),
            "event": event,
        }
        status, detail = "sent", None
        try:
            async with self.slots:
                if not self._current(profile, event) or not self.db.device_is_current(device):
                    return None
                notification_url(device["endpoint"])
                await pywebpush.webpush_async(
                    subscription_info=subscription,
                    data=json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
                    vapid_private_key=self.vapid_key,
                    vapid_claims={"sub": self.vapid_subject},
                    ttl=300,
                    timeout=3,
                    aiohttp_session=self.session,
                )
        except pywebpush.WebPushException as error:
            code = getattr(error.response, "status", None)
            status, detail = "failed", f"Push HTTP {code}" if code else "Push service rejected delivery"
            if code in {404, 410}:
                self.db.delete_expired_device(device)
        except (aiohttp.ClientError, TimeoutError, ValueError, TypeError, IndexError) as error:
            status, detail = "failed", type(error).__name__
        self.db.log_delivery(event["id"], profile["id"], "push", status, detail)
        return {"channel": "push", "id": device["id"], "status": status, "detail": detail}

    async def _send_http(self, profile, event, channel):
        status, detail = "sent", None
        try:
            async with self.slots:
                current = self._current(profile, event)
                field = "ntfy_topic" if channel == "ntfy" else "webhook_url"
                if not current or current[field] != profile[field]:
                    return None
                if channel == "ntfy":
                    url = "https://ntfy.sh/" + sanitize_topic(current[field])
                    prefix = "Simulation: " if event.get("is_simulated") or event.get("simulated") else ""
                    body = (prefix + event.get("body", event.get("reason_short", "Movement detected"))).encode()
                    priority = SEVERITY_RANK.get(event.get("severity"), 0) + 2
                    headers = {"Title": prefix + "Crypto Canary", "Priority": str(priority),
                               "Tags": "test_tube" if event.get("type") == "push_test" else "bell"}
                else:
                    url = notification_url(current[field])
                    body = json.dumps(event, separators=(",", ":"), ensure_ascii=False).encode()
                    signature = hmac.new(current["webhook_secret"].encode(), body, hashlib.sha256).hexdigest()
                    headers = {"Content-Type": "application/json",
                               "X-Canary-Signature": f"sha256={signature}"}
                async with self.session.post(url, data=body, headers=headers, allow_redirects=False) as response:
                    if not 200 <= response.status < 300:
                        status, detail = "failed", f"{channel} HTTP {response.status}"
        except (aiohttp.ClientError, TimeoutError, ValueError) as error:
            status, detail = "failed", type(error).__name__
        self.db.log_delivery(event["id"], profile["id"], channel, status, detail)
        return {"channel": channel, "status": status, "detail": detail}
