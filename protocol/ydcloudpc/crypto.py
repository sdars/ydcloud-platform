from __future__ import annotations

import base64
import hashlib
import hmac
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any, Callable, Mapping
from urllib.parse import quote

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


UTC8 = timezone(timedelta(hours=8))


def get_utc8_time(now: datetime | None = None) -> str:
    """对应 APK common.dart::getUtc8Time: UTC 当前时间 +8 小时后格式化为 Z 结尾。"""
    if now is None:
        now = datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    t = now.astimezone(timezone.utc) + timedelta(hours=8)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def percent_encode(value: Any) -> str:
    """对应 cem_rsa.dart::_percentEncode/Uri._uriEncode 的签名编码规则。"""
    return quote(str(value), safe="-_.~")


@dataclass(frozen=True)
class CemRsaKeyPair:
    public_pem: str
    private_pem: str | None = None

    def public_key(self):
        return serialization.load_pem_public_key(self.public_pem.encode())

    def private_key(self):
        if not self.private_pem:
            raise ValueError("private_pem is required for RSA decode")
        return serialization.load_pem_private_key(self.private_pem.encode(), password=None)


def cem_rsa_encode(data: Mapping[str, Any], keys: CemRsaKeyPair) -> str:
    """复刻 cemRsaEncode: JSON UTF-8 -> 117-byte 分片 -> RSA/PKCS#1 v1.5 -> base64。"""
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    pub = keys.public_key()
    out = bytearray()
    for pos in range(0, len(payload), 117):
        out.extend(pub.encrypt(payload[pos : pos + 117], padding.PKCS1v15()))
    return base64.b64encode(bytes(out)).decode("ascii")


def cem_rsa_decode(encoded: str, keys: CemRsaKeyPair) -> str:
    """复刻 cemRsaDecode: base64 -> 128-byte 分片 -> RSA/PKCS#1 v1.5 -> UTF-8。"""
    blob = base64.b64decode(encoded)
    priv = keys.private_key()
    out = bytearray()
    for pos in range(0, len(blob), 128):
        out.extend(priv.decrypt(blob[pos : pos + 128], padding.PKCS1v15()))
    return out.decode("utf-8")


def canonical_query(params: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for key in sorted(params.keys()):
        if key == "Signature":
            continue
        value = params[key]
        parts.append(f"{percent_encode(key)}={percent_encode('' if value is None else value)}")
    return "&".join(parts)


def build_signed_path(
    method: str,
    path: str,
    *,
    access_key: str,
    signature_secret: str,
    now: datetime | None = None,
    nonce_factory: Callable[[], str] | None = None,
) -> str:
    """复刻 cem_rsa.dart::signature，返回 path?AccessKey=...&Signature=...。"""
    nonce = (nonce_factory or (lambda: uuid.uuid4().hex))().replace("-", "")
    sign_params = {
        "AccessKey": access_key,
        "Timestamp": get_utc8_time(now),
        "SignatureMethod": "HmacSHA1",
        "SignatureVersion": "V2.0",
        "SignatureNonce": nonce,
    }
    query = canonical_query(sign_params)
    digest_hex = hashlib.sha256(query.encode("utf-8")).hexdigest()
    string_to_sign = f"{method.upper()}\n{percent_encode(path)}\n{digest_hex}"
    key = f"BC_SIGNATURE&{signature_secret}".encode("utf-8")
    signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha1).hexdigest()
    return f"{path}?{query}&Signature={percent_encode(signature)}"


def build_encrypted_post_body(data: Mapping[str, Any], keys: CemRsaKeyPair) -> dict[str, str]:
    return {"params": cem_rsa_encode(data, keys)}


def decode_encrypted_response(body: Mapping[str, Any], keys: CemRsaKeyPair) -> Any:
    if "params" not in body:
        return body
    return json.loads(cem_rsa_decode(str(body["params"]), keys))
