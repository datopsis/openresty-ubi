#!/usr/bin/env python3
"""Fetch only the reviewed key and OpenResty RPM seeds for a lock update."""

from __future__ import annotations

import argparse
import hashlib
import http.client
import shutil
import ssl
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from artifacts import LockError, validate_inputs, validate_url


class ApprovedRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        validate_url(newurl, "redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(url: str, destination: Path, expected_sha256: str) -> None:
    opener = urllib.request.build_opener(ApprovedRedirectHandler())
    request = urllib.request.Request(url, headers={"User-Agent": "openresty-ubi-lock-updater/1"})
    for attempt in range(3):
        try:
            digest = hashlib.sha256()
            size = 0
            with opener.open(request, timeout=30) as response, destination.open("wb") as output:
                validate_url(response.geturl(), "final response")
                length = response.headers.get("Content-Length")
                if length is None or not length.isascii() or not length.isdecimal() or int(length) < 1:
                    raise LockError(f"missing or invalid Content-Length for {destination.name}")
                expected_size = int(length)
                for block in iter(lambda: response.read(1024 * 1024), b""):
                    size += len(block)
                    digest.update(block)
                    output.write(block)
                if size != expected_size:
                    raise LockError(f"size mismatch for {destination.name}")
                if digest.hexdigest() != expected_sha256:
                    raise LockError(f"SHA-256 mismatch for {destination.name}")
            return
        except Exception as error:
            destination.unlink(missing_ok=True)
            if isinstance(error, urllib.error.HTTPError):
                retryable = error.code == 429 or 500 <= error.code <= 599
                error.close()
            elif isinstance(error, urllib.error.URLError):
                retryable = isinstance(error.reason, (OSError, TimeoutError)) and not isinstance(
                    error.reason, ssl.SSLError
                )
            else:
                retryable = isinstance(error, (ConnectionError, TimeoutError, http.client.IncompleteRead))
            if not retryable or attempt == 2:
                raise
            time.sleep(2 ** attempt)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--architecture", required=True, choices=("amd64", "arm64"))
    parser.add_argument("--output", required=True, type=Path)
    arguments = parser.parse_args()
    inputs = validate_inputs(arguments.inputs)
    if arguments.output.exists():
        raise LockError(f"refusing to overwrite existing directory: {arguments.output}")
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{arguments.output.name}-", dir=arguments.output.parent))
    try:
        (temporary / "keys").mkdir()
        (temporary / "rpms").mkdir()
        key_rows = []
        for key in inputs["signing_keys"]:
            filename = Path(urllib.parse.urlsplit(key["url"]).path).name
            download(key["url"], temporary / "keys" / filename, key["sha256"])
            key_rows.append("\t".join((filename, key["fingerprint"], key["sha256"])))
        seed = inputs["architectures"][arguments.architecture]["openresty_rpm"]
        filename = Path(urllib.parse.urlsplit(seed["url"]).path).name
        download(seed["url"], temporary / "rpms" / filename, seed["sha256"])
        (temporary / "key-manifest.tsv").write_text(
            "\n".join(sorted(key_rows)) + "\n", encoding="utf-8", newline="\n"
        )
        (temporary / "rpm-seed-manifest.tsv").write_text(
            f"{filename}\t{seed['sha256']}\n", encoding="utf-8", newline="\n"
        )
        temporary.replace(arguments.output)
    except Exception:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
