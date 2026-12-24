import hashlib
import http.client
import importlib.util
import io
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
spec = importlib.util.spec_from_file_location('fetch_lock_inputs', 'scripts/fetch-lock-inputs.py')
fetch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fetch)

URL = 'https://openresty.org/package/pubkey2.gpg'
DATA = b'verified key bytes'
SHA = hashlib.sha256(DATA).hexdigest()


class Response(io.BytesIO):
    def __init__(self, data=DATA, length=None):
        super().__init__(data)
        self.headers = {'Content-Length': str(len(data)) if length is None else length}

    def geturl(self):
        return URL


class Partial(Response):
    def read(self, size=-1):
        if self.tell():
            raise TimeoutError('stalled transfer')
        return super().read(3)


class Downloads(unittest.TestCase):
    def run_download(self, events, succeeds=True):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'key'
            with patch.object(fetch.urllib.request, 'build_opener') as factory, patch.object(fetch.time, 'sleep') as sleep:
                opener = factory.return_value
                opener.open.side_effect = events
                if succeeds:
                    fetch.download(URL, path, SHA)
                    self.assertEqual(path.read_bytes(), DATA)
                else:
                    with self.assertRaises(Exception):
                        fetch.download(URL, path, SHA)
                    self.assertFalse(path.exists())
                return opener.open.call_count, [call.args[0] for call in sleep.call_args_list]

    def test_transient_errors(self):
        errors = [ConnectionResetError(), TimeoutError(), http.client.IncompleteRead(b"partial"),
                  urllib.error.URLError(ConnectionError())]
        errors += [urllib.error.HTTPError(URL, code, 'error', {}, None) for code in [429, 500, 502, 503, 599]]
        for error in errors:
            with self.subTest(error=error):
                self.assertEqual(self.run_download([error, Response()]), (2, [1]))

    def test_attempt_limit_and_backoff(self):
        self.assertEqual(self.run_download([TimeoutError()] * 3, False), (3, [1, 2]))
        self.assertEqual(self.run_download([TimeoutError(), TimeoutError(), Response()]), (3, [1, 2]))

    def test_partial_retry_starts_fresh(self):
        self.assertEqual(self.run_download([Partial(), Response()]), (2, [1]))

    def test_permanent_http_errors(self):
        for code in [400, 401, 403, 404, 408, 410, 499]:
            with self.subTest(code=code):
                error = urllib.error.HTTPError(URL, code, 'error', {}, None)
                self.assertEqual(self.run_download([error], False), (1, []))

    def test_integrity_failure_after_retry(self):
        for response in [Response(b'wrong bytes'), Response(length='1')]:
            self.assertEqual(self.run_download([TimeoutError(), response], False), (2, [1]))

    def test_invalid_or_missing_length(self):
        for length in ['bad', '0', '-1', '']:
            self.assertEqual(self.run_download([Response(length=length)], False), (1, []))
        response = Response()
        response.headers = {}
        self.assertEqual(self.run_download([response], False), (1, []))

    def test_tls_failure_is_permanent(self):
        self.assertEqual(self.run_download([urllib.error.URLError(ssl.SSLError())], False), (1, []))

    def test_redirect_stays_validated(self):
        response = Response()
        response.geturl = lambda: 'http://evil.example/key'
        self.assertEqual(self.run_download([response], False), (1, []))


if __name__ == '__main__':
    unittest.main()
