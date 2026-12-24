import hashlib
import http.client
import io
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import artifacts

URL = 'https://openresty.org/package/pubkey2.gpg'
DATA = b'verified artifact bytes'
RECORD = {'size': len(DATA), 'sha256': hashlib.sha256(DATA).hexdigest()}


class Response(io.BytesIO):
    def __init__(self, data=DATA):
        super().__init__(data)
        self.headers = {'Content-Length': str(len(data))}


class Partial(Response):
    def read(self, size=-1):
        if self.tell():
            raise TimeoutError('stalled transfer')
        return super().read(3)


class ArtifactDownloads(unittest.TestCase):
    def run_download(self, events, succeeds=True, record=RECORD):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'artifact'
            with patch.object(artifacts.urllib.request, 'build_opener') as factory, patch.object(artifacts.time, 'sleep') as sleep:
                opener = factory.return_value
                opener.open.side_effect = events
                if succeeds:
                    artifacts.download(URL, path, {'openresty.org'}, None, 'secret-token', record)
                    self.assertEqual(path.read_bytes(), DATA)
                else:
                    with self.assertRaises(artifacts.LockError) as error:
                        artifacts.download(URL, path, {'openresty.org'}, None, 'secret-token', record)
                    self.assertNotIn('secret-token', str(error.exception))
                    self.assertNotIn(URL, str(error.exception))
                    self.assertFalse(path.exists())
                return opener.open.call_count, [call.args[0] for call in sleep.call_args_list]

    def test_transient_errors(self):
        errors = [ConnectionResetError(), TimeoutError(), http.client.IncompleteRead(b'part'),
                  urllib.error.URLError(ConnectionError())]
        errors += [urllib.error.HTTPError(URL, code, 'secret-token', {}, None) for code in [429, 500, 502, 503, 599]]
        for error in errors:
            with self.subTest(error=error):
                self.assertEqual(self.run_download([error, Response()]), (2, [1]))

    def test_attempt_limit_and_backoff(self):
        self.assertEqual(self.run_download([TimeoutError()] * 3, False), (3, [1, 2]))
        self.assertEqual(self.run_download([TimeoutError(), TimeoutError(), Response()]), (3, [1, 2]))

    def test_partial_retry_starts_fresh(self):
        self.assertEqual(self.run_download([Partial(), Response()]), (2, [1]))

    def test_permanent_errors(self):
        errors = [urllib.error.HTTPError(URL, code, 'secret-token', {}, None) for code in [400, 401, 403, 404, 408, 410, 499]]
        errors += [urllib.error.URLError(ssl.SSLError()), artifacts.LockError('invalid redirect')]
        for error in errors:
            with self.subTest(error=error):
                self.assertEqual(self.run_download([error], False), (1, []))

    def test_size_and_hash_checked_after_retry(self):
        for record in [dict(RECORD, size=1), dict(RECORD, sha256='0' * 64)]:
            self.assertEqual(self.run_download([TimeoutError(), Response()], False, record), (2, [1]))

    def test_key_response_size_and_pinned_hash(self):
        record = dict(RECORD, size=None)
        self.assertEqual(self.run_download([TimeoutError(), Response()], record=record), (2, [1]))
        for length in [None, '', '0', '-1', 'invalid', '1']:
            response = Response()
            response.headers = {} if length is None else {'Content-Length': length}
            self.assertEqual(self.run_download([response], False, record), (1, []))
        self.assertEqual(self.run_download([Response(b'wrong')], False, record), (1, []))


if __name__ == '__main__':
    unittest.main()
