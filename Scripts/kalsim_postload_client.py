"""Host client. One context owns one offline Kalsim from startup through two ACKs."""

import json
import os
from pathlib import Path
import select
import subprocess
import time

from kalsim_postload_protocol import parse_line, request, validate_ack


class KalsimPostloadClient:
    _worker_args = ()
    _request = staticmethod(request)
    _validate_ack = staticmethod(validate_ack)

    def __init__(self):
        self._process = None
        self._closed = False
        self._ordinal = 0
        self._after = None

    def __enter__(self):
        if self._closed or self._process is not None:
            raise ValueError("a Kalsim session cannot be reopened")
        command = Path(__file__).with_name("run_kalsim_postload.sh")
        self._process = subprocess.Popen(["sh", str(command), *self._worker_args], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, bufsize=0)
        return self

    def send(self, message_id, four_words):
        if self._process is None or self._closed:
            raise ValueError("Kalsim session is not open")
        if type(four_words) not in (list, tuple):
            raise ValueError("expected four mailbox words")
        item = self._request({"id": message_id, "payload": list(four_words)}, self._ordinal)
        proc = self._process
        try:
            proc.stdin.write(json.dumps(item).encode("ascii") + b"\n")
            proc.stdin.flush()
            deadline = time.monotonic() + (90 if self._ordinal == 0 else 25)
            response = bytearray()
            while b"\n" not in response:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([proc.stdout], [], [], remaining)[0]:
                    raise TimeoutError("stock Kalsim did not return a bounded ACK")
                chunk = os.read(proc.stdout.fileno(), 2049 - len(response))
                if not chunk or len(response) + len(chunk) > 2048:
                    raise ValueError("missing or oversized live Kalsim ACK")
                response.extend(chunk)
            row = self._validate_ack(parse_line(bytes(response)), item, self._ordinal, self._after)
        except BaseException:
            self.close()
            raise
        self._after = row["ackAfter"]
        self._ordinal += 1
        return row

    def close(self):
        self._closed = True
        proc, self._process = self._process, None
        if proc is not None:
            proc.stdin.close()
            proc.stdout.close()
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    def __exit__(self, *_):
        self.close()
