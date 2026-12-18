import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from port_scanner import parse_ports, scan  # noqa: E402


class ParsePortsTest(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(parse_ports("22,80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_duplicates_removed(self):
        self.assertEqual(parse_ports("80,80,79-80"), [79, 80])

    def test_out_of_range(self):
        with self.assertRaises(ValueError):
            parse_ports("0-10")
        with self.assertRaises(ValueError):
            parse_ports("70000")

    def test_reversed_range(self):
        with self.assertRaises(ValueError):
            parse_ports("100-90")


class ScanTest(unittest.TestCase):
    def test_finds_local_open_port(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen()
        port = server.getsockname()[1]

        def accept_one():
            conn, _ = server.accept()
            conn.sendall(b"hello-banner\r\n")
            conn.close()

        threading.Thread(target=accept_one, daemon=True).start()
        try:
            results = scan("127.0.0.1", [port], timeout=1, banner=True)
        finally:
            server.close()
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["port"], port)
        self.assertEqual(results[0]["banner"], "hello-banner")


if __name__ == "__main__":
    unittest.main()
