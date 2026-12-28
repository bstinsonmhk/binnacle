#!/usr/bin/env python3
"""Serves blocklists for blocking.sh, from a private and from a public address.

Usage: list_server.py DIRECTORY PRIVATE_ADDRESS PUBLIC_ADDRESS

Prints "PRIVATE_PORT PUBLIC_PORT", then one line per request. The path
/to-private on the public address redirects to /secret.txt on the private one,
which is what a hostile list server would try.
"""

import functools
import http.server
import sys
import threading


class Handler(http.server.SimpleHTTPRequestHandler):
    """Files, and one redirect."""

    target = ""

    def do_GET(self):
        if self.path == "/to-private":
            self.send_response(302)
            self.send_header("Location", self.target)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            super().do_GET()

    def log_message(self, format, *args):
        print(self.server.server_address[0], format % args, flush=True)


def main():
    directory, private, public = sys.argv[1:]
    handler = functools.partial(Handler, directory=directory)
    servers = [
        http.server.ThreadingHTTPServer((address, 0), handler)
        for address in (private, public)
    ]
    ports = [server.server_address[1] for server in servers]
    Handler.target = f"http://{private}:{ports[0]}/secret.txt"
    print(*ports, flush=True)
    threading.Thread(target=servers[0].serve_forever, daemon=True).start()
    servers[1].serve_forever()


if __name__ == "__main__":
    main()
