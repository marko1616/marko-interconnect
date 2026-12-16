"""Loopback HTTP test double with request recording."""

import socketserver


class Proxy(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        line = self.rfile.readline()
        if not line:
            return
        while self.rfile.readline() not in (b'\r\n', b'\n', b''):
            pass
        self.server.hits.append(line)
        if line.startswith(b'CONNECT '):
            self.wfile.write(b'HTTP/1.1 200 Connection Established\r\n\r\n'); self.wfile.flush()
            line = self.rfile.readline()
            while self.rfile.readline() not in (b'\r\n', b'\n', b''):
                pass
        if line:
            body = self.server.label.encode()
            self.wfile.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: ' + str(len(body)).encode() + b'\r\n\r\n' + body)
