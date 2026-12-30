# Copyright 2026 SAP SE
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

import threading
from concurrent import futures
from http import server

from octavia.tests.unit import base
from octavia_f5.restclient.bigip import bigip_restclient


class FakeBigIPHandler(server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'  # keep connections open between requests

    def setup(self):
        super().setup()
        self.server.connections.append(self.client_address)

    def do_GET(self):
        # Nobody gets an answer until all parallel requests have arrived, so all their connections are open at once.
        # If one of them doesn't arrive, the barrier breaks and the test fails.
        self.server.barrier.wait(timeout=10)
        self.send_response(200)
        self.send_header('Content-Length', '2')
        self.end_headers()
        self.wfile.write(b'{}')

    def log_message(self, *args):
        pass


class TestBigIPRestClient(base.TestCase):

    def setUp(self):
        super().setUp()
        self.device = server.ThreadingHTTPServer(('127.0.0.1', 0), FakeBigIPHandler)
        self.device.connections = []
        self.addCleanup(self.device.server_close)
        threading.Thread(target=self.device.serve_forever, daemon=True).start()
        self.addCleanup(self.device.shutdown)

        self.client = bigip_restclient.BigIPRestClient('http://127.0.0.1')
        self.addCleanup(self.client.close)
        self.client.trust_env = False  # ignore HTTP_PROXY of the environment
        # The client drops the port from the URL, but the fake device doesn't listen on the default port
        self.client.url = self.client.url._replace(netloc=f'127.0.0.1:{self.device.server_port}')

    def test_parallel_requests_reuse_connections(self):
        """More parallel requests than the pool can hold make urllib3 discard connections and log a warning."""
        parallel = 6
        self.device.barrier = threading.Barrier(parallel)

        with self.assertNoLogs('urllib3.connectionpool', level='WARNING'):
            for _ in range(2):
                with futures.ThreadPoolExecutor(max_workers=parallel) as executor:
                    responses = list(executor.map(lambda _: self.client.get(path='/'), range(parallel)))
                self.assertTrue(all(r.ok for r in responses))

        # If client or server had dropped connections after the first round, the second one would have opened new ones
        self.assertEqual(parallel, len(self.device.connections))
